# tsingress

A minimal, self-hosted ingress for Tailscale Funnel services — an open-source
stand-in for Tailscale's hosted Funnel relays.

## Quick reference (the four commands)

Once the one-time setup is done (policy from step 2, mkcert from step 5), the
whole stack is these four commands. Substitute your own auth keys and TCD.

```sh
# 1. dev control (corp repo)
./tool/go run --tags=tailscale_saas ./cmd/devcontrol \
  --dir $HOME/dev-volumes/control/ingress-test \
  --generate-test-devices=./control/adminhttp/seeddata/scenarios/large.json

# 2. connector + service (tailscale repo); tag:funnel-test-hosts auth key
TS_AUTHKEY=tskey-auth-XXXX ./tool/go run ./cmd/funnelauthtest \
  --hostname=funnelauthtest \
  --control-url=http://localhost:31544 \
  --service=svc:myapp --port=443 --verbose

# 3. ingress relay (tailscale repo); tag:funnel-ingress auth key; sudo to bind :443
sudo TS_AUTHKEY=tskey-auth-YYYY ./tool/go run ./cmd/tsingress \
  --hostname=funnel-ingress --control-url=http://localhost:31544 \
  --listen=:443 --route=myapp.tail4877.ts.net=funnelauthtest --verbose

# 4. browser (throwaway profile + host-resolver rule, bypasses MagicDNS)
/Applications/Google\ Chrome.app/Contents/MacOS/Google\ Chrome \
  --host-resolver-rules="MAP myapp.tail4877.ts.net 127.0.0.1" \
  --user-data-dir=/tmp/chrome-tsingress \
  https://myapp.tail4877.ts.net/
```

The step-by-step runbook below explains each command, the one-time policy and
mkcert setup, and how to troubleshoot.

---

## What it does

`tsingress` listens on a public TCP port, reads the TLS **SNI** from each
incoming connection **without terminating TLS**, maps the SNI to a Tailscale
node that hosts the corresponding service, and relays the raw connection to that
node over the tailnet using the node's **ingress PeerAPI** — the same handshake
Tailscale's own relays use.

Because TLS is not terminated here, `tsingress` never sees the plaintext: the
serving node terminates TLS and (optionally) authenticates the end user. That
makes it a drop-in way to exercise and self-host the "OAuth at the serving node"
(`svc-auth`) flow without Tailscale's hosted Funnel.

```
browser ──TLS──▶ tsingress (public :443) ──ingress PeerAPI over tailnet──▶ connector (tailscaled) ──▶ backend
                 reads SNI, no TLS term                                     terminates TLS, svc-auth
```

## Flags

| flag | meaning |
|------|---------|
| `--hostname` | hostname on the tailnet (default `tsingress`) |
| `--listen` | public TCP address (default `:443`) |
| `--route SNI=node` | map an incoming SNI to the serving node's hostname/DNSName/Tailscale IP (repeatable) |
| `--control-url` | control server URL (for dev control) |
| `--authkey` | auth key to register the node (or `TS_AUTHKEY`) |
| `--state-dir` | tsnet state dir |
| `--verbose` | verbose logging |

The SNI in each `--route` is also sent to the serving node as the Funnel
**target**, so it must match a Funnel-allowed `host:port` in that node's serve
config.

---

## End-to-end test runbook (local dev control)

This walks through testing the full `svc-auth` loop with everything on a single
host (your laptop): dev control, the connector (`cmd/funnelauthtest`), and
`tsingress`, plus a browser. No public IP or real DNS required.

> Terminology: **control** = dev control; **connector** = the node that hosts
> the service and runs `svc-auth` (here `cmd/funnelauthtest`); **tsingress** =
> this program, the open-source Funnel relay.

### 0. Prerequisites and the one rule that matters

- Dev control running (step 1), built from this repo's svc-auth code.
- `cmd/funnelauthtest` serves its own built-in backend, so no separate backend
  process is needed.
- [`mkcert`](https://github.com/FiloSottile/mkcert) installed, for a locally
  trusted TLS cert (step 5).

> **Control-URL alignment (read this first).** Every party must use the *exact
> same* control URL string, because the connector builds its OIDC redirect from
> the control URL it dialed and verifies the session JWT's `iss` against that
> same string — while control stamps `iss` from its own `ServerURL`. A mismatch
> breaks both the browser redirect and JWT verification.
>
> Everything here runs on one host, so use **`http://localhost:31544` everywhere**
> (control's `--addr` default): both programs' `--control-url` and the browser all
> use that exact string.

### 1. Start dev control

```sh
# in the corp repo
./tool/go run --tags=tailscale_saas ./cmd/devcontrol \
  --border0-hmac-key-id=dev-1 \
  --border0-hmac-key-hex=9d3c46e66745923e8033113b0c6469ba56e9210ba040ddbe553e8caf7d72cb56 \
  --border0-api-url=http://localhost:8080 \
  --dir $HOME/dev-volumes/control/localdev-border0-test-5 \
  --generate-test-devices=./control/adminhttp/seeddata/scenarios/border0-localdev.json
```

Control listens on and reports its URL as **`http://localhost:31544`** (the
`--addr` default; no `--url` needed for the all-on-host flow).

> Reminder: control must be built from this repo's svc-auth code. Since corp
> pins a published `tailscale.com`, pin the branch/commit with
> `./tool/go get tailscale.com@<commit>` (or a temporary
> `replace tailscale.com => <path-to-this-repo>` in corp's `go.mod`).

### 2. Tailnet policy: tags, service auto-approver, ingress grant

Edit the policy of the tailnet your auth keys belong to (the seed's tagged
tailnet is `example.com`). Three pieces, all required:

```jsonc
{
  "tagOwners": {
    "tag:funnel-test-services": ["autogroup:admin"], // the service's tag
    "tag:funnel-test-hosts":    ["autogroup:admin"], // the connector node's tag
    "tag:funnel-ingress":       ["autogroup:admin"], // the tsingress node's tag
  },

  // Auto-approve a tagged node as a host for a tagged service. This is what
  // creates the VIPServiceApproval the svc-auth token endpoint requires
  // (NodeCanHostVIPService).
  "autoApprovers": {
    "services": {
      "tag:funnel-test-services": ["tag:funnel-test-hosts"],
    },
  },

  // Let the tsingress node send ingress (Funnel relay) traffic to the connector.
  // This is a SEPARATE mechanism from the service auto-approver above.
  //
  // The capability name MUST be the "https://" form (that is the exact string
  // the node's canIngress check reads, peercap.Ingress), and the value is an
  // empty array (the cap carries no payload). Note this cap is normally
  // internal-only; control's policy validator only accepts it because this
  // branch adds it to allowedLegacyCaps (see control/policy/peercaps.go).
  "grants": [
    {
      "src": ["tag:funnel-ingress"],
      "dst": ["tag:funnel-test-hosts"],
      "app": { "https://tailscale.com/cap/ingress": [] },
    },
  ],
}
```

Then create the service and tag it:

- Create a VIP service named **`svc:myapp`** and give it the tag
  **`tag:funnel-test-services`** (admin panel, or your service-creation flow).

Create two auth keys: one that applies **`tag:funnel-test-hosts`** (for the
connector) and one that applies **`tag:funnel-ingress`** (for tsingress).

> Quick same-user alternative to the ingress grant: run the connector with
> `TS_ALLOW_SELF_INGRESS=1` and tsingress as the same user, both untagged. The
> grant is the realistic path, since the connector is tagged.

### 3. Find your tailnet's MagicDNS suffix (TCD)

The service's funnel hostname is `<service-base-name>.<tailnet-TCD>` — e.g.
`myapp.tail4877.ts.net`. You need the TCD for the `--route`, the `/etc/hosts`
entry, and the mkcert hostname. Get it from the connector's status once it is up
(step 4 logs the full FQDN), or from control at any time:

```sh
# the connector logs it directly:
#   node "funnelauthtest" up; advertising svc:myapp at https://myapp.tail4877.ts.net:443
#
# or from any tailscale client on the tailnet:
tailscale --socket=… status --json | jq -r .MagicDNSSuffix
# e.g. tail4877.ts.net  ->  service FQDN is myapp.tail4877.ts.net
```

The sections below write `myapp.tail4877.ts.net` as the example; substitute your
own TCD.

### 4. Bring up the connector + service (`cmd/funnelauthtest`)

A single tsnet program that joins the tailnet, advertises `svc:myapp`, serves a
built-in backend, and turns on svc-auth — no separate tailscaled. It must be a
**tagged** node (service hosts must be tagged), so use the
`tag:funnel-test-hosts` auth key.

```sh
# in the tailscale repo
TS_AUTHKEY=<key-for-tag:funnel-test-hosts> ./tool/go run ./cmd/funnelauthtest \
  --hostname=funnelauthtest \
  --control-url=http://localhost:31544 \
  --service=svc:myapp \
  --port=443 \
  --verbose
```

Wait for:

```
node "funnelauthtest" up; advertising svc:myapp at https://myapp.tail4877.ts.net:443
serve config installed; svc-auth is ON for myapp.tail4877.ts.net
ready. relay Funnel traffic for "myapp.tail4877.ts.net" here ...
```

Note the node hostname (`funnelauthtest`) — it is the right-hand side of
tsingress's `--route`.

> `funnelauthtest` builds the same `ipn.ServeConfig` the `tailscale serve
> --service=… --auth` CLI produces (a service HTTPS web handler with
> `HTTPHandler.SvcAuth` set, plus `AllowFunnel` for the funnel hostname) and
> installs it over the local API, so it exercises the real serve path and the
> svc-auth middleware.

### 5. TLS cert for the service (mkcert)

The connector terminates TLS and, with no public DNS, cannot complete the normal
ACME flow (you'll see `tls-cert-pending` / `NXDOMAIN` errors). Give it a locally
trusted cert instead. The serve path reads a cert from the node's cert store
**before** trying ACME, so dropping an mkcert cert there (with the right
filenames) makes it skip ACME entirely — **no code changes**.

```sh
# 1. install mkcert's local CA into your system + browser trust store (once)
mkcert -install
#   (for Firefox, also: brew install nss && mkcert -install)

# 2. the cert store dir is <tsnet-state-dir>/certs. For cmd/funnelauthtest on
#    macOS that is:
CERTS="$HOME/Library/Application Support/tsnet-funnelauthtest/certs"
#    (the connector logs its state path as "tsnet running state path …"; the
#     certs dir is that directory's parent + /certs. For tailscaled it is
#     <statedir>/certs.)
mkdir -p "$CERTS" && cd "$CERTS"

# 3. issue a cert+key for the service FQDN from step 3
mkcert myapp.tail4877.ts.net

# 4. rename to the store's expected names: <domain>.crt and <domain>.key
mv myapp.tail4877.ts.net.pem      myapp.tail4877.ts.net.crt
mv myapp.tail4877.ts.net-key.pem  myapp.tail4877.ts.net.key
```

Restart `funnelauthtest` (step 4). The cert errors should be gone. You may still
see one benign line — the renewal path can't look up the mkcert cert at the real
ACME server and falls back to expiry-based renewal; the cert is valid for years:

```
acme: ARI check failed: … Authority Key Identifier that did not match a known issuer;
      falling back to expiry-based check
```

### 6. Point the service FQDN at tsingress (browser DNS)

`tsingress` does not terminate TLS, so the browser's TLS session is with the
connector; the mkcert CA (step 5) makes the browser trust it. The browser must
resolve the service FQDN to the tsingress listener (loopback, since everything is
on this host).

**Important:** a plain `/etc/hosts` entry does **not** work if a real
`tailscaled` / Tailscale app is running on this machine — its MagicDNS resolver
claims the whole `ts.net` domain and overrides `/etc/hosts`, so the name resolves
to the service VIP and bypasses tsingress entirely. Two reliable options:

- **Chrome host-resolver rule (recommended; scoped to one throwaway profile):**
  used in step 8's launch command — no system DNS changes, no conflict with
  MagicDNS.
- **`/etc/hosts`** — only works if Tailscale DNS is off on this machine (no
  `tailscaled` running, or `tailscale set --accept-dns=false`):
  ```
  # /etc/hosts
  127.0.0.1   myapp.tail4877.ts.net
  ```

### 7. Run tsingress (userspace, on the host)

`tsingress` joins the tailnet via tsnet, which is **userspace** — it dials the
connector's PeerAPI over netstack, never a host route or TUN. It binds the public
`:443` the browser hits, so run it on the host with the `tag:funnel-ingress` auth
key (so the ingress grant from step 2 applies).

```sh
# in the tailscale repo (needs privilege to bind :443)
sudo TS_AUTHKEY=<key-for-tag:funnel-ingress> ./tool/go run ./cmd/tsingress \
  --hostname=funnel-ingress \
  --control-url=http://localhost:31544 \
  --listen=:443 \
  --route=myapp.tail4877.ts.net=funnelauthtest \
  --verbose
```

- `--control-url` must be the **same string** as everywhere else
  (`http://localhost:31544`).
- `--route` left side = the SNI the browser sends (the service's funnel FQDN);
  right side = the connector's node hostname in `tailscale status`
  (`funnelauthtest`).

### 8. Drive the flow

Open the service in Chrome with a host-resolver rule mapping the FQDN to the
tsingress listener, in a throwaway profile (so it doesn't disturb your normal
Chrome and bypasses MagicDNS). The mkcert CA from step 5 is in the system trust
store, so TLS is trusted:

```sh
/Applications/Google\ Chrome.app/Contents/MacOS/Google\ Chrome \
  --host-resolver-rules="MAP myapp.tail4877.ts.net 127.0.0.1" \
  --user-data-dir=/tmp/chrome-tsingress \
  https://myapp.tail4877.ts.net/
```

Expected sequence:

1. No session cookie → the connector's middleware returns **302** to
   `http://localhost:31544/a/oauth_authorize?client_id=tid:…-nid:…-sid:…&response_type=code&scope=openid&redirect_uri=https://myapp.tail4877.ts.net/.tailscale/auth/callback&state=…`
2. You authenticate at dev control.
3. Control redirects back to
   `https://myapp.tail4877.ts.net/.tailscale/auth/callback?code=…&state=…`
4. The middleware exchanges the code over Noise
   (`/machine/svc-auth/token`), sets the `ts_svc_auth` cookie, and redirects to
   the original path.
5. The request reaches the backend (the funnelauthtest greeting, echoing your
   `Tailscale-User-Login`). Subsequent requests carry the cookie and pass
   straight through.

> **Re-testing the login prompt (SSO caveat).** Deleting only the `ts_svc_auth`
> cookie and refreshing will *not* prompt you to log in again: the middleware does
> re-run the flow (you'll see a fresh `302 -> /a/oauth_authorize` in the connector
> log), but control still has your browser login session (its own `tc-…` cookie,
> fresh for ~5 min) and auto-approves the openid scope silently. That is correct
> SSO behavior. To force a login prompt, also clear control's cookies for
> `localhost:31544`, use a fresh incognito/`--user-data-dir` profile, or hit
> control's `/logout`.

### Troubleshooting

- **`ingress upgrade failed: 403 denied; no ingress cap`** — the ingress grant
  (step 2) isn't in effect, or tsingress isn't tagged `tag:funnel-ingress`.
- **`got ingress conn for unconfigured "…:443"; rejecting`** (connector log) —
  Funnel isn't allowed for that SNI:port; confirm step 4 reached "svc-auth is
  ON" and the `--route` FQDN exactly matches the advertised FQDN.
- **token exchange 403 `node not authorized for this service`** — the service
  host approval is missing: check the service is tagged `tag:funnel-test-services`
  and the connector is tagged `tag:funnel-test-hosts` (step 2's auto-approver).
- **`tls-cert-pending` / `NXDOMAIN` on the connector** — the mkcert cert (step 5)
  isn't in the cert store under the right filenames, or the FQDN differs.
- **Browser TLS warning** — `mkcert -install` wasn't run (or not for your
  browser, e.g. Firefox needs `nss`).
- **`no tailnet node matching "funnelauthtest"`** — the `--route` right-hand
  side must match the connector's hostname/DNSName in `tailscale status`.
- **`this node is untagged`** (funnelauthtest) — register it with the
  `tag:funnel-test-hosts` auth key; service hosts must be tagged.
- **Redirect to an unreachable host, or `invalid claims: … issuer`** — the
  control-URL alignment (step 0) is off. The connector, control, and tsingress
  must all use the identical control URL string.
- **Redirect loop / cookie not set** — check the connector logs for `svc-auth:`
  lines (token exchange or JWKS verification failures).
