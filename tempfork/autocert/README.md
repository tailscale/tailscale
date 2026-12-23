# tempfork/autocert

This is a temporary fork of `golang.org/x/crypto/acme/autocert` (copied from
`golang.org/x/crypto v0.59.1-0.20261204172400-d9f41beb107f`).

Upstream `golang.org/x/crypto/acme/autocert` hardcodes ECDSA P-256 for newly
generated certificate keys, ACME account keys, and TLS-ALPN-01 challenge
certificates, and checks for P-256 in `supportsECDSA`. This fork generates
ECDSA P-384 keys instead, upgrades cached P-256 certificate keys to P-384 on
renewal, and rotates Manager-owned cached P-256 ACME account keys to P-384 via
RFC 8555 §7.3.5 account key rollover (`(*acme.Client).AccountKeyRollover`).

Track upstream resolution at https://github.com/golang/go/issues/83663.
Once upstream supports at least P-384 by default (or via configuration), switch
callers back to `golang.org/x/crypto/acme/autocert` and remove this package.
