// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package integration contains Tailscale integration tests.
//
// This package is considered internal and the public API is subject
// to change without notice.
package integration

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"go4.org/mem"
	"tailscale.com/client/local"
	"tailscale.com/derp/derpserver"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/ipn/store"
	"tailscale.com/net/stun/stuntest"
	"tailscale.com/paths"
	"tailscale.com/safesocket"
	"tailscale.com/syncs"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/types/logid"
	"tailscale.com/types/nettype"
	"tailscale.com/util/cibuild"
	"tailscale.com/util/rands"
	"tailscale.com/util/syspolicy/pkey"
	"tailscale.com/util/zstdframe"
	"tailscale.com/version"
)

var (
	verboseTailscaled = flag.Bool("verbose-tailscaled", false, "verbose tailscaled logging")
	verboseTailscale  = flag.Bool("verbose-tailscale", false, "verbose tailscale CLI logging")

	// runWindowsServiceTests enables the Windows service-mode integration tests, on by default in CI.
	runWindowsServiceTests = flag.Bool("run-windows-service-tests", cibuild.On(), "run Windows service-mode integration tests")
	// When false, each Windows node keeps an IPN bus watcher open instead, as the GUI does.
	windowsUnattended = flag.Bool("windows-unattended", true, "pass --unattended to tailscale up on Windows")
)

// MainError is an error that's set if an error conditions happens outside of a
// context where a testing.TB is available. The caller can check it in its TestMain
// as a last ditch place to report errors.
var MainError syncs.AtomicValue[error]

// Binaries contains the paths to the tailscale and tailscaled binaries.
type Binaries struct {
	Dir        string
	Tailscale  BinaryInfo
	Tailscaled BinaryInfo
}

// BinaryInfo describes a tailscale or tailscaled binary.
type BinaryInfo struct {
	// Path is the absolute path to the tailscale or tailscaled binary.
	// This path may become invalid after the owning test's TempDir is
	// cleaned up; use FD (or Contents on Windows) to access the binary
	// contents.
	Path string
	Size int64

	// FD and FDmu are set on Unix to efficiently copy the binary to a new
	// test's automatically-cleaned-up temp directory.
	FD   *os.File // for Unix (macOS, Linux, ...)
	FDMu sync.Locker

	// Contents is used on Windows instead of FD to copy the binary between
	// test directories. (On Windows you can't keep an FD open while an earlier
	// test's temp directories are deleted.)
	// This burns some memory and costs more in I/O, but oh well.
	Contents []byte
}

// CopyTo copies or hardlinks the binary into dir, returning a new BinaryInfo
// with an updated Path. The source bytes come from FD (or Contents on Windows),
// not from b.Path, which may have been deleted when its owning test's TempDir
// was cleaned up.
func (b BinaryInfo) CopyTo(dir string) (BinaryInfo, error) {
	ret := b
	ret.Path = filepath.Join(dir, filepath.Base(b.Path))

	switch runtime.GOOS {
	case "linux":
		// Try to hardlink from the open FD via /proc/self/fd, avoiding a
		// full copy of the binary. We can't use os.Link(b.Path, ret.Path)
		// because b.Path is in the first test's TempDir, which may be
		// cleaned up before later tests call CopyTo. The open FD keeps the
		// inode alive after the path is deleted, but only for reading:
		// once the inode's link count drops to zero the kernel refuses
		// to hardlink it again, so this fails and we fall through to
		// copying the bytes instead.
		if err := tryLinkat(b.FD, ret.Path); err == nil {
			return ret, nil
		}
		fallthrough
	case "darwin", "freebsd", "openbsd", "netbsd":
		if err := b.writeCopy(ret.Path); err != nil {
			return BinaryInfo{}, err
		}
		return ret, nil
	case "windows":
		return ret, os.WriteFile(ret.Path, b.Contents, 0o755)
	default:
		return BinaryInfo{}, fmt.Errorf("unsupported OS %q", runtime.GOOS)
	}
}

// writeCopy writes the binary's contents from b.FD to path.
//
// It holds syscall.ForkLock for reading for the duration of the write
// so that no concurrently forked child inherits the transient write
// FD. A forked child holds inherited FDs (even O_CLOEXEC ones) until
// it execs, and an exec of the new copy fails with ETXTBSY as long as
// any process holds a write FD on it (golang.org/issue/22315). This
// was the cause of the once-mysterious ETXTBSY errors
// (https://github.com/tailscale/tailscale/issues/15868) that
// [TestNode.awaitTailscaledRunnable] retries around.
func (b BinaryInfo) writeCopy(path string) error {
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()

	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o755)
	if err != nil {
		return err
	}
	defer f.Close()
	b.FDMu.Lock()
	b.FD.Seek(0, 0)
	size, err := io.Copy(f, b.FD)
	b.FDMu.Unlock()
	if err != nil {
		return fmt.Errorf("copying %q: %w", b.Path, err)
	}
	if size != b.Size {
		return fmt.Errorf("copy %q: size mismatch: %d != %d", b.Path, size, b.Size)
	}
	return f.Close()
}

// GetBinaries create a temp directory using tb and builds (or copies previously
// built) cmd/tailscale and cmd/tailscaled binaries into that directory.
//
// It fails tb if the build or binary copies fail.
func GetBinaries(tb testing.TB) *Binaries {
	dir := tb.TempDir()
	// Working around an issue with GitHub runners where provjobd.exe can keep files
	// open for longer than the 2s tb.TempDir's own cleanup allows. See #21099.
	tb.Cleanup(func() {
		if err := tstest.WaitFor(60*time.Second, func() error { return os.RemoveAll(dir) }); err != nil {
			tb.Logf("removing %s: %v", dir, err)
		}
	})
	buildOnce.Do(func() {
		if cache := binCacheDir(); cache != "" {
			if buildErr = buildCachedTestBinaries(cache); buildErr == nil {
				return
			}
			tb.Logf("not reusing binaries in %s: %v", cache, buildErr)
		}
		buildErr = buildTestBinaries(dir)
	})
	if buildErr != nil {
		tb.Fatal(buildErr)
	}
	if binariesCache.Dir == dir {
		return binariesCache
	}
	ts, err := binariesCache.Tailscale.CopyTo(dir)
	if err != nil {
		tb.Fatalf("copying tailscale binary: %v", err)
	}
	tsd, err := binariesCache.Tailscaled.CopyTo(dir)
	if err != nil {
		tb.Fatalf("copying tailscaled binary: %v", err)
	}
	return &Binaries{
		Dir:        dir,
		Tailscale:  ts,
		Tailscaled: tsd,
	}
}

var (
	buildOnce     sync.Once
	buildErr      error
	binariesCache *Binaries
)

// binCacheDir returns a directory in which to build cmd/tailscale and
// cmd/tailscaled for reuse by later test processes, or "" to build them
// into the first test's temp dir instead.
//
// Building costs seconds even when every package is in the build cache, as
// the go command doesn't cache linked binaries, and test runners that run
// each test in its own process (such as gotst) pay that for every test.
// Installing into the same directory as before lets "go install" skip
// relinking binaries that are up to date. That leaves files behind, so
// it's only done on ephemeral build VMs, which have a marker file in their
// home directory, or with $TS_INTEGRATION_BIN_CACHE naming the directory to
// use. Binaries for each GOOS, GOARCH, race mode, and checkout get their own
// subdirectory, so they don't keep replacing each other.
func binCacheDir() string {
	base := os.Getenv("TS_INTEGRATION_BIN_CACHE")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return ""
		}
		if _, err := os.Stat(filepath.Join(home, ".is-ephemeral-build-vm")); err != nil {
			return ""
		}
		cache, err := os.UserCacheDir()
		if err != nil {
			return ""
		}
		base = filepath.Join(cache, "tailscale-integration-bins")
	}
	key := runtime.GOOS + "_" + runtime.GOARCH
	if version.IsRace() {
		key += "_race"
	}
	if root := moduleRoot(); root != "" {
		sum := sha256.Sum256([]byte(root))
		key += "_" + hex.EncodeToString(sum[:6])
	}
	return filepath.Join(base, key)
}

// moduleRoot returns the directory of the go.mod file enclosing the
// current directory, or "" if there isn't one.
func moduleRoot() string {
	dir, err := os.Getwd()
	if err != nil {
		return ""
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return ""
		}
		dir = parent
	}
}

// buildCachedTestBinaries is buildTestBinaries for the shared directory
// dir, from binCacheDir. It holds a lock on dir while building and opening
// the binaries, so that concurrent test processes build them only once and
// each opens complete binaries.
func buildCachedTestBinaries(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	unlock, err := lockFile(filepath.Join(dir, ".lock"))
	if err != nil {
		return err
	}
	defer unlock()
	return buildTestBinaries(dir)
}

// buildTestBinaries builds tailscale and tailscaled.
// On success, it initializes [binariesCache].
func buildTestBinaries(dir string) error {
	getBinaryInfo := func(name string) (BinaryInfo, error) {
		bi := BinaryInfo{Path: filepath.Join(dir, name+exe())}
		fi, err := os.Stat(bi.Path)
		if err != nil {
			return BinaryInfo{}, fmt.Errorf("stat %q: %v", bi.Path, err)
		}
		bi.Size = fi.Size()

		switch runtime.GOOS {
		case "windows":
			bi.Contents, err = os.ReadFile(bi.Path)
			if err != nil {
				return BinaryInfo{}, fmt.Errorf("read %q: %v", bi.Path, err)
			}
		default:
			bi.FD, err = os.OpenFile(bi.Path, os.O_RDONLY, 0)
			if err != nil {
				return BinaryInfo{}, fmt.Errorf("open %q: %v", bi.Path, err)
			}
			bi.FDMu = new(sync.Mutex)
			// Note: bi.FD is copied around between tests but never closed, by
			// design. It will be closed when the process exits, and that will
			// close the inode that we're copying the bytes from for each test.
		}
		return bi, nil
	}
	err := build(dir, "tailscale.com/cmd/tailscaled", "tailscale.com/cmd/tailscale")
	if err != nil {
		return err
	}
	b := &Binaries{
		Dir: dir,
	}
	b.Tailscale, err = getBinaryInfo("tailscale")
	if err != nil {
		return err
	}
	b.Tailscaled, err = getBinaryInfo("tailscaled")
	if err != nil {
		return err
	}
	binariesCache = b
	return nil
}

func build(outDir string, targets ...string) error {
	goBin, err := findGo()
	if err != nil {
		return err
	}
	cmd := exec.Command(goBin, "install")
	if version.IsRace() {
		cmd.Args = append(cmd.Args, "-race")
	}
	cmd.Args = append(cmd.Args, targets...)
	cmd.Env = append(os.Environ(), "GOARCH="+runtime.GOARCH, "GOBIN="+outDir)
	errOut, err := cmd.CombinedOutput()
	if err == nil {
		return nil
	}
	if strings.Contains(string(errOut), "when GOBIN is set") {
		// Fallback slow path for cross-compiled binaries.
		for _, target := range targets {
			outFile := filepath.Join(outDir, path.Base(target)+exe())
			cmd := exec.Command(goBin, "build", "-o", outFile)
			if version.IsRace() {
				cmd.Args = append(cmd.Args, "-race")
			}
			cmd.Args = append(cmd.Args, target)
			cmd.Env = append(os.Environ(), "GOARCH="+runtime.GOARCH)
			if errOut, err := cmd.CombinedOutput(); err != nil {
				return fmt.Errorf("failed to build %v with %v: %v, %s", target, goBin, err, errOut)
			}
		}
		return nil
	}
	return fmt.Errorf("failed to build %v with %v: %v, %s", targets, goBin, err, errOut)
}

func findGo() (string, error) {
	// Go 1.19 attempted to be helpful by prepending $PATH with GOROOT/bin based
	// on the executed go binary when invoked using `go test` or `go generate`,
	// however, this doesn't cover cases when run otherwise, such as via `go run`.
	// runtime.GOROOT() may often be empty these days, so the safe thing to do
	// here is, in order:
	// 1. Look for a go binary in $PATH[0].
	// 2. Look for a go binary in runtime.GOROOT()/bin if runtime.GOROOT() is non-empty.
	// 3. Look for a go binary in $PATH.

	// For tests we want to run as root on GitHub actions, we run with -exec=sudo,
	// but that results in this test running with a different PATH and picking the
	// wrong Go. So hard code the GitHub Actions case.
	if os.Getuid() == 0 && os.Getenv("GITHUB_ACTIONS") == "true" {
		const sudoGithubGo = "/home/runner/.cache/tailscale-go/bin/go"
		if _, err := os.Stat(sudoGithubGo); err == nil {
			return sudoGithubGo, nil
		}
	}

	paths := strings.FieldsFunc(os.Getenv("PATH"), func(r rune) bool { return os.IsPathSeparator(uint8(r)) })
	if len(paths) > 0 {
		candidate := filepath.Join(paths[0], "go"+exe())
		if path, err := exec.LookPath(candidate); err == nil {
			return path, err
		}
	}

	if runtime.GOROOT() != "" {
		candidate := filepath.Join(runtime.GOROOT(), "bin", "go"+exe())
		if path, err := exec.LookPath(candidate); err == nil {
			return path, err
		}
	}

	return exec.LookPath("go")
}

func exe() string {
	if runtime.GOOS == "windows" {
		return ".exe"
	}
	return ""
}

// RunDERPAndSTUN runs a local DERP and STUN server for tests, returning the derpMap
// that clients should use. This creates resources that must be cleaned up with the
// returned cleanup function.
func RunDERPAndSTUN(t testing.TB, logf logger.Logf, ipAddress string) (derpMap *tailcfg.DERPMap) {
	t.Helper()

	d := derpserver.New(key.NewNode(), logf)

	ln, err := net.Listen("tcp", net.JoinHostPort(ipAddress, "0"))
	if err != nil {
		t.Fatal(err)
	}

	// Wrap with WebSocket support so browser-WASM (cmd/tsconnect) clients,
	// which can only reach DERP via WebSocket, can use this same server.
	handler := derpserver.AddWebSocketSupport(d, derpserver.Handler(d))
	httpsrv := httptest.NewUnstartedServer(handler)
	httpsrv.Listener.Close()
	httpsrv.Listener = ln
	httpsrv.Config.ErrorLog = logger.StdLogger(logf)
	httpsrv.Config.TLSNextProto = make(map[string]func(*http.Server, *tls.Conn, http.Handler))
	httpsrv.StartTLS()

	stunAddr, stunCleanup := stuntest.ServeWithPacketListener(t, nettype.Std{})

	m := &tailcfg.DERPMap{
		Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
			1: {
				RegionID:   1,
				RegionCode: "test",
				Nodes: []*tailcfg.DERPNode{
					{
						Name:             "t1",
						RegionID:         1,
						HostName:         ipAddress,
						IPv4:             ipAddress,
						IPv6:             "none",
						STUNPort:         stunAddr.Port,
						DERPPort:         httpsrv.Listener.Addr().(*net.TCPAddr).Port,
						InsecureForTests: true,
						STUNTestIP:       ipAddress,
					},
				},
			},
		},
	}

	t.Logf("DERP httpsrv listener: %v", httpsrv.Listener.Addr())

	t.Cleanup(func() {
		httpsrv.CloseClientConnections()
		httpsrv.Close()
		d.Close()
		stunCleanup()
		ln.Close()
	})

	return m
}

// LogCatcher is a minimal logcatcher for the logtail upload client.
type LogCatcher struct {
	mu     sync.Mutex
	logf   logger.Logf
	buf    bytes.Buffer
	gotErr error
	reqs   int
	raw    bool // indicates whether to store the raw JSON logs uploaded, instead of just the text

	nodeWriters map[string]io.Writer // by /node/<key> upload path, for nodes with no stderr to read
	unexpected  []string             // log lines containing "[unexpected]"
}

// UseLogf makes the logcatcher implementation use a given logf function
// to dump all logs to.
func (lc *LogCatcher) UseLogf(fn logger.Logf) {
	lc.mu.Lock()
	defer lc.mu.Unlock()
	lc.logf = fn
}

// StoreRawJSON instructs lc to save the raw JSON uploads, rather than just the text.
func (lc *LogCatcher) StoreRawJSON() {
	lc.mu.Lock()
	defer lc.mu.Unlock()
	lc.raw = true
}

func (lc *LogCatcher) logsContains(sub mem.RO) bool {
	lc.mu.Lock()
	defer lc.mu.Unlock()
	return mem.Contains(mem.B(lc.buf.Bytes()), sub)
}

// unexpectedLines returns the captured log lines that contain
// "[unexpected]", which tailscaled uses to flag conditions that
// should never happen.
func (lc *LogCatcher) unexpectedLines() []string {
	lc.mu.Lock()
	defer lc.mu.Unlock()
	return lc.unexpected
}

func (lc *LogCatcher) numRequests() int {
	lc.mu.Lock()
	defer lc.mu.Unlock()
	return lc.reqs
}

func (lc *LogCatcher) logsString() string {
	lc.mu.Lock()
	defer lc.mu.Unlock()
	return lc.buf.String()
}

// Reset clears the buffered logs from memory.
func (lc *LogCatcher) Reset() {
	lc.mu.Lock()
	defer lc.mu.Unlock()
	lc.buf.Reset()
}

// nodePath returns a log target path whose uploaded log lines lc also writes to w.
func (lc *LogCatcher) nodePath(w io.Writer) string {
	lc.mu.Lock()
	defer lc.mu.Unlock()
	if lc.nodeWriters == nil {
		lc.nodeWriters = make(map[string]io.Writer)
	}
	key := strconv.Itoa(len(lc.nodeWriters))
	lc.nodeWriters[key] = w
	return "/node/" + key
}

// nodeWriter returns the writer that nodePath registered for key, or nil.
func (lc *LogCatcher) nodeWriter(key string) io.Writer {
	lc.mu.Lock()
	defer lc.mu.Unlock()
	return lc.nodeWriters[key]
}

func (lc *LogCatcher) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// POST [/node/<key>]/c/<collection-name>/<private-ID>
	if r.Method != "POST" {
		log.Printf("bad logcatcher method: %v", r.Method)
		http.Error(w, "only POST is supported", 400)
		return
	}
	path, nodeKey := r.URL.Path, ""
	if rest, ok := strings.CutPrefix(path, "/node/"); ok {
		nodeKey, path, _ = strings.Cut(rest, "/")
		path = "/" + path
	}
	pathParts := strings.Split(strings.TrimPrefix(path, "/c/"), "/")
	if len(pathParts) != 2 {
		log.Printf("bad logcatcher path: %q", r.URL.Path)
		http.Error(w, "bad URL", 400)
		return
	}
	// collectionName := pathPaths[0]
	privID, err := logid.ParsePrivateID(pathParts[1])
	if err != nil {
		log.Printf("bad log ID: %q: %v", r.URL.Path, err)
	}

	bodyBytes, err := io.ReadAll(r.Body)
	if err != nil {
		log.Printf("http.Request.Body.Read: %v", err)
		return
	}
	if r.Header.Get("Content-Encoding") == "zstd" {
		bodyBytes, err = zstdframe.AppendDecode(nil, bodyBytes)
		if err != nil {
			log.Printf("zstdframe.AppendDecode: %v", err)
			http.Error(w, err.Error(), 400)
			return
		}
	}

	type Entry struct {
		Logtail struct {
			ClientTime time.Time `json:"client_time"`
			ServerTime time.Time `json:"server_time"`
			Error      struct {
				BadData string `json:"bad_data"`
			} `json:"error"`
		} `json:"logtail"`
		Text string `json:"text"`
	}
	var jreq []Entry
	if len(bodyBytes) > 0 && bodyBytes[0] == '[' {
		err = json.Unmarshal(bodyBytes, &jreq)
	} else {
		var ent Entry
		err = json.Unmarshal(bodyBytes, &ent)
		jreq = append(jreq, ent)
	}

	if nw := lc.nodeWriter(nodeKey); nw != nil && err == nil {
		// Outside lc.mu, since the node's log line hooks run inside Write.
		var out bytes.Buffer
		for _, ent := range jreq {
			if text := strings.TrimSpace(ent.Text); text != "" {
				fmt.Fprintf(&out, "%s\n", text)
			}
		}
		nw.Write(out.Bytes())
	}

	lc.mu.Lock()
	defer lc.mu.Unlock()
	lc.reqs++
	if lc.gotErr == nil && err != nil {
		lc.gotErr = err
	}
	if err != nil {
		fmt.Fprintf(&lc.buf, "error from %s of %#q: %v\n", r.Method, bodyBytes, err)
		if lc.logf != nil {
			lc.logf("error from %s of %#q: %v\n", r.Method, bodyBytes, err)
		}
	} else {
		id := privID.Public().String()[:3] // good enough for integration tests
		for _, ent := range jreq {
			if strings.Contains(ent.Text, "[unexpected]") {
				lc.unexpected = append(lc.unexpected, strings.TrimSpace(ent.Text))
			}
			if lc.raw {
				lc.buf.Write(bodyBytes)
				continue
			}
			fmt.Fprintf(&lc.buf, "%s\n", strings.TrimSpace(ent.Text))
			if lc.logf != nil {
				lc.logf("logcatch:%s: %s", id, strings.TrimSpace(ent.Text))
			}
		}
	}
	w.WriteHeader(200) // must have no content, but not a 204
}

// TestEnv contains the test environment (set of servers) used by one
// or more nodes.
type TestEnv struct {
	t                      testing.TB
	cli                    string
	daemon                 string
	loopbackPort           *int
	neverDirectUDP         bool
	relayServerUseLoopback bool

	LogCatcher       *LogCatcher
	LogCatcherServer *httptest.Server

	Control       *testcontrol.Server
	ControlServer *httptest.Server

	TrafficTrap       *trafficTrap
	TrafficTrapServer *httptest.Server
}

// ControlURL returns e.ControlServer.URL, panicking if it's the empty string,
// which it should never be in tests.
func (e *TestEnv) ControlURL() string {
	s := e.ControlServer.URL
	if s == "" {
		panic("control server not set")
	}
	return s
}

// TestEnvOpt represents an option that can be passed to NewTestEnv.
type TestEnvOpt interface {
	ModifyTestEnv(*TestEnv)
}

// ConfigureControl is a test option that configures the test control server.
type ConfigureControl func(*testcontrol.Server)

func (f ConfigureControl) ModifyTestEnv(te *TestEnv) {
	f(te.Control)
}

// NewTestEnv starts a bunch of services and returns a new test environment.
// NewTestEnv arranges for the environment's resources to be cleaned up on exit.
func NewTestEnv(t testing.TB, opts ...TestEnvOpt) *TestEnv {
	derpMap := RunDERPAndSTUN(t, logger.Discard, "127.0.0.1")
	logc := new(LogCatcher)
	control := &testcontrol.Server{
		Logf:    logger.WithPrefix(t.Logf, "testcontrol: "),
		DERPMap: derpMap,
	}
	control.HTTPTestServer = httptest.NewUnstartedServer(control)
	trafficTrap := new(trafficTrap)
	binaries := GetBinaries(t)
	e := &TestEnv{
		t:                 t,
		cli:               binaries.Tailscale.Path,
		daemon:            binaries.Tailscaled.Path,
		LogCatcher:        logc,
		LogCatcherServer:  httptest.NewServer(logc),
		Control:           control,
		ControlServer:     control.HTTPTestServer,
		TrafficTrap:       trafficTrap,
		TrafficTrapServer: httptest.NewServer(trafficTrap),
	}
	for _, o := range opts {
		o.ModifyTestEnv(e)
	}
	control.HTTPTestServer.Start()
	t.Cleanup(func() {
		// Shut down e.
		if err := e.TrafficTrap.Err(); err != nil {
			e.t.Errorf("traffic trap: %v", err)
			e.t.Logf("logs: %s", e.LogCatcher.logsString())
		}
		for _, line := range e.LogCatcher.unexpectedLines() {
			e.t.Errorf("tailscaled logged: %s", line)
		}
		e.LogCatcherServer.Close()
		e.TrafficTrapServer.Close()
		e.ControlServer.Close()
	})
	t.Logf("control URL: %v", e.ControlURL())
	return e
}

// TestNode is a machine with a tailscale & tailscaled.
// Currently, the test is simplistic and user==node==machine.
// That may grow complexity later to test more.
type TestNode struct {
	env              *TestEnv
	tailscaledParser *nodeOutputParser

	dir          string // temp dir for sock & state
	configFile   string // or empty for none
	syspolicy    map[pkey.Key]any
	sockFile     string
	stateFile    string
	upFlagGOOS   string // if non-empty, sets TS_DEBUG_UP_FLAG_GOOS for cmd/tailscale CLI
	logTarget    string // if non-empty, sets TS_LOG_TARGET instead of the log catcher's URL
	encryptState bool
	allowUpdates bool
	tunMode      bool // TUN rather than userspace networking
	daemonArgs   []string

	mu        sync.Mutex
	onLogLine []func([]byte)
	lc        *local.Client
}

// writeBlankEnvFile writes an empty env file for the node and returns its path.
func (n *TestNode) writeBlankEnvFile() string {
	t := n.env.t
	t.Helper()
	path := filepath.Join(n.dir, "tailscaled-env.txt")
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatalf("writing %s: %v", path, err)
	}
	return path
}

// writeSyspolicy writes the node's syspolicy settings to path as JSON.
func (n *TestNode) writeSyspolicy(path string) {
	t := n.env.t
	t.Helper()
	b, err := json.Marshal(n.syspolicy)
	if err != nil {
		t.Fatalf("encoding syspolicy: %v", err)
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatalf("writing %s: %v", path, err)
	}
}

// TestNodeOpt represents an option that can be passed to NewTestNode.
type TestNodeOpt interface {
	modifyTestNode(*TestNode)
}

type tunModeOpt bool

func (o tunModeOpt) modifyTestNode(n *TestNode) { n.tunMode = bool(o) }

// TUNMode specifies whether TUN or userspace networking mode should be used
// by the node. Currently, only one node can run in TUN mode at a time.
// On Windows, TUN mode currently requires running as a service.
func TUNMode(v bool) TestNodeOpt { return tunModeOpt(v) }

type daemonArgsOpt []string

func (o daemonArgsOpt) modifyTestNode(n *TestNode) { n.daemonArgs = append(n.daemonArgs, o...) }

func daemonArgs(args ...string) TestNodeOpt { return daemonArgsOpt(args) }

// tunSlot is the node running in TUN mode, or nil, as a host has room for only one.
var tunSlot syncs.AtomicValue[*TestNode]

// defaultTUNMode reports whether a node should run in TUN mode unless told otherwise.
func defaultTUNMode() bool {
	return runtime.GOOS == "windows" && *runWindowsServiceTests && tunSlot.Load() == nil
}

// takeTUNSlot claims the sole TUN-mode slot for n, failing the test if it's taken.
func takeTUNSlot(t testing.TB, n *TestNode) {
	t.Helper()
	if runtime.GOOS == "windows" && !*runWindowsServiceTests {
		t.Skip("TUN mode requires running as a Windows service (re-run with --run-windows-service-tests)")
	}
	if !tunSlot.CompareAndSwap(nil, n) {
		t.Fatal("only one node can run in TUN mode at a time")
	}
	t.Cleanup(n.releaseTUNSlot)
}

// releaseTUNSlot frees the TUN-mode slot so a later node in the test can take it.
func (n *TestNode) releaseTUNSlot() {
	tunSlot.CompareAndSwap(n, nil)
}

// NewTestNode allocates a temp directory for a new test node.
// The node is not started automatically.
func NewTestNode(t *testing.T, env *TestEnv, opts ...TestNodeOpt) *TestNode {
	dir := t.TempDir()
	n := &TestNode{
		env:     env,
		dir:     dir,
		tunMode: defaultTUNMode(),
	}
	for _, o := range opts {
		o.modifyTestNode(n)
	}
	if n.tunMode {
		takeTUNSlot(t, n)
	}

	n.stateFile = filepath.Join(dir, "tailscaled.state") // matches what cmd/tailscaled uses
	switch {
	case runtime.GOOS != "windows":
		n.sockFile = filepath.Join(dir, "tailscale.sock")
		if len(n.sockFile) >= 104 {
			// Maximum length for a unix socket on darwin. Try something else.
			sockFile := filepath.Join(os.TempDir(), rands.HexString(8)+".sock")
			n.sockFile = sockFile
			t.Cleanup(func() { os.Remove(sockFile) })
		}
	case n.tunMode:
		// A LocalSystem service ignores --socket and --statedir.
		n.sockFile = paths.DefaultTailscaledSocket()
		n.stateFile = paths.DefaultTailscaledStateFile()
	default:
		// safesocket on Windows needs a named pipe, not a file path.
		n.sockFile = `\\.\pipe\tailscale-test-` + rands.HexString(8)
	}

	// Look for a data race or crash.
	// Once we see the start marker, start logging the rest.
	var sawRace bool
	var sawPanic bool
	var failed bool
	n.addLogLineHook(func(line []byte) {
		lineB := mem.B(line)
		if mem.Contains(lineB, mem.S("DEBUG-ADDR=")) {
			t.Log(strings.TrimSpace(string(line)))
		}
		if mem.Contains(lineB, mem.S("WARNING: DATA RACE")) {
			sawRace = true
		}
		if mem.HasPrefix(lineB, mem.S("panic: ")) || mem.HasPrefix(lineB, mem.S("fatal error: ")) {
			sawPanic = true
		}
		if sawRace || sawPanic {
			if !failed {
				failed = true
				// Fail here, since the Windows service restarts a crashed tailscaled.
				t.Error("tailscaled crashed or hit a data race, its output follows")
			}
			t.Logf("%s", line)
		}
	})

	return n
}

func (n *TestNode) LocalClient() *local.Client {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.lc == nil {
		tr := &http.Transport{}
		n.lc = &local.Client{
			Socket:        n.sockFile,
			UseSocketOnly: true,
		}
		n.env.t.Cleanup(tr.CloseIdleConnections)
	}
	return n.lc
}

func (n *TestNode) diskPrefs() *ipn.Prefs {
	t := n.env.t
	t.Helper()
	if _, err := os.ReadFile(n.stateFile); err != nil {
		t.Fatalf("reading prefs: %v", err)
	}
	fs, err := store.New(nil, n.stateFile)
	if err != nil {
		t.Fatalf("reading prefs, NewFileStore: %v", err)
	}
	if runtime.GOOS == "windows" && !*windowsUnattended {
		// Without --unattended the prefs go to the CLI user's own profile, which needs a Windows SID.
		u, err := user.Current()
		if err != nil {
			t.Fatalf("reading prefs, user.Current: %v", err)
		}
		p, err := ipnlocal.ReadDefaultUserPrefsForTest(t.Logf, fs, ipn.WindowsUserID(u.Uid))
		if err != nil {
			t.Fatalf("reading prefs, ReadDefaultUserPrefsForTest: %v", err)
		}
		return p.AsStruct()
	}
	p, err := ipnlocal.ReadStartupPrefsForTest(t.Logf, fs)
	if err != nil {
		t.Fatalf("reading prefs, ReadDiskPrefsForTest: %v", err)
	}
	return p.AsStruct()
}

// AwaitResponding waits for n's tailscaled to be up enough to be
// responding, but doesn't wait for any particular state.
func (n *TestNode) AwaitResponding() {
	t := n.env.t
	t.Helper()
	n.AwaitListening()

	st := n.MustStatus()
	t.Logf("Status: %s", st.BackendState)

	if err := tstest.WaitFor(20*time.Second, func() error {
		const sub = `Program starting: `
		if !n.env.LogCatcher.logsContains(mem.S(sub)) {
			return fmt.Errorf("log catcher didn't see %#q; got %s", sub, n.env.LogCatcher.logsString())
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// addLogLineHook registers a hook f to be called on each tailscaled
// log line output.
func (n *TestNode) addLogLineHook(f func([]byte)) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.onLogLine = append(n.onLogLine, f)
}

// socks5AddrChan returns a channel that receives the address (e.g. "localhost:23874")
// of the node's SOCKS5 listener, once started.
func (n *TestNode) socks5AddrChan() <-chan string {
	ch := make(chan string, 1)
	n.addLogLineHook(func(line []byte) {
		const sub = "SOCKS5 listening on "
		i := mem.Index(mem.B(line), mem.S(sub))
		if i == -1 {
			return
		}
		addr := strings.TrimSpace(string(line)[i+len(sub):])
		select {
		case ch <- addr:
		default:
		}
	})
	return ch
}

func (n *TestNode) AwaitSocksAddr(ch <-chan string) string {
	t := n.env.t
	t.Helper()
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	select {
	case v := <-ch:
		return v
	case <-timer.C:
		t.Fatal("timeout waiting for node to log its SOCK5 listening address")
		panic("unreachable")
	}
}

// nodeOutputParser parses stderr of tailscaled processes, calling the
// per-line callbacks previously registered via
// testNode.addLogLineHook.
type nodeOutputParser struct {
	allBuf      bytes.Buffer
	pendLineBuf bytes.Buffer
	n           *TestNode
}

func (op *nodeOutputParser) Write(p []byte) (n int, err error) {
	tn := op.n
	tn.mu.Lock()
	defer tn.mu.Unlock()

	op.allBuf.Write(p)
	n, err = op.pendLineBuf.Write(p)
	op.parseLinesLocked()
	return
}

func (op *nodeOutputParser) parseLinesLocked() {
	n := op.n
	buf := op.pendLineBuf.Bytes()
	for len(buf) > 0 {
		nl := bytes.IndexByte(buf, '\n')
		if nl == -1 {
			break
		}
		line := buf[:nl+1]
		buf = buf[nl+1:]

		for _, f := range n.onLogLine {
			f(line)
		}
	}
	if len(buf) == 0 {
		op.pendLineBuf.Reset()
	} else {
		io.CopyN(io.Discard, &op.pendLineBuf, int64(op.pendLineBuf.Len()-len(buf)))
	}
}

type Daemon struct {
	Process *os.Process

	// node is the daemon's node, whose TUN slot MustCleanShutdown releases.
	node *TestNode

	// svc is set when the daemon is a Windows service (no owned Process);
	// MustCleanShutdown then stops it via the SCM.
	svc *TestNode
}

func (d *Daemon) MustCleanShutdown(t testing.TB) {
	defer d.node.releaseTUNSlot()
	if d.svc != nil {
		// A service is stopped via the SCM, not by interrupting its process.
		d.svc.stopService()
	} else if err := interruptProcess(d.Process); err != nil {
		t.Errorf("interrupting tailscaled: %v; killing", err)
		d.Process.Kill()
	}
	type waitResult struct {
		ps  *os.ProcessState
		err error
	}
	done := make(chan waitResult, 1)
	go func() {
		ps, err := d.Process.Wait()
		done <- waitResult{ps, err}
	}()
	select {
	case got := <-done:
		if got.err != nil {
			t.Fatalf("tailscaled Wait: %v", got.err)
		}
		if got.ps.ExitCode() != 0 {
			t.Errorf("tailscaled ExitCode = %d; want 0", got.ps.ExitCode())
		}
	case <-time.After(30 * time.Second):
		t.Error("tailscaled did not exit within 30s of being asked to stop; killing")
		d.Process.Kill()
		<-done
	}
}

// awaitTailscaledRunnable tries to run `tailscaled --version` until it
// works. It began as a workaround for mysterious ETXTBSY errors on
// GitHub Actions (https://github.com/tailscale/tailscale/issues/15868),
// whose cause is now understood and fixed (see [BinaryInfo.writeCopy]).
// It remains as cheap insurance against any other transient exec
// failure.
func (n *TestNode) awaitTailscaledRunnable() error {
	t := n.env.t
	t.Helper()
	if err := tstest.WaitFor(10*time.Second, func() error {
		out, err := exec.Command(n.env.daemon, "--version").CombinedOutput()
		if err == nil {
			return nil
		}
		t.Logf("error running tailscaled --version: %v, %s", err, out)
		return err
	}); err != nil {
		return fmt.Errorf("gave up trying to run tailscaled: %v", err)
	}
	return nil
}

// daemonEnv returns the extra environment variables to use when starting tailscaled.
// The ipnGOOS argument overrides [envknob.GOOS].
func (n *TestNode) daemonEnv(ipnGOOS string) []string {
	env := []string{
		"TS_DEBUG_PERMIT_HTTP_C2N=1",
		"TS_LOG_TARGET=" + cmp.Or(n.logTarget, n.env.LogCatcherServer.URL),
		"HTTP_PROXY=" + n.env.TrafficTrapServer.URL,
		"HTTPS_PROXY=" + n.env.TrafficTrapServer.URL,
		"TS_DEBUG_FAKE_GOOS=" + ipnGOOS,
		"TS_LOGS_DIR=" + n.dir,
		"TS_NETCHECK_GENERATE_204_URL=" + n.env.ControlServer.URL + "/generate_204",
		"TS_ASSUME_NETWORK_UP_FOR_TEST=1", // don't pause control client in airplane mode (no wifi, etc)
		"TS_PANIC_IF_HIT_MAIN_CONTROL=1",
		"TS_DISABLE_PORTMAPPER=1", // shouldn't be needed; test is all localhost
		"TS_DEBUG_LOG_RATE=all",
		"IN_TS_TEST=1", // upload logs immediately, so the LogCatcher sees them before the test ends; skip external network probes
	}
	if n.allowUpdates {
		env = append(env, "TS_TEST_ALLOW_AUTO_UPDATE=1")
	}
	if n.env.loopbackPort != nil {
		env = append(env, "TS_DEBUG_NETSTACK_LOOPBACK_PORT="+strconv.Itoa(*n.env.loopbackPort))
	}
	if n.env.neverDirectUDP {
		env = append(env, "TS_DEBUG_NEVER_DIRECT_UDP=1")
	}
	if n.env.relayServerUseLoopback {
		env = append(env, "TS_DEBUG_RELAY_SERVER_ADDRS=::1,127.0.0.1")
	}
	if version.IsRace() {
		env = append(env, "GORACE=halt_on_error=1")
	}
	return env
}

// StartDaemon starts the node's tailscaled, failing if it fails to start.
// StartDaemon ensures that the process will exit when the test completes.
func (n *TestNode) StartDaemon() *Daemon {
	return n.StartDaemonAsIPNGOOS(runtime.GOOS)
}

func (n *TestNode) StartDaemonAsIPNGOOS(ipnGOOS string) *Daemon {
	t := n.env.t

	if err := n.awaitTailscaledRunnable(); err != nil {
		t.Fatalf("awaitTailscaledRunnable: %v", err)
	}

	if runtime.GOOS == "windows" && n.tunMode {
		n.tailscaledParser = &nodeOutputParser{n: n}
		// The service has no stderr to read, so its uploaded logs feed the parser instead.
		n.logTarget = n.env.LogCatcherServer.URL + n.env.LogCatcher.nodePath(n.tailscaledParser)
		return n.startWindowsServiceDaemon()
	}

	cmd := exec.Command(n.env.daemon)
	cmd.Args = append(cmd.Args,
		"--statedir="+n.dir,
		"--socket="+n.sockFile,
		"--socks5-server=localhost:0",
		"--debug=localhost:0",
	)
	if runtime.GOOS == "windows" {
		// On Windows, tailscaled defaults to a fixed port (41641).
		// Force a random port to avoid collisions when running multiple test nodes.
		cmd.Args = append(cmd.Args, "--port=0")
		// The test's per-node pipe isn't under the administrators-only
		// prefix that tailscaled otherwise insists on.
		cmd.Args = append(cmd.Args, "--windows-mode=dev")
	}
	if *verboseTailscaled {
		cmd.Args = append(cmd.Args, "-verbose=2")
	}
	if !n.tunMode {
		cmd.Args = append(cmd.Args,
			"--tun=userspace-networking",
		)
	}
	if n.configFile != "" {
		cmd.Args = append(cmd.Args, "--config="+n.configFile)
	}
	var syspolicyFile string
	if n.syspolicy != nil {
		syspolicyFile = filepath.Join(n.dir, "syspolicy.json")
		n.writeSyspolicy(syspolicyFile)
	}
	// An empty --syspolicy-file stops tailscaled from reading the machine-wide policy file.
	cmd.Args = append(cmd.Args, "--syspolicy-file="+syspolicyFile)
	if n.encryptState {
		cmd.Args = append(cmd.Args, "--encrypt-state")
	}
	cmd.Args = append(cmd.Args, n.daemonArgs...)
	cmd.Env = append(os.Environ(), n.daemonEnv(ipnGOOS)...)
	n.tailscaledParser = &nodeOutputParser{n: n}
	cmd.Stderr = n.tailscaledParser
	if *verboseTailscaled {
		cmd.Stdout = os.Stdout
		cmd.Stderr = io.MultiWriter(cmd.Stderr, os.Stderr)
	}
	if runtime.GOOS == "windows" {
		// On Windows, tailscaled always reads environment variables from
		// %programdata%\Tailscale\tailscaled-env.txt if the file exists and
		// TS_DEBUG_ENV_FILE isn't set.
		//
		// Therefore, to prevent tailscaled from reading environment variables
		// from the global file, we need to point it to an empty file.
		// The environment variables to be used by the daemon are instead passed
		// via cmd.Env.
		cmd.Env = append(cmd.Env, "TS_DEBUG_ENV_FILE="+n.writeBlankEnvFile())
		setNewProcessGroup(cmd)
	} else {
		pr, pw, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { pw.Close() })
		cmd.ExtraFiles = append(cmd.ExtraFiles, pr)
		cmd.Env = append(cmd.Env, "TS_PARENT_DEATH_FD=3")
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting tailscaled: %v", err)
	}
	// Wait too: Kill only requests termination, and Windows holds the executable
	// until the process is gone. See #21099.
	t.Cleanup(func() {
		cmd.Process.Kill()
		cmd.Process.Wait()
	})
	// This checks ipnGOOS, since a fake-Windows node also disconnects once the CLI exits.
	if ipnGOOS == "windows" && !*windowsUnattended {
		n.watchIPNBusLikeGUI()
	}
	return &Daemon{
		Process: cmd.Process,
		node:    n,
	}
}

// watchIPNBusLikeGUI keeps an IPN bus watcher open for the rest of the test, as the GUI does.
func (n *TestNode) watchIPNBusLikeGUI() {
	t := n.env.t
	t.Helper()
	var w *local.IPNBusWatcher
	if err := tstest.WaitFor(90*time.Second, func() (err error) {
		w, err = n.LocalClient().WatchIPNBus(t.Context(), 0)
		return err
	}); err != nil {
		t.Fatalf("watching IPN bus: %v", err)
	}
	t.Cleanup(func() { w.Close() })
	go func() {
		for {
			if _, err := w.Next(); err != nil {
				return
			}
		}
	}()
}

func (n *TestNode) MustUp(extraArgs ...string) {
	t := n.env.t
	t.Helper()
	args := []string{
		"up",
		"--login-server=" + n.env.ControlURL(),
		"--reset",
	}
	args = append(args, extraArgs...)
	cmd := n.Tailscale(args...)
	t.Logf("Running %v ...", cmd)
	cmd.Stdout = nil // in case --verbose-tailscale was set
	cmd.Stderr = nil // in case --verbose-tailscale was set
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("up: %v, %v", string(b), err)
	}
}

func (n *TestNode) MustDown() {
	t := n.env.t
	t.Logf("Running down ...")
	if err := n.Tailscale("down", "--accept-risk=all").Run(); err != nil {
		t.Fatalf("down: %v", err)
	}

	// The tailscale down command is asynchronous, so it returns early.
	// Wait for tailscaled to drop its connection before continuing.
	if err := tstest.WaitFor(time.Second, func() error {
		if err := t.Context().Err(); err != nil {
			return err
		}
		if c := n.env.Control.InServeMap(); c != 0 {
			return fmt.Errorf("%d connections remaining in serve map", c)
		}
		return nil
	}); err != nil {
		t.Fatalf("tailscale down: %v", err)
	}
}

func (n *TestNode) MustLogOut() {
	t := n.env.t
	t.Logf("Running logout ...")
	if err := n.Tailscale("logout").Run(); err != nil {
		t.Fatalf("logout: %v", err)
	}
}

func (n *TestNode) Ping(otherNode *TestNode) error {
	t := n.env.t
	ip := otherNode.AwaitIP4().String()
	t.Logf("Running ping %v (from %v)...", ip, n.AwaitIP4())
	return n.Tailscale("ping", "--timeout=1s", ip).Run()
}

// AwaitListening waits for the tailscaled to be serving local clients
// over its localhost IPC mechanism. (Unix socket, etc)
func (n *TestNode) AwaitListening() {
	t := n.env.t
	if err := tstest.WaitFor(20*time.Second, func() (err error) {
		c, err := safesocket.ConnectContext(context.Background(), n.sockFile)
		if err == nil {
			c.Close()
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func (n *TestNode) AwaitIPs() []netip.Addr {
	t := n.env.t
	t.Helper()
	var addrs []netip.Addr
	if err := tstest.WaitFor(20*time.Second, func() error {
		cmd := n.Tailscale("ip")
		cmd.Stdout = nil // in case --verbose-tailscale was set
		cmd.Stderr = nil // in case --verbose-tailscale was set
		out, err := cmd.Output()
		if err != nil {
			return err
		}
		ips := string(out)
		ipslice := strings.Fields(ips)
		addrs = make([]netip.Addr, len(ipslice))

		for i, ip := range ipslice {
			netIP, err := netip.ParseAddr(ip)
			if err != nil {
				t.Fatal(err)
			}
			addrs[i] = netIP
		}
		return nil
	}); err != nil {
		t.Fatalf("awaiting an IP address: %v", err)
	}
	if len(addrs) == 0 {
		t.Fatalf("returned IP address was blank")
	}
	return addrs
}

// AwaitIP4 returns the IPv4 address of n.
func (n *TestNode) AwaitIP4() netip.Addr {
	t := n.env.t
	t.Helper()
	ips := n.AwaitIPs()
	return ips[0]
}

// AwaitIP6 returns the IPv6 address of n.
func (n *TestNode) AwaitIP6() netip.Addr {
	t := n.env.t
	t.Helper()
	ips := n.AwaitIPs()
	return ips[1]
}

// AwaitRunning waits for n to reach the IPN state "Running".
func (n *TestNode) AwaitRunning() {
	t := n.env.t
	t.Helper()
	n.AwaitBackendState("Running")
}

func (n *TestNode) AwaitBackendState(state string) {
	t := n.env.t
	t.Helper()
	if err := tstest.WaitFor(20*time.Second, func() error {
		st, err := n.Status()
		if err != nil {
			return err
		}
		if st.BackendState != state {
			return fmt.Errorf("in state %q; want %q", st.BackendState, state)
		}
		return nil
	}); err != nil {
		t.Fatalf("failure/timeout waiting for transition to Running status: %v", err)
	}
}

// AwaitNeedsLogin waits for n to reach the IPN state "NeedsLogin".
func (n *TestNode) AwaitNeedsLogin() {
	t := n.env.t
	t.Helper()
	if err := tstest.WaitFor(20*time.Second, func() error {
		st, err := n.Status()
		if err != nil {
			return err
		}
		if st.BackendState != "NeedsLogin" {
			return fmt.Errorf("in state %q", st.BackendState)
		}
		return nil
	}); err != nil {
		t.Fatalf("failure/timeout waiting for transition to NeedsLogin status: %v", err)
	}
}

func (n *TestNode) TailscaleForOutput(arg ...string) *exec.Cmd {
	cmd := n.Tailscale(arg...)
	cmd.Stdout = nil
	cmd.Stderr = nil
	return cmd
}

// Tailscale returns a command that runs the tailscale CLI with the provided arguments.
// It does not start the process.
func (n *TestNode) Tailscale(arg ...string) *exec.Cmd {
	isUp := len(arg) > 0 && arg[0] == "up"
	if isUp && *windowsUnattended && cmp.Or(n.upFlagGOOS, runtime.GOOS) == "windows" {
		isBareUp := len(arg) == 1
		// --unattended keeps the current profile after the CLI exits; without it
		// Windows switches to an empty background profile and the node drops to NoState.
		setsUnattended := slices.ContainsFunc(arg, func(a string) bool {
			name, _, _ := strings.Cut(a, "=")
			return name == "--unattended" || name == "-unattended"
		})
		if !isBareUp && !setsUnattended {
			arg = append(arg, "--unattended")
		}
	}
	cmd := exec.Command(n.env.cli)
	cmd.Args = append(cmd.Args, "--socket="+n.sockFile)
	cmd.Args = append(cmd.Args, arg...)
	cmd.Dir = n.dir
	cmd.Env = append(os.Environ(),
		"TS_DEBUG_UP_FLAG_GOOS="+n.upFlagGOOS,
		"TS_LOGS_DIR="+n.env.t.TempDir(),
		"SSH_CLIENT=",     // Clear SSH_CLIENT to prevent isSSHOverTailscale() false positives in tests
		"SSH_CONNECTION=", // just in case
		"SSH_AUTH_SOCK=",  // just in case
	)
	if *verboseTailscale {
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
	}
	return cmd
}

func (n *TestNode) Status() (*ipnstate.Status, error) {
	cmd := n.Tailscale("status", "--json")
	cmd.Stdout = nil // in case --verbose-tailscale was set
	cmd.Stderr = nil // in case --verbose-tailscale was set
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("running tailscale status: %v, %s", err, out)
	}
	st := new(ipnstate.Status)
	if err := json.Unmarshal(out, st); err != nil {
		return nil, fmt.Errorf("decoding tailscale status JSON: %w\njson:\n%s", err, out)
	}
	return st, nil
}

func (n *TestNode) MustStatus() *ipnstate.Status {
	tb := n.env.t
	tb.Helper()
	st, err := n.Status()
	if err != nil {
		tb.Fatal(err)
	}
	return st
}

// AwaitPeerWireGuardEstablished waits for tailscaled to report an established
// WireGuard session with the given peer on the IPN bus, and returns its state.
//
// tailscaled applies session state changes asynchronously,
// so a status read right after traffic flows may not reflect them yet.
// Call this first when a test depends on the session state.
func (n *TestNode) AwaitPeerWireGuardEstablished(peer tailcfg.StableNodeID) ipn.PeerState {
	tb := n.env.t
	tb.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	w, err := n.LocalClient().WatchIPNBus(ctx, ipn.NotifyPeerWireGuardState)
	if err != nil {
		tb.Fatalf("WatchIPNBus: %v", err)
	}
	defer w.Close()
	for {
		notify, err := w.Next()
		if err != nil {
			tb.Fatalf("waiting for an established WireGuard session with %v: %v", peer, err)
		}
		if st, ok := notify.PeerState[peer]; ok && st.PeerWireGuardState == ipn.PeerWireGuardStateEstablished {
			return st
		}
	}
}

// PublicKey returns the hex-encoded public key of this node,
// e.g. `nodekey:123456abc`
func (n *TestNode) PublicKey() string {
	tb := n.env.t
	tb.Helper()
	cmd := n.Tailscale("status", "--json")
	out, err := cmd.CombinedOutput()
	if err != nil {
		tb.Fatalf("running `tailscale status`: %v, %s", err, out)
	}

	type Self struct{ PublicKey string }
	type StatusOutput struct{ Self Self }

	var st StatusOutput
	if err := json.Unmarshal(out, &st); err != nil {
		tb.Fatalf("decoding `tailscale status` JSON: %v\njson:\n%s", err, out)
	}
	return st.Self.PublicKey
}

// TLPublicKey returns the hex-encoded tailnet lock public key of
// this node, e.g. `tlpub:123456abc`
func (n *TestNode) TLPublicKey() string {
	tb := n.env.t
	tb.Helper()
	cmd := n.Tailscale("lock", "status", "--json")
	out, err := cmd.CombinedOutput()
	if err != nil {
		tb.Fatalf("running `tailscale lock status`: %v, %s", err, out)
	}
	st := struct {
		PublicKey string `json:"PublicKey"`
	}{}
	if err := json.Unmarshal(out, &st); err != nil {
		tb.Fatalf("decoding `tailscale lock status` JSON: %v\njson:\n%s", err, out)
	}
	return st.PublicKey
}

// Deprecated: use [TestNode.TLPublicKey] instead.
func (n *TestNode) NLPublicKey() string {
	return n.TLPublicKey()
}

// trafficTrap is an HTTP proxy handler to note whether any
// HTTP traffic tries to leave localhost from tailscaled. We don't
// expect any, so any request triggers a failure.
type trafficTrap struct {
	atomicErr syncs.AtomicValue[error]
}

func (tt *trafficTrap) Err() error {
	return tt.atomicErr.Load()
}

func (tt *trafficTrap) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var got bytes.Buffer
	r.Write(&got)
	err := fmt.Errorf("unexpected HTTP request via proxy: %s", got.Bytes())
	MainError.Store(err)
	if tt.Err() == nil {
		// Best effort at remembering the first request.
		tt.atomicErr.Store(err)
	}
	log.Printf("Error: %v", err)
	w.WriteHeader(403)
}

type authURLParserWriter struct {
	t   *testing.T
	buf bytes.Buffer
	// Handle login URLs, and count how many times they were seen
	authURLFn func(urlStr string) error
	// Handle machine approval URLs, and count how many times they were seen.
	deviceApprovalURLFn func(urlStr string) error
}

// Note: auth URLs from testcontrol look slightly different to real auth URLs,
// e.g. http://127.0.0.1:60456/auth/96af2ff7e04ae1499a9a
var authURLRx = regexp.MustCompile(`(https?://\S+/auth/\S+)`)

// Looks for any device approval URL, which is any URL ending with `/admin`
// e.g. http://127.0.0.1:60456/admin
var deviceApprovalURLRx = regexp.MustCompile(`(https?://\S+/admin)[^\S]`)

func (w *authURLParserWriter) Write(p []byte) (n int, err error) {
	w.t.Helper()
	w.t.Logf("received bytes: %s", string(p))
	n, err = w.buf.Write(p)

	defer w.buf.Reset() // so it's not matched again

	m := authURLRx.FindSubmatch(w.buf.Bytes())
	if m != nil {
		urlStr := string(m[1])
		if err := w.authURLFn(urlStr); err != nil {
			return 0, err
		}
	}

	m = deviceApprovalURLRx.FindSubmatch(w.buf.Bytes())
	if m != nil && w.deviceApprovalURLFn != nil {
		urlStr := string(m[1])
		if err := w.deviceApprovalURLFn(urlStr); err != nil {
			return 0, err
		}
	}

	return n, err
}
