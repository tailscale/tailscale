// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package safesocket

import (
	"bufio"
	"bytes"
	crand "crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
	"tailscale.com/version"
)

func init() {
	localTCPPortAndToken = localTCPPortAndTokenDarwin
	readOnlyToken = readOnlyTokenDarwin
	isReadOnly = isReadOnlyDarwin
}

const sameUserProofTokenLength = 10

// Proof files are named "<prefix><port>" in the shared directory, one per
// token.  Both prefixes begin with "sameuserproof-" so that removing the
// stale files of an earlier run catches every kind of proof file.
const (
	// sameUserProofPrefix names the file holding the read-write token.  On
	// macsys only root and the admin group may read it.
	sameUserProofPrefix = "sameuserproof-"

	// readOnlyProofPrefix names the file holding the read-only token, which
	// macsys publishes world-readable for users outside the admin group.
	readOnlyProofPrefix = "sameuserproof-ro-"
)

type safesocketDarwin struct {
	mu sync.Mutex

	// The credentials this process reaches the LocalAPI with, set either by
	// SetRWCredentials/SetROCredentials or, in the extension, by
	// InitListenerDarwin.
	token    string // safesocket auth token
	port     int    // safesocket port
	readOnly bool   // token is the read-only one; see [IsReadOnly]

	// What this process published, if it is the extension.  A client leaves
	// these alone, so roToken is not the read-only half of token above: it
	// is empty everywhere but macsys, where it is set even though token
	// holds the read-write token.
	roToken string // read-only auth token; see [ReadOnlyToken]

	// sameuserproofFD keeps the App Store proof file open, and so findable
	// by that client's CLI with lsof.  Nil on macsys, read by path instead.
	sameuserproofFD *os.File

	sharedDir   string      // Shared directory for location of sameuserproof file
	checkConn   bool        // If true, check macsys safesocket port before returning it
	isMacSysExt func() bool // Reports true if this binary is the macOS System Extension
	isMacGUIApp func() bool // Reports true if running as a macOS GUI app (Tailscale.app)
}

var ssd = safesocketDarwin{
	isMacSysExt: version.IsMacSysExt,
	isMacGUIApp: func() bool { return version.IsMacAppStoreGUI() || version.IsMacSysGUI() },
	checkConn:   true,
	sharedDir:   "/Library/Tailscale",
}

// There are three ways a Darwin binary can be run: as the Mac App Store (macOS)
// standalone notarized (macsys), or a separate CLI (tailscale) that was
// built or downloaded.
//
// The macOS and macsys binaries can communicate directly via XPC with
// the NEPacketTunnelProvider managed tailscaled process and are responsible for
// calling SetCredentials when they need to operate as a CLI.

// A built/downloaded CLI binary will not be managing the NEPacketTunnelProvider
// hosting tailscaled directly and must source the credentials from a 'sameuserproof' file.
// This file is written to sharedDir when tailscaled/NEPacketTunnelProvider
// calls InitListenerDarwin.

// On macsys, tailscaled runs as root and serves every local user, so two
// tokens are published rather than one: the sameuserproof token, readable
// only by root and the admin group, grants read-write access to the LocalAPI,
// and the read-only token, readable by anyone, grants only the handlers that
// do not change the state of the node.  Which token a user can read is what
// decides their access; see initSameUserProofToken.

// localTCPPortAndTokenDarwin returns the localhost TCP port number and auth token
// either from the sameuserproof mechanism, or source and set directly from the
// NEPacketTunnelProvider managed tailscaled process when the CLI is invoked
// from the Tailscale.app GUI.
func localTCPPortAndTokenDarwin() (port int, token string, err error) {
	ssd.mu.Lock()
	defer ssd.mu.Unlock()

	switch {
	case ssd.port != 0 && ssd.token != "":
		// If something has explicitly set our credentials (typically non-standalone macos binary), use them.
		return ssd.port, ssd.token, nil
	case !ssd.isMacGUIApp():
		// We're not a GUI app (probably cmd/tailscale), so try falling back to sameuserproof.
		// If portAndTokenFromSameUserProof returns an error here, cmd/tailscale will
		// attempt to use the default unix socket mechanism supported by tailscaled.
		return portAndTokenFromSameUserProof()
	default:
		return 0, "", ErrTokenNotFound
	}
}

// SetCredentials sets the token and port for safesocket authentication when
// the binary is running as a CLI.
func SetCredentials(token string, port int, readOnly bool) {
	ssd.mu.Lock()
	defer ssd.mu.Unlock()

	if ssd.token != "" || ssd.port != 0 {
		// Not fatal, but likely programmer error.  Credentials do not change.
		log.Printf("warning: SetCredentials credentials already set")
	}

	ssd.token = token
	ssd.port = port
	ssd.readOnly = readOnly
}

// readOnlyTokenDarwin implements [ReadOnlyToken].  It is the token published
// by InitListenerDarwin, empty on everything but macsys.
func readOnlyTokenDarwin() string {
	ssd.mu.Lock()
	defer ssd.mu.Unlock()
	return ssd.roToken
}

// isReadOnlyDarwin implements [IsReadOnly].
func isReadOnlyDarwin() bool {
	ssd.mu.Lock()
	defer ssd.mu.Unlock()
	return ssd.readOnly
}

// InitListenerDarwin initializes the listener for the CLI commands
// and localapi HTTP server and sets the port/token.  This will override
// any credentials set explicitly via SetCredentials().  Calling this multiple times
// has no effect.  The listener and its corresponding token/port is initialized only once.
func InitListenerDarwin(sharedDir string) (*net.Listener, error) {
	ssd.mu.Lock()
	defer ssd.mu.Unlock()

	ln := onceListener.ln
	if ln != nil {
		return ln, nil
	}

	var err error
	ln, err = localhostListener()
	if err != nil {
		log.Printf("InitListenerDarwin: listener initialization failed")
		return nil, err
	}

	port, err := localhostTCPPort()
	if err != nil {
		log.Printf("localhostTCPPort: listener initialization failed")
		return nil, err
	}

	token, err := getToken(&rwTokenOnce)
	if err != nil {
		log.Printf("localhostTCPPort: getToken failed")
		return nil, err
	}

	if port == 0 || token == "" {
		log.Printf("localhostTCPPort: Invalid token or port")
		return nil, fmt.Errorf("invalid localhostTCPPort: returned 0")
	}

	ssd.sharedDir = sharedDir
	ssd.token = token
	ssd.port = port

	// Write the port and token to a sameuserproof file
	err = initSameUserProofToken(sharedDir, port, token)
	if err != nil {
		// Not fatal
		log.Printf("initSameUserProofToken: failed: %v", err)
	}

	return ln, nil
}

var onceListener struct {
	once sync.Once
	ln   *net.Listener
}

func localhostTCPPort() (int, error) {
	if onceListener.ln == nil {
		return 0, fmt.Errorf("listener not initialized")
	}

	ln, err := localhostListener()
	if err != nil {
		return 0, err
	}

	return (*ln).Addr().(*net.TCPAddr).Port, nil
}

func localhostListener() (*net.Listener, error) {
	onceListener.once.Do(func() {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return
		}
		onceListener.ln = &ln
	})
	if onceListener.ln == nil {
		return nil, fmt.Errorf("failed to get TCP listener")
	}
	return onceListener.ln, nil
}

// tokenOnce holds an auth token, generated at most once per process.
type tokenOnce struct {
	once  sync.Once
	token string
}

var (
	// rwTokenOnce holds the read-write token, published in the sameuserproof
	// file.
	rwTokenOnce tokenOnce

	// roTokenOnce holds the read-only token, published beside it on macsys.
	roTokenOnce tokenOnce
)

// getToken returns the token held by t, generating it on the first call.
//
// Both kinds of token come from here: pass the once belonging to the one you
// want.
func getToken(t *tokenOnce) (string, error) {
	t.once.Do(func() {
		buf := make([]byte, sameUserProofTokenLength)
		if _, err := crand.Read(buf); err != nil {
			return
		}
		t.token = fmt.Sprintf("%x", buf)
	})
	if t.token == "" {
		return "", fmt.Errorf("failed to generate token")
	}

	return t.token, nil
}

// initSameUserProofToken writes the port and the tokens it authenticates to
// proof files in sharedDir, replacing those of any earlier run.  The App
// Store client's file is left open to allow its CLI to discover it via lsof;
// see [safesocketDarwin.sameuserproofFD].
//
// "sameuserproof" is intended to convey that the user attempting to read
// the credentials from the file is the same user that wrote them.  For
// standalone macsys, where tailscaled is running as root and serving every
// local user, that is a matter of degree: the read-write file's group
// permissions let the admin group read it, and a second file beside it
// carries a read-only token anyone may read.  See [SetROCredentials].
func initSameUserProofToken(sharedDir string, port int, token string) error {
	var err error

	// Guard against bad sharedDir
	old, err := os.ReadDir(sharedDir)
	if err == os.ErrNotExist {
		log.Printf("failed to read shared dir %s: %v", sharedDir, err)
		return err
	}

	// Remove the proof files of any earlier run.  Both kinds share this
	// prefix, so this catches the read-only files too.
	for _, fi := range old {
		if name := fi.Name(); strings.HasPrefix(name, sameUserProofPrefix) {
			err := os.Remove(filepath.Join(sharedDir, name))
			if err != nil {
				log.Printf("failed to remove %s: %v", name, err)
			}
		}
	}

	if !ssd.isMacSysExt() {
		// The App Store client keeps its proof in a per-user container that
		// no other user can read, and puts the token in the filename rather
		// than the contents, for a CLI running as the same user to find with
		// lsof.  There is nobody else to publish a read-only token to.
		path := filepath.Join(sharedDir, fmt.Sprintf("%s%d-%s", sameUserProofPrefix, port, token))
		ssd.sameuserproofFD, err = os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0666)
		log.Printf("initSameUserProofToken : done=%v", err == nil)
		return err
	}

	// Macsys runs as root and serves every local user, so it publishes two
	// tokens: the read-write one for root and the admin group, and the
	// read-only one for everybody else.  The port is published once, as a
	// symlink both files are named after.
	portFile := filepath.Join(sharedDir, "ipnport")
	if err := os.Remove(portFile); err != nil {
		log.Printf("failed to remove portfile %s: %v", portFile, err)
	}
	if err := os.Symlink(fmt.Sprint(port), portFile); err != nil {
		log.Printf("failed to symlink portfile: %v", err)
	}

	// Neither macsys file is held open: a client finds them by the paths
	// above, not by looking for our open descriptors.

	// 0640, owned by root:admin below, so only root and the admin group may
	// read it.
	rwFile, err := writeMacsysProof(sharedDir, sameUserProofPrefix, port, token, 0640)
	log.Printf("initSameUserProofToken : done=%v", err == nil)
	if err != nil {
		return err
	}
	defer rwFile.Close()
	// Macsys runs as root so ownership of this file will be root/wheel.
	// Change ownership to root/admin which will let all members of the admin
	// group read it.
	unix.Fchown(int(rwFile.Fd()), 0, 80 /* admin */)

	roToken, err := getToken(&roTokenOnce)
	if err != nil {
		return err
	}
	// 0644: every local user may read this one.  That is the point of it,
	// and all it buys them is the half of the LocalAPI that does not change
	// the state of the node.
	roFile, err := writeMacsysProof(sharedDir, readOnlyProofPrefix, port, roToken, 0644)
	if err != nil {
		return err
	}
	defer roFile.Close()
	ssd.roToken = roToken

	return nil
}

// writeMacsysProof writes token to the macsys proof file for port, named with
// prefix, and returns it open.
//
// perm is applied with an explicit chmod as well as being passed to open,
// since the mode given to open is masked by the process umask and the whole
// job of these files is to be readable by the users their mode names.
func writeMacsysProof(sharedDir, prefix string, port int, token string, perm fs.FileMode) (*os.File, error) {
	f, err := os.OpenFile(macsysProofPath(sharedDir, prefix, port), os.O_RDWR|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(perm); err != nil {
		f.Close()
		return nil, err
	}
	if _, err := fmt.Fprintf(f, "%s\n", token); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// macsysProofPath returns the path of the macsys proof file for port named
// with prefix.
func macsysProofPath(sharedDir, prefix string, port int) string {
	return filepath.Join(sharedDir, fmt.Sprintf("%s%d", prefix, port))
}

// macsysPort returns the localhost TCP port of the running macsys extension,
// from the ipnport symlink in the shared directory, both as an int and in the
// string form the proof filenames use.
func macsysPort() (port int, portStr string, err error) {
	portStr, err = os.Readlink(filepath.Join(ssd.sharedDir, "ipnport"))
	if err != nil {
		return 0, "", err
	}
	port, err = strconv.Atoi(portStr)
	if err != nil {
		return 0, "", err
	}
	return port, portStr, nil
}

// checkMacsysPort reports whether anything is listening on portStr.
//
// Proof files may be stale and there is no guarantee that the port they name
// is open and valid, so callers check before handing it out.
func checkMacsysPort(portStr string) error {
	if !ssd.checkConn {
		return nil
	}
	conn, err := net.DialTimeout("tcp", "127.0.0.1:"+portStr, time.Second)
	if err != nil {
		return err
	}
	conn.Close()
	return nil
}

// readMacsysProof returns the localhost TCP port number and the auth token
// from the macsys proof file named with prefix, written to
// /Library/Tailscale.
//
// The files are:
//
//	/Library/Tailscale/ipnport => $port (symlink with localhost port number target)
//	/Library/Tailscale/sameuserproof-$port holds the read-write token as a hex string.
//	/Library/Tailscale/sameuserproof-ro-$port holds the read-only token.
func readMacsysProof(prefix string) (port int, token string, err error) {
	port, portStr, err := macsysPort()
	if err != nil {
		return 0, "", err
	}
	authb, err := os.ReadFile(macsysProofPath(ssd.sharedDir, prefix, port))
	if err != nil {
		return 0, "", err
	}
	auth := strings.TrimSpace(string(authb))
	if auth == "" {
		return 0, "", errors.New("empty auth token in " + prefix + " file")
	}

	if err := checkMacsysPort(portStr); err != nil {
		return 0, "", err
	}

	return port, auth, nil
}

// readMacosSameUserProof searches for open sameuserproof files belonging
// to the current user and the IPNExtension (macOS App Store) process and returns a
// port and token.
func readMacosSameUserProof() (port int, token string, err error) {
	cmd := exec.Command("lsof",
		"-n",                             // numeric sockets; don't do DNS lookups, etc
		"-a",                             // logical AND remaining options
		fmt.Sprintf("-u%d", os.Getuid()), // process of same user only
		"-c", "IPNExtension",             // starting with IPNExtension
		"-F", // machine-readable output
	)
	out, err := cmd.Output()

	if err == nil {
		bs := bufio.NewScanner(bytes.NewReader(out))
		subStr := []byte(".tailscale.ipn.macos/sameuserproof-")
		for bs.Scan() {
			line := bs.Bytes()
			_, after, ok := bytes.Cut(line, subStr)
			if !ok {
				continue
			}
			f := strings.SplitN(string(after), "-", 2)
			if len(f) != 2 {
				continue
			}
			portStr, token := f[0], f[1]
			port, err := strconv.Atoi(portStr)
			if err != nil {
				return 0, "", fmt.Errorf("invalid port %q found in lsof", portStr)
			}

			return port, token, nil
		}
	}
	return 0, "", ErrTokenNotFound
}

func portAndTokenFromSameUserProof() (port int, token string, err error) {
	// When we're cmd/tailscale, we have no idea what tailscaled is, so we'll try
	// macos, then macsys and finally, fallback to tailscaled via a unix socket
	// if both of those return an error.   You can run macos or macsys and
	// tailscaled at the same time, but we are forced to choose one and the GUI
	// clients are first in line here.  You cannot run macos and macsys simultaneously.
	if port, token, err := readMacosSameUserProof(); err == nil {
		return port, token, nil
	}

	if port, token, err := readMacsysProof(sameUserProofPrefix); err == nil {
		return port, token, nil
	}

	// Last, the read-only token, which is all a user outside the admin group
	// can read.  Note this for the benefit of the error a denied write gets.
	if port, token, err := readMacsysProof(readOnlyProofPrefix); err == nil {
		ssd.readOnly = true
		return port, token, nil
	}

	return 0, "", ErrTokenNotFound
}
