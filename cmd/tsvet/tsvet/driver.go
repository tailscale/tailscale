// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsvet

import (
	"bufio"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"

	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/imports"
)

// platform is a GOOS/GOARCH pair.
type platform struct {
	goos, goarch string
}

func (p platform) String() string { return p.goos + "/" + p.goarch }

func parsePlatforms(s string) ([]platform, error) {
	var ps []platform
	for v := range strings.SplitSeq(s, ",") {
		goos, goarch, ok := strings.Cut(v, "/")
		if !knownOS[goos] {
			return nil, fmt.Errorf("unknown GOOS %q", goos)
		}
		if !ok {
			goarch = "amd64"
			if goos == "darwin" || goos == "ios" || goos == "android" {
				goarch = "arm64"
			} else if goos == "js" || goos == "wasip1" {
				goarch = "wasm"
			}
		}
		ps = append(ps, platform{goos, goarch})
	}
	return ps, nil
}

// runDriver runs the analysis for each platform, as the standalone tool
// invoked with no arguments, flags, or package patterns. The driver's
// flags are parsed from a FlagSet of their own, rather than the default
// one, because the vettool invocation shares the default FlagSet with
// analysisflags, which also defines a "fix" flag.
func runDriver() {
	flags := flag.NewFlagSet("tsvet", flag.ExitOnError)
	goos := flags.String("goos", strings.Join(mainGOOSes, ","),
		"comma-separated platforms to check, each GOOS or GOOS/GOARCH; formatting is checked when linux is included")
	fix := flags.Bool("fix", false,
		"apply the first suggested fix of each diagnostic, instead of printing the diagnostic")
	flags.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: tsvet [flags] [packages]\n")
		flags.PrintDefaults()
	}
	flags.Parse(os.Args[1:])
	log.SetFlags(0)
	platforms, err := parsePlatforms(*goos)
	if err != nil {
		log.Fatal(err)
	}
	patterns := flags.Args()
	if len(patterns) == 0 {
		patterns = []string{"./..."}
	}
	root, err := moduleRoot()
	if err != nil {
		log.Fatal(err)
	}
	vettool, err := os.Executable()
	if err != nil {
		log.Fatal(err)
	}

	failed := false
	for _, p := range platforms {
		if err := vetPlatform(root, vettool, p, patterns, *fix); err != nil {
			log.Printf("tsvet: %v: %v", p, err)
			failed = true
		}
		if p.goos == "linux" {
			if err := checkFormatting(root); err != nil {
				log.Printf("tsvet: %v", err)
				failed = true
			}
		}
	}
	if failed {
		os.Exit(1)
	}
}

// moduleRoot returns the directory of the go.mod file at or above the
// current directory.
func moduleRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errors.New("no go.mod found")
		}
		dir = parent
	}
}

// goTool returns the go command to use: the module's ./tool/go wrapper if
// present, so the pinned toolchain is used, or else "go".
func goTool(root string) string {
	if p := filepath.Join(root, "tool", "go"); fileExists(p) {
		return p
	}
	return "go"
}

func fileExists(name string) bool {
	_, err := os.Stat(name)
	return err == nil
}

// vetPlatform runs "go vet" with vettool on the packages matching patterns
// that should be checked for p. All packages are checked for linux, and
// only packages with files specific to p.goos are checked for other
// platforms. When fix is true, go vet applies the first suggested fix of
// each diagnostic instead of printing it.
func vetPlatform(root, vettool string, p platform, patterns []string, fix bool) error {
	env := append(os.Environ(), "GOOS="+p.goos, "GOARCH="+p.goarch)
	pkgs, err := packages.Load(&packages.Config{
		Mode:  packages.NeedName | packages.NeedFiles | packages.NeedForTest,
		Env:   env,
		Tests: true,
	}, patterns...)
	if err != nil {
		return err
	}

	// Gather the files of each package, including its tests.
	files := map[string][]string{} // package path → file names
	for _, pkg := range pkgs {
		path := pkg.PkgPath
		if pkg.ForTest != "" {
			path = pkg.ForTest
		} else if strings.HasSuffix(path, ".test") {
			continue // generated test main package
		}
		if isThirdParty(path) {
			continue
		}
		files[path] = append(files[path], slices.Concat(pkg.GoFiles, pkg.OtherFiles, pkg.IgnoredFiles)...)
	}
	var paths []string
	for path, names := range files {
		if p.goos == "linux" || filesMention(names, p.goos) {
			paths = append(paths, path)
		}
	}
	if len(paths) == 0 {
		return nil
	}
	slices.Sort(paths)
	log.Printf("tsvet: checking %d packages for %v", len(paths), p)

	cmd := exec.Command(goTool(root), append(vetArgs(vettool, fix), paths...)...)
	cmd.Dir = root
	cmd.Env = env
	pr, pw := io.Pipe()
	cmd.Stdout = pw
	cmd.Stderr = pw
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		printNewLines(pr)
	}()
	err = cmd.Wait()
	pw.Close()
	<-done
	return err
}

var printed = map[string]bool{} // lines printed by printNewLines

// vetArgs returns the "go vet" arguments that run the vettool on the
// packages of a platform, applying fixes when fix is true.
func vetArgs(vettool string, fix bool) []string {
	args := []string{"vet", "-vettool=" + vettool}
	if fix {
		args = append(args, "-fix")
	}
	return args
}

// printNewLines copies lines of "go vet" output from r to stderr, omitting
// package name headers and lines already printed while checking another
// platform, such as problems in files shared by all platforms.
func printNewLines(r io.Reader) {
	s := bufio.NewScanner(r)
	for s.Scan() {
		line := s.Text()
		if strings.HasPrefix(line, "# ") || printed[line] {
			continue
		}
		printed[line] = true
		fmt.Fprintln(os.Stderr, line)
	}
	io.Copy(io.Discard, r) // in case of a scanner error
}

// isThirdParty reports whether the package at path is third-party code
// forked into a tempfork directory, which intentionally matches upstream and
// doesn't follow our style.
func isThirdParty(path string) bool {
	return strings.Contains(path+"/", "/tempfork/")
}

// filesMention reports whether any of the named Go files mentions tag in
// its file name or //go:build line.
func filesMention(names []string, tag string) bool {
	tags := map[string]bool{}
	for _, name := range names {
		if !strings.HasSuffix(name, ".go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			continue
		}
		addFileTags(tags, name, src)
	}
	return tags[tag]
}

// checkFormatting checks that all Go files in the module, except
// third-party code, are formatted by goimports (which includes gofmt). It
// checks files regardless of build constraints.
func checkFormatting(root string) error {
	var files []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			if path != root && (strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") ||
				name == "testdata" || name == "node_modules" || path == filepath.Join(root, "tempfork")) {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(name, ".go") {
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		return err
	}

	var (
		mu  sync.Mutex
		bad []string
		wg  sync.WaitGroup
		ch  = make(chan string)
	)
	for range runtime.GOMAXPROCS(0) {
		wg.Go(func() {
			for name := range ch {
				if msg := checkFileFormat(root, name); msg != "" {
					mu.Lock()
					bad = append(bad, msg)
					mu.Unlock()
				}
			}
		})
	}
	for _, f := range files {
		ch <- f
	}
	close(ch)
	wg.Wait()

	if len(bad) == 0 {
		return nil
	}
	slices.Sort(bad)
	for _, msg := range bad {
		fmt.Fprintln(os.Stderr, msg)
	}
	return fmt.Errorf("%d files not formatted; run goimports -w on them", len(bad))
}

// checkFileFormat returns a description of the formatting problem with the
// named file, or the empty string if it's formatted.
func checkFileFormat(root, name string) string {
	src, err := os.ReadFile(name)
	if err != nil {
		return err.Error()
	}
	out, err := imports.Process(name, src, &imports.Options{
		FormatOnly: true,
		Comments:   true,
		TabIndent:  true,
		TabWidth:   8,
	})
	if err != nil {
		return err.Error()
	}
	if !bytes.Equal(src, out) {
		if rel, err := filepath.Rel(root, name); err == nil {
			name = rel
		}
		return name + ": not formatted"
	}
	return ""
}
