// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package eventbuscheck statically finds event types that are used with an
// [tailscale.com/util/eventbus.Bus] both by value and by pointer.
//
// The eventbus routes events by exact type, so a subscriber of *T never sees
// events published as T. Pointer event types are fine, but a program must use
// each event type in only one form. Because the publisher and subscriber of a
// type are often in packages that don't import each other, this is a
// whole-program check rather than a vet analyzer.
package eventbuscheck

import (
	"bytes"
	"cmp"
	"fmt"
	"go/ast"
	"go/parser"
	"go/scanner"
	"go/token"
	"go/types"
	"maps"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/sync/errgroup"
	"golang.org/x/tools/go/packages"
	"tailscale.com/util/set"
)

const (
	eventbusPath     = "tailscale.com/util/eventbus"
	eventbustestPath = "tailscale.com/util/eventbus/eventbustest"
)

var eventbusPathBytes = []byte(eventbusPath)

// typeArgFuncs are the generic functions whose first type argument is an event
// type.
var typeArgFuncs = map[string]bool{
	eventbusPath + ".Publish":       true,
	eventbusPath + ".Subscribe":     true,
	eventbusPath + ".SubscribeFunc": true,
	eventbustestPath + ".Inject":    true,
	eventbustestPath + ".Type":      true,
	eventbustestPath + ".EqualTo":   true,
}

// filterFuncs are the functions whose variadic arguments are event filter
// funcs whose first parameter is an event type.
var filterFuncs = map[string]bool{
	eventbustestPath + ".Expect":        true,
	eventbustestPath + ".ExpectExactly": true,
}

// Site is a use of an event type in an eventbus call.
type Site struct {
	Pos  token.Position
	Func string // name of the eventbus or eventbustest func, like "eventbus.Publish"
	Type string // event type, fully qualified, like "*tailscale.com/tailcfg.ClientVersion"
}

// Mismatch is an event type that is used both by value and by pointer.
type Mismatch struct {
	Type  string // the non-pointer form of the event type
	Sites []Site // all uses of the type in either form, sorted by position
}

func (m Mismatch) String() string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "eventbus event type %s is used both by value and by pointer:", m.Type)
	for _, s := range m.Sites {
		fmt.Fprintf(&sb, "\n\t%s: %s[%s]", s.Pos, s.Func, s.Type)
	}
	return sb.String()
}

// Check loads the packages matching patterns from dir, along with their tests
// and dependencies, once for each GOOS in goos with GOARCH=amd64. It returns
// the event types used both by value and by pointer across all of them.
func Check(dir string, goos []string, patterns ...string) ([]Mismatch, error) {
	sites, err := collectSites(dir, goos, patterns)
	if err != nil {
		return nil, err
	}
	return mismatches(sites), nil
}

// collectSites loads package metadata for each GOOS in goos in parallel and
// type-checks the packages that import eventbus or eventbustest (along with
// their transitive dependencies) to find all event type uses.
func collectSites(dir string, goos []string, patterns []string) ([]Site, error) {
	goosPkgs := make([][]*packages.Package, len(goos))
	var g errgroup.Group
	for i, osName := range goos {
		g.Go(func() error {
			pkgs, err := packages.Load(&packages.Config{
				Mode:  packages.NeedName | packages.NeedFiles | packages.NeedImports | packages.NeedDeps | packages.NeedModule,
				Dir:   dir,
				Tests: true,
				Env:   append(os.Environ(), "GOOS="+osName, "GOARCH=amd64", "CGO_ENABLED=0"),
			}, patterns...)
			if err != nil {
				return fmt.Errorf("GOOS=%s: %w", osName, err)
			}
			goosPkgs[i] = pkgs
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}

	// Collect the packages that import eventbus or eventbustest for each GOOS.
	// If a package's internal test variant ("pkg [pkg.test]") includes all of
	// the non-test package's files, checking the test variant covers both, so
	// we only need sites from the test variant.
	var roots []*packages.Package
	pkgGOOS := map[*packages.Package]string{}
	needSites := set.Set[*packages.Package]{}
	for i, pkgs := range goosPkgs {
		osName := goos[i]
		var busPkgs []*packages.Package
		testFilesByPath := map[string]set.Set[string]{}
		packages.Visit(pkgs, nil, func(pkg *packages.Package) {
			if pkg.Imports[eventbusPath] == nil && pkg.Imports[eventbustestPath] == nil {
				return
			}
			if pkg.Name == "main" && strings.HasSuffix(pkg.PkgPath, ".test") {
				// A generated test main, whose files are in the build
				// cache and have no event types.
				return
			}
			busPkgs = append(busPkgs, pkg)
			if strings.HasSuffix(pkg.ID, ".test]") {
				s := testFilesByPath[pkg.PkgPath]
				if s == nil {
					s = set.Set[string]{}
					testFilesByPath[pkg.PkgPath] = s
				}
				s.AddSlice(pkg.GoFiles)
			}
		})
		for _, pkg := range busPkgs {
			if !strings.HasSuffix(pkg.ID, ".test]") {
				if covered := testFilesByPath[pkg.PkgPath]; covered != nil && allInSet(pkg.GoFiles, covered) {
					continue
				}
			}
			roots = append(roots, pkg)
			needSites.Add(pkg)
			pkgGOOS[pkg] = osName
		}
	}
	goosPkgs = nil // release unreachable packages before type-checking
	if len(roots) == 0 {
		return nil, nil
	}

	c := &pkgChecker{
		sizes:     types.SizesFor("gc", "amd64"),
		fset:      token.NewFileSet(),
		needSites: needSites,
		pkgGOOS:   pkgGOOS,
		cache:     map[string]*cacheEntry{},
		fileCache: map[fileCacheKey]*parsedFileEntry{},
	}
	return c.checkAll(roots)
}

func allInSet(items []string, s set.Set[string]) bool {
	for _, item := range items {
		if !s.Contains(item) {
			return false
		}
	}
	return true
}

type pkgResult struct {
	id       uint64
	typesPkg *types.Package
	sites    []Site
	errs     []string
}

type cacheEntry struct {
	done chan struct{}
	res  *pkgResult
}

type fileCacheKey struct {
	filename  string
	wantSites bool
}

type parsedFileEntry struct {
	done     chan struct{}
	file     *ast.File
	hasBus   bool
	parseErr error
}

type pkgNode struct {
	pkg            *packages.Package
	dependents     []*pkgNode
	unfinishedDeps atomic.Int32
	res            *pkgResult
}

type pkgChecker struct {
	sizes     types.Sizes
	fset      *token.FileSet
	needSites set.Set[*packages.Package]
	pkgGOOS   map[*packages.Package]string
	nodes     map[*packages.Package]*pkgNode

	nextID atomic.Uint64

	mu        sync.Mutex
	cache     map[string]*cacheEntry
	fileCache map[fileCacheKey]*parsedFileEntry
}

// checkAll type-checks roots and all of their transitive dependencies in
// bottom-up topological order, reusing cached results for packages whose
// source files and resolved imports are identical across GOOS values.
func (c *pkgChecker) checkAll(roots []*packages.Package) ([]Site, error) {
	c.nodes = map[*packages.Package]*pkgNode{}
	visiting := set.Set[*packages.Package]{}
	var leaves []*pkgNode

	var build func(pkg *packages.Package) *pkgNode
	build = func(pkg *packages.Package) *pkgNode {
		if n, ok := c.nodes[pkg]; ok {
			return n
		}
		n := &pkgNode{pkg: pkg}
		c.nodes[pkg] = n
		visiting.Add(pkg)
		var depCount int32
		for _, imp := range pkg.Imports {
			if imp.PkgPath == "unsafe" || visiting.Contains(imp) {
				continue
			}
			depNode := build(imp)
			depNode.dependents = append(depNode.dependents, n)
			depCount++
		}
		visiting.Delete(pkg)
		n.unfinishedDeps.Store(depCount)
		if depCount == 0 {
			leaves = append(leaves, n)
		}
		return n
	}
	for _, r := range roots {
		build(r)
	}

	work := make(chan *pkgNode, len(c.nodes))
	for _, leaf := range leaves {
		work <- leaf
	}
	var remaining atomic.Int32
	remaining.Store(int32(len(c.nodes)))

	numWorkers := min(runtime.GOMAXPROCS(0), len(c.nodes))
	var wg sync.WaitGroup
	for range numWorkers {
		wg.Go(func() {
			for n := range work {
				n.res = c.checkNode(n)
				for _, dep := range n.dependents {
					if dep.unfinishedDeps.Add(-1) == 0 {
						work <- dep
					}
				}
				if remaining.Add(-1) == 0 {
					close(work)
				}
			}
		})
	}
	wg.Wait()

	var sites []Site
	for _, r := range roots {
		res := c.nodes[r].res
		if len(res.errs) > 0 {
			return nil, fmt.Errorf("GOOS=%s: package errors:\n%s", c.pkgGOOS[r], strings.Join(res.errs, "\n"))
		}
		sites = append(sites, res.sites...)
	}
	return sites, nil
}

// checkNode type-checks n.pkg or returns a cached result if an identical
// package (same metadata, source files, and resolved import types) has already
// been checked.
func (c *pkgChecker) checkNode(n *pkgNode) *pkgResult {
	pkg := n.pkg
	if pkg.PkgPath == "unsafe" {
		return &pkgResult{id: 0, typesPkg: types.Unsafe}
	}

	wantSites := c.needSites.Contains(pkg)
	goVer := ""
	if pkg.Module != nil && pkg.Module.GoVersion != "" {
		goVer = "go" + pkg.Module.GoVersion
	}

	// Build a key from everything that determines the type-checking outcome.
	impPaths := slices.Sorted(maps.Keys(pkg.Imports))
	impResults := make(map[string]*pkgResult, len(impPaths))
	var keyBuf strings.Builder
	keyBuf.WriteString(pkg.PkgPath)
	keyBuf.WriteByte(0)
	keyBuf.WriteString(pkg.Name)
	keyBuf.WriteByte(0)
	keyBuf.WriteString(goVer)
	keyBuf.WriteByte(0)
	if wantSites {
		keyBuf.WriteByte('1')
	} else {
		keyBuf.WriteByte('0')
	}
	for _, f := range pkg.GoFiles {
		keyBuf.WriteByte(0)
		keyBuf.WriteString(f)
	}
	keyBuf.WriteByte(1)
	for _, p := range impPaths {
		imp := pkg.Imports[p]
		var depID uint64
		if imp.PkgPath == "unsafe" {
			impResults[p] = &pkgResult{typesPkg: types.Unsafe}
		} else if depNode := c.nodes[imp]; depNode != nil && depNode.res != nil {
			impResults[p] = depNode.res
			depID = depNode.res.id
		}
		keyBuf.WriteByte(0)
		keyBuf.WriteString(p)
		keyBuf.WriteByte('=')
		keyBuf.WriteString(strconv.FormatUint(depID, 36))
	}
	key := keyBuf.String()

	c.mu.Lock()
	if entry, ok := c.cache[key]; ok {
		c.mu.Unlock()
		<-entry.done
		return entry.res
	}
	entry := &cacheEntry{done: make(chan struct{})}
	c.cache[key] = entry
	c.mu.Unlock()

	res := c.typeCheck(pkg, goVer, wantSites, impResults)
	entry.res = res
	close(entry.done)
	return res
}

// parseFile parses filename at most once per (filename, wantSites) across all
// GOOSes and packages. When wantSites is true, files that do not reference
// eventbus or eventbustest have their function bodies replaced with "{for{}}".
func (c *pkgChecker) parseFile(filename string, wantSites bool) (*ast.File, bool, error) {
	key := fileCacheKey{filename: filename, wantSites: wantSites}

	c.mu.Lock()
	if entry, ok := c.fileCache[key]; ok {
		c.mu.Unlock()
		<-entry.done
		return entry.file, entry.hasBus, entry.parseErr
	}
	entry := &parsedFileEntry{done: make(chan struct{})}
	c.fileCache[key] = entry
	c.mu.Unlock()

	src, err := os.ReadFile(filename)
	if err != nil {
		entry.parseErr = err
		close(entry.done)
		return nil, false, err
	}
	keepBody := wantSites && bytes.Contains(src, eventbusPathBytes)
	pmode := parser.SkipObjectResolution
	if keepBody {
		pmode |= parser.AllErrors | parser.ParseComments
	} else if wantSites {
		// Replace bodies with a minimal terminating block so init and
		// generic functions remain valid when go/types checks the package.
		src = stripFuncBodies(src, "{for{}}")
	} else {
		src = stripFuncBodies(src, "")
	}
	f, err := parser.ParseFile(c.fset, filename, src, pmode)
	entry.file = f
	entry.hasBus = keepBody
	entry.parseErr = err
	close(entry.done)
	return f, keepBody, err
}

// typeCheck parses and type-checks pkg. Function bodies are stripped before
// parsing from all files that do not reference eventbus or eventbustest, and
// when wantSites is false go/types skips body checking altogether.
func (c *pkgChecker) typeCheck(pkg *packages.Package, goVer string, wantSites bool, impResults map[string]*pkgResult) *pkgResult {
	res := &pkgResult{
		id:       c.nextID.Add(1),
		typesPkg: types.NewPackage(pkg.PkgPath, pkg.Name),
	}
	if wantSites {
		for _, e := range pkg.Errors {
			res.errs = append(res.errs, e.Error())
		}
	}

	files := make([]*ast.File, 0, len(pkg.GoFiles))
	var busFiles []*ast.File
	var strippedFiles set.Set[string]
	for _, filename := range pkg.GoFiles {
		f, hasBus, err := c.parseFile(filename, wantSites)
		if err != nil && wantSites {
			res.errs = append(res.errs, err.Error())
		}
		if f != nil {
			files = append(files, f)
			if hasBus {
				busFiles = append(busFiles, f)
			} else if wantSites {
				if strippedFiles == nil {
					strippedFiles = set.Set[string]{}
				}
				strippedFiles.Add(filename)
			}
		}
	}

	var info *types.Info
	if wantSites {
		info = &types.Info{
			Instances: map[*ast.Ident]types.Instance{},
			Uses:      map[*ast.Ident]types.Object{},
		}
		if pkg.Imports[eventbustestPath] != nil {
			info.Types = map[ast.Expr]types.TypeAndValue{}
		}
	}

	sawTypeErr := false
	tc := &types.Config{
		Importer: importerFunc(func(path string) (*types.Package, error) {
			if path == "unsafe" {
				return types.Unsafe, nil
			}
			if dep := impResults[path]; dep != nil && dep.typesPkg != nil {
				return dep.typesPkg, nil
			}
			return nil, fmt.Errorf("missing import %q", path)
		}),
		IgnoreFuncBodies: !wantSites || len(busFiles) == 0,
		GoVersion:        goVer,
		Sizes:            c.sizes,
		Error: func(err error) {
			sawTypeErr = true
			if !wantSites {
				return
			}
			if terr, ok := err.(types.Error); ok && strippedFiles != nil {
				if pos := c.fset.Position(terr.Pos); strippedFiles.Contains(pos.Filename) &&
					strings.Contains(terr.Msg, " imported") && strings.HasSuffix(terr.Msg, " and not used") {
					return
				}
			}
			res.errs = append(res.errs, err.Error())
		},
	}

	if err := types.NewChecker(tc, c.fset, res.typesPkg, info).Files(files); err != nil && wantSites && !sawTypeErr {
		res.errs = append(res.errs, err.Error())
	}

	for _, f := range busFiles {
		res.sites = append(res.sites, fileSites(c.fset, info, f)...)
	}
	return res
}

type importerFunc func(path string) (*types.Package, error)

func (f importerFunc) Import(path string) (*types.Package, error) { return f(path) }

// stripFuncBodies replaces the { ... } bodies of top-level function and method
// declarations in src with replacement before parsing. It returns src unchanged
// if it encounters an unclosed brace.
func stripFuncBodies(src []byte, replacement string) []byte {
	fset := token.NewFileSet()
	file := fset.AddFile("", 1, len(src))
	var s scanner.Scanner
	s.Init(file, src, nil, 0)

	var out []byte
	copied := 0

	parenDepth := 0
	bracketDepth := 0
	braceDepth := 0
	inFuncDecl := false
	prevTok := token.ILLEGAL

	for {
		pos, tok, _ := s.Scan()
		if tok == token.EOF {
			break
		}
		if braceDepth == 0 && parenDepth == 0 && bracketDepth == 0 {
			switch tok {
			case token.FUNC:
				if prevTok == token.SEMICOLON {
					inFuncDecl = true
				}
			case token.SEMICOLON:
				inFuncDecl = false
			case token.LBRACE:
				if inFuncDecl && prevTok != token.STRUCT && prevTok != token.INTERFACE {
					bodyStart := file.Offset(pos)
					depth := 1
					bodyEnd := -1
					for depth > 0 {
						bpos, btok, _ := s.Scan()
						if btok == token.EOF {
							return src
						}
						switch btok {
						case token.LBRACE:
							depth++
						case token.RBRACE:
							depth--
							if depth == 0 {
								bodyEnd = file.Offset(bpos) + 1
							}
						}
					}
					if out == nil {
						out = make([]byte, 0, len(src)/4)
					}
					out = append(out, src[copied:bodyStart]...)
					out = append(out, replacement...)
					copied = bodyEnd
					inFuncDecl = false
					prevTok = token.RBRACE
					continue
				}
			}
		}

		switch tok {
		case token.LPAREN:
			parenDepth++
		case token.RPAREN:
			if parenDepth > 0 {
				parenDepth--
			}
		case token.LBRACK:
			bracketDepth++
		case token.RBRACK:
			if bracketDepth > 0 {
				bracketDepth--
			}
		case token.LBRACE:
			braceDepth++
		case token.RBRACE:
			if braceDepth > 0 {
				braceDepth--
			}
		}
		prevTok = tok
	}

	if out == nil {
		return src
	}
	out = append(out, src[copied:]...)
	return out
}

// fileSites returns the uses of event types in f.
func fileSites(fset *token.FileSet, info *types.Info, f *ast.File) []Site {
	var sites []Site
	add := func(pos token.Pos, fn *types.Func, t types.Type) {
		if containsTypeParam(t) {
			// A generic wrapper like eventbustest.Inject. Its callers'
			// instantiations are recorded at their own call sites.
			return
		}
		sites = append(sites, Site{
			Pos:  fset.Position(pos),
			Func: fn.Pkg().Name() + "." + fn.Name(),
			Type: types.TypeString(t, nil),
		})
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.Ident:
			fn := eventbusFunc(info, n)
			if fn == nil || !typeArgFuncs[fn.FullName()] {
				return true
			}
			if inst, ok := info.Instances[n]; ok && inst.TypeArgs.Len() > 0 {
				add(n.Pos(), fn, inst.TypeArgs.At(0))
			}
		case *ast.CallExpr:
			fn := eventbusFunc(info, calleeIdent(n.Fun))
			if fn == nil || !filterFuncs[fn.FullName()] {
				return true
			}
			for _, arg := range n.Args {
				if c, ok := arg.(*ast.CallExpr); ok && eventbusFunc(info, calleeIdent(c.Fun)) != nil {
					// Already recorded as a type argument of
					// eventbustest.Type or EqualTo.
					continue
				}
				sig, ok := info.TypeOf(arg).(*types.Signature)
				if !ok || sig.Params().Len() == 0 {
					continue
				}
				add(arg.Pos(), fn, sig.Params().At(0).Type())
			}
		}
		return true
	})
	return sites
}

// calleeIdent returns the identifier naming the function in a call's Fun
// expression, or nil if there isn't one.
func calleeIdent(fun ast.Expr) *ast.Ident {
	for {
		switch e := fun.(type) {
		case *ast.Ident:
			return e
		case *ast.SelectorExpr:
			return e.Sel
		case *ast.IndexExpr:
			fun = e.X
		case *ast.IndexListExpr:
			fun = e.X
		case *ast.ParenExpr:
			fun = e.X
		default:
			return nil
		}
	}
}

// eventbusFunc returns the package-level func in the eventbus or eventbustest
// package that id refers to, or nil if it doesn't refer to one.
func eventbusFunc(info *types.Info, id *ast.Ident) *types.Func {
	if id == nil {
		return nil
	}
	fn, ok := info.Uses[id].(*types.Func)
	if !ok || fn.Pkg() == nil {
		return nil
	}
	if p := fn.Pkg().Path(); p != eventbusPath && p != eventbustestPath {
		return nil
	}
	if fn.Signature().Recv() != nil {
		return nil
	}
	return fn
}

func containsTypeParam(t types.Type) bool {
	if p, ok := t.(*types.Pointer); ok {
		t = p.Elem()
	}
	_, ok := t.(*types.TypeParam)
	return ok
}

// mismatches groups sites by the non-pointer form of their event type and
// returns the groups that use both forms.
func mismatches(sites []Site) []Mismatch {
	type key struct {
		pos token.Position
		typ string
	}
	seen := map[key]bool{}
	byBase := map[string][]Site{}
	for _, s := range sites {
		// The same file is loaded multiple times: for each GOOS, and as both
		// a package and its test variant.
		k := key{s.Pos, s.Type}
		if seen[k] {
			continue
		}
		seen[k] = true
		base := strings.TrimPrefix(s.Type, "*")
		byBase[base] = append(byBase[base], s)
	}
	var ret []Mismatch
	for base, ss := range byBase {
		hasValue := slices.ContainsFunc(ss, func(s Site) bool { return s.Type == base })
		hasPtr := slices.ContainsFunc(ss, func(s Site) bool { return s.Type != base })
		if !hasValue || !hasPtr {
			continue
		}
		slices.SortFunc(ss, func(a, b Site) int {
			return cmp.Or(
				cmp.Compare(a.Pos.Filename, b.Pos.Filename),
				cmp.Compare(a.Pos.Line, b.Pos.Line),
				cmp.Compare(a.Pos.Column, b.Pos.Column),
			)
		})
		ret = append(ret, Mismatch{Type: base, Sites: ss})
	}
	slices.SortFunc(ret, func(a, b Mismatch) int { return cmp.Compare(a.Type, b.Type) })
	return ret
}
