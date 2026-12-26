package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/build"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
	"golang.org/x/tools/go/packages"
)

type moduleInfo struct {
	modRoot         string // module root directory
	modPath         string // module path, like "tailscale.com"
	version         string // base version; "" for the local module
	versionInferred bool   // the base version was picked, not given with -base

	// pkgPaths maps each importable package, by its path relative to modPath
	// ("" for the module root), to whether it is marked stableDirective.
	pkgPaths map[string]bool

	pkgs []*packages.Package // loaded packages with type information
}

func findModuleRoot(dir string) (string, error) {
	d := filepath.Clean(dir)
	for {
		if fi, err := os.Stat(filepath.Join(d, "go.mod")); err == nil && !fi.IsDir() {
			return d, nil
		}
		parent := filepath.Dir(d)
		if parent == d {
			break
		}
		d = parent
	}
	return "", fmt.Errorf("%s: cannot find go.mod file", dir)
}

// prepareLocalModule reads the module in the working tree at modRoot and
// collects its packages. Packages are type-checked later by loadModulePackages.
func prepareLocalModule(modRoot string) (m moduleInfo, err error) {
	m = moduleInfo{modRoot: modRoot}
	goModPath := filepath.Join(modRoot, "go.mod")
	data, err := os.ReadFile(goModPath)
	if err != nil {
		return moduleInfo{}, err
	}
	if m.modPath = modfile.ModulePath(data); m.modPath == "" {
		return moduleInfo{}, fmt.Errorf("%s: module directive is missing", goModPath)
	}
	if err := module.CheckPath(m.modPath); err != nil {
		return moduleInfo{}, err
	}
	if m.pkgPaths, err = collectImportPaths(m.modRoot); err != nil {
		return moduleInfo{}, err
	}
	return m, nil
}

func cleanCmdError(err error) error {
	if xerr, ok := err.(*exec.ExitError); ok {
		if stderr := strings.TrimSpace(string(xerr.Stderr)); stderr != "" {
			return errors.New(stderr)
		}
	}
	return err
}

// collectImportPaths walks the module rooted at root and returns every
// importable package, keyed by its slash-separated path relative to root,
// mapped to whether it is marked stableDirective. Packages are found for the
// host's GOOS and GOARCH, so a marker in a file with build constraints may
// be missed.
func collectImportPaths(root string) (map[string]bool, error) {
	pkgPaths := make(map[string]bool)
	err := filepath.Walk(root, func(walkPath string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}

		// Avoid .foo, _foo, and testdata subdirectory trees.
		if !fi.IsDir() {
			return nil
		}
		if walkPath != root {
			base := filepath.Base(walkPath)
			if strings.HasPrefix(base, ".") || strings.HasPrefix(base, "_") || base == "testdata" || base == "internal" || base == "vendor" {
				return filepath.SkipDir
			}
			// A nested module is not part of this module.
			if _, err := os.Stat(filepath.Join(walkPath, "go.mod")); err == nil {
				return filepath.SkipDir
			}
		}

		p, err := build.Default.ImportDir(walkPath, 0)
		if err != nil {
			if nogoErr := (*build.NoGoError)(nil); errors.As(err, &nogoErr) {
				// No .go files found in directory. That's ok, we'll keep
				// searching.
				return nil
			}
			return err
		}

		rel, err := filepath.Rel(root, p.Dir)
		if err != nil {
			return err
		}
		if rel == "." {
			rel = "" // the module root, as trimPathPrefix names it
		}
		stable, err := hasStableDirective(p.Dir, p.GoFiles)
		if err != nil {
			return err
		}
		pkgPaths[filepath.ToSlash(rel)] = stable
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("listing packages in %s: %v", root, err)
	}
	return pkgPaths, nil
}

// hasStableDirective reports whether any of files in dir has stableDirective
// in the comment block directly above its package clause. Only the package
// clause is parsed
func hasStableDirective(dir string, files []string) (bool, error) {
	fset := token.NewFileSet()
	for _, name := range files {
		f, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, parser.PackageClauseOnly|parser.ParseComments)
		if err != nil {
			return false, err
		}
		if f.Doc == nil {
			continue
		}
		for _, c := range f.Doc.List {
			if c.Text == stableDirective {
				return true, nil
			}
		}
	}
	return false, nil
}

// loadModulePackages type-checks the packages of m whose relative paths are
// in check, and stores them in module info
func loadModulePackages(ctx context.Context, m *moduleInfo, check map[string]bool) (err error) {
	var pkgPaths []string
	for rel := range check {
		if _, ok := m.pkgPaths[rel]; ok {
			pkgPaths = append(pkgPaths, path.Join(m.modPath, rel))
		}
	}
	m.pkgs, err = loadPackages(ctx, m.modRoot, pkgPaths)
	return err
}

// loadPackages type-checks pkgPaths with modRoot as the main module and
// returns them sorted by package path. Package errors are reported in each
// package's Errors field; err is set only if loading failed as a whole.
func loadPackages(ctx context.Context, modRoot string, pkgPaths []string) (pkgs []*packages.Package, err error) {
	cfg := &packages.Config{
		Mode:    packages.NeedName | packages.NeedTypes | packages.NeedImports | packages.NeedDeps,
		Dir:     modRoot,
		Context: ctx,
	}
	if len(pkgPaths) > 0 {
		pkgs, err = packages.Load(cfg, pkgPaths...)
		if err != nil {
			return nil, err
		}
	}

	// Sort the returned packages by path.
	// packages.Load makes no guarantee about the order of returned packages.
	sort.Slice(pkgs, func(i, j int) bool {
		return pkgs[i].PkgPath < pkgs[j].PkgPath
	})

	// Trim modRoot from file paths in errors.
	prefix := modRoot + string(os.PathSeparator)
	for _, pkg := range pkgs {
		for i := range pkg.Errors {
			pkg.Errors[i].Pos = strings.TrimPrefix(pkg.Errors[i].Pos, prefix)
		}
	}

	return pkgs, nil
}

// prepareDownloadedModule downloads version of modPath (the latest release if
// version is "") and collects its packages. Packages are type-checked later by
// loadModulePackages.
func prepareDownloadedModule(ctx context.Context, modPath, version string) (m moduleInfo, err error) {
	m = moduleInfo{modPath: modPath} // already checked by prepareLocalModule
	if version == "" {
		// Unspecified version: use the latest release.
		m.versionInferred = true
		if m.version, err = getBaseVersion(ctx, modPath); err != nil {
			return moduleInfo{}, err
		}
	} else {
		_, pathMajor, _ := module.SplitPathVersion(modPath)
		if err := module.CheckPathMajor(version, pathMajor); err != nil {
			return moduleInfo{}, fmt.Errorf("base version %s does not belong to module %s: %w", version, modPath, err)
		}
		m.version = version
	}

	if m.modRoot, err = downloadModule(ctx, module.Version{Path: modPath, Version: m.version}); err != nil {
		return moduleInfo{}, err
	}

	// Packages are loaded in place from the module cache. The directory is
	// read-only, which is fine: a tidy go.mod and go.sum need no writes.
	if m.pkgPaths, err = collectImportPaths(m.modRoot); err != nil {
		return moduleInfo{}, err
	}
	return m, nil
}

func getBaseVersion(ctx context.Context, modPath string) (baseVersion string, err error) {
	// use @latest
	cmd := exec.CommandContext(ctx, "go", "list", "-m", "-f", "{{.Version}}", modPath+"@latest")
	cmd.Dir = os.TempDir() // run outside the repo so a local go.mod doesn't affect the query

	out, err := cmd.Output()
	if err != nil {
		var xerr *exec.ExitError
		if errors.As(err, &xerr) && strings.Contains(string(xerr.Stderr), "no matching versions") {
			return "", fmt.Errorf("no released version of %s found; pass -base=vX.Y.Z", modPath)
		}
		return "", cleanCmdError(err)
	}
	return strings.TrimSpace(string(out)), nil
}

// downloadModule downloads a specific version of a module to the
// module cache using 'go mod download'.
func downloadModule(ctx context.Context, m module.Version) (modRoot string, err error) {
	cmd := exec.CommandContext(ctx, "go", "mod", "download", "-json", "--", m.Path+"@"+m.Version)
	cmd.Dir = os.TempDir() // run outside the repo so a local go.mod doesn't affect it
	out, err := cmd.Output()
	var xerr *exec.ExitError
	if err != nil {
		var ok bool
		if xerr, ok = err.(*exec.ExitError); !ok {
			return "", err
		}
	}

	// If 'go mod download' exited unsuccessfully but printed well-formed JSON
	// with an error, return that error.
	parsed := struct{ Dir, Error string }{}
	if jsonErr := json.Unmarshal(out, &parsed); jsonErr != nil {
		if xerr != nil {
			return "", cleanCmdError(xerr)
		}
		return "", jsonErr
	}
	if parsed.Error != "" {
		return "", errors.New(parsed.Error)
	}
	if xerr != nil {
		return "", cleanCmdError(xerr)
	}
	return parsed.Dir, nil
}
