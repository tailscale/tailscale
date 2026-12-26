package main

import (
	"fmt"
	"strings"

	"golang.org/x/exp/apidiff"
	"golang.org/x/tools/go/packages"
)

type report struct {
	base    moduleInfo
	release moduleInfo

	packages                []packageReport
	haveIncompatibleChanges bool
	haveBaseErrors          bool
	haveReleaseErrors       bool
}

// makeReleaseReport pairs the loaded packages of base and release by path and
// reports the API changes in each.
func makeReleaseReport(base, release moduleInfo) report {
	r := report{base: base, release: release}
	for _, pair := range zipPackages(base.modPath, base.pkgs, release.modPath, release.pkgs) {
		basePkg, releasePkg := pair.base, pair.release
		switch {
		case releasePkg == nil:
			// Deleting a whole stable package is how it is retired on purpose
			// (say v1 replaced by v2), so it is reported but doesn't fail.
			r.addPackage(packageReport{
				path:       basePkg.PkgPath,
				baseErrors: basePkg.Errors,
				Report:     apidiff.Report{Changes: []apidiff.Change{{Message: "package deleted; no longer checked", Compatible: true}}},
			})

		case basePkg == nil:
			r.addPackage(packageReport{
				path:          releasePkg.PkgPath,
				releaseErrors: releasePkg.Errors,
				Report:        apidiff.Report{Changes: []apidiff.Change{{Message: "package added", Compatible: true}}},
			})

		case basePkg.Name != "main" && releasePkg.Name != "main":
			var changes []apidiff.Change
			rel := trimPathPrefix(basePkg.PkgPath, base.modPath)
			if base.pkgPaths[rel] && !release.pkgPaths[rel] {
				changes = append(changes, apidiff.Change{Message: "package no longer marked " + stableDirective})
			}
			changes = append(changes, apidiff.Changes(basePkg.Types, releasePkg.Types).Changes...)
			r.addPackage(packageReport{
				path:          basePkg.PkgPath,
				baseErrors:    basePkg.Errors,
				releaseErrors: releasePkg.Errors,
				Report:        apidiff.Report{Changes: changes},
			})
		}
	}
	return r
}

type packageReport struct {
	apidiff.Report            // Go API changes
	path                      string
	baseErrors, releaseErrors []packages.Error
}

type packagePair struct {
	base, release *packages.Package
}

func zipPackages(baseModPath string, basePkgs []*packages.Package, releaseModPath string, releasePkgs []*packages.Package) []packagePair {
	baseIndex, releaseIndex := 0, 0
	var pairs []packagePair
	for baseIndex < len(basePkgs) || releaseIndex < len(releasePkgs) {
		var basePkg, releasePkg *packages.Package
		var baseSuffix, releaseSuffix string
		if baseIndex < len(basePkgs) {
			basePkg = basePkgs[baseIndex]
			baseSuffix = trimPathPrefix(basePkg.PkgPath, baseModPath)
		}
		if releaseIndex < len(releasePkgs) {
			releasePkg = releasePkgs[releaseIndex]
			releaseSuffix = trimPathPrefix(releasePkg.PkgPath, releaseModPath)
		}

		var pair packagePair
		if basePkg != nil && (releasePkg == nil || baseSuffix < releaseSuffix) {
			// Package removed
			pair = packagePair{basePkg, nil}
			baseIndex++
		} else if releasePkg != nil && (basePkg == nil || releaseSuffix < baseSuffix) {
			// Package added
			pair = packagePair{nil, releasePkg}
			releaseIndex++
		} else {
			// Matched packages.
			pair = packagePair{basePkg, releasePkg}
			baseIndex++
			releaseIndex++
		}
		pairs = append(pairs, pair)
	}
	return pairs
}

// trimPathPrefix returns p without prefix, matching only on path-element
// boundaries. If p is not under prefix, it returns p unchanged.
func trimPathPrefix(p, prefix string) string {
	if p == prefix {
		return ""
	}
	if rest, ok := strings.CutPrefix(p, prefix+"/"); ok {
		return rest
	}
	return p
}

func (r *report) addPackage(p packageReport) {
	r.packages = append(r.packages, p)
	if len(p.baseErrors) == 0 && len(p.releaseErrors) == 0 {
		// Only count compatible and incompatible changes if there were no errors.
		// When there are errors, definitions may be missing, and fixes may appear
		// incompatible when they are not. Changes will still be reported, but
		// they won't affect the exit status.
		for _, c := range p.Changes {
			r.haveIncompatibleChanges = r.haveIncompatibleChanges || !c.Compatible
		}
	}
	if len(p.baseErrors) > 0 {
		r.haveBaseErrors = true
	}
	if len(p.releaseErrors) > 0 {
		r.haveReleaseErrors = true
	}
}

func (r *report) isSuccessful() bool {
	return !r.haveIncompatibleChanges && !r.haveReleaseErrors
}

// String returns a human-readable report that lists errors, compatible changes,
// and incompatible changes in each package, followed by a summary.
func (r *report) String() string {
	buf := &strings.Builder{}
	for _, p := range r.packages {
		buf.WriteString(p.String())
	}

	buf.WriteString("# summary\n")
	if r.base.versionInferred {
		fmt.Fprintf(buf, "Inferred base version: %s\n", r.base.version)
	} else {
		fmt.Fprintf(buf, "Base version: %s\n", r.base.version)
	}

	if r.haveBaseErrors {
		fmt.Fprintln(buf, "Errors were found in the base version. Some API changes may be omitted.")
	}

	switch {
	case r.haveReleaseErrors:
		fmt.Fprintln(buf, "Errors were found in the local version.")
	case r.haveIncompatibleChanges:
		fmt.Fprintln(buf, "Incompatible changes were found.")
	default:
		fmt.Fprintln(buf, "No incompatible changes.")
	}

	return buf.String()
}

func (p *packageReport) String() string {
	if len(p.Changes) == 0 && len(p.baseErrors) == 0 && len(p.releaseErrors) == 0 {
		return ""
	}
	buf := &strings.Builder{}
	fmt.Fprintf(buf, "# %s\n", p.path)
	if len(p.baseErrors) > 0 {
		fmt.Fprintf(buf, "## errors in base version:\n")
		for _, e := range p.baseErrors {
			fmt.Fprintln(buf, e)
		}
		buf.WriteByte('\n')
	}
	if len(p.releaseErrors) > 0 {
		fmt.Fprintf(buf, "## errors in local version:\n")
		for _, e := range p.releaseErrors {
			fmt.Fprintln(buf, e)
		}
		buf.WriteByte('\n')
	}
	var api [2][]string // [0] incompatible, [1] compatible messages
	for _, c := range p.Changes {
		api[b2i(c.Compatible)] = append(api[b2i(c.Compatible)], c.Message)
	}
	writeSection(buf, "incompatible changes", api[0])
	writeSection(buf, "compatible changes", api[1])
	if len(p.Changes) > 0 {
		buf.WriteByte('\n')
	}
	return buf.String()
}

func writeSection(buf *strings.Builder, title string, msgs []string) {
	if len(msgs) == 0 {
		return
	}
	fmt.Fprintf(buf, "## %s\n", title)
	for _, m := range msgs {
		fmt.Fprintln(buf, m)
	}
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}
