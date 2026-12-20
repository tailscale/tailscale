// apicompat reports incompatible changes to packages only marked as
// stable,comparing the module in the current working tree against
// a release version of the module.
//
// A package opts in with the //apicompat:stable directive in the comment
// block directly above its package definition:
//
//	// Package foojsonv1 defines the JSON output of "tailscale foo".
//	//
//	//apicompat:stable
//	package foojsonv1
//
// A package is checked if it is marked in either version. Its Go API is
// compared with golang.org/x/exp/apidiff. Removing the marker from a package
// that still exists is reported as an incompatible change; deleting the whole
// package (for example when it is replaced by a new vN+1 package) is reported
// but does not fail the check.
//
// Usage:
//
//	go run ./tool/apicompat [-base=vX.Y.Z]
//
// The base version defaults to the module's latest release, as reported by
// "go list -m <module>@latest". Use -base to compare against a specific
// release instead, such as the previous patch release on a release branch.
//
// The exit status is 0 if no incompatible changes were found, and 1 if there
// were incompatible changes, errors loading the local packages, or a failure
// running the check.
//
// Parts of this program are derived from golang.org/x/exp/cmd/gorelease.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"os"

	"golang.org/x/mod/module"
)

// stableDirective marks a package whose API is checked.
// It goes in the comment block directly above the package clause.
const stableDirective = "//apicompat:stable"

func main() {
	log.SetFlags(0)
	log.SetPrefix("apicompat: ")
	wd, err := os.Getwd()
	if err != nil {
		log.Fatal(err)
	}
	success, err := runCheck(context.Background(), os.Stdout, wd, os.Args[1:])
	if err != nil {
		log.Fatal(err)
	}
	if !success {
		os.Exit(1)
	}
}

func runCheck(ctx context.Context, w io.Writer, dir string, args []string) (success bool, err error) {

	fs := flag.NewFlagSet("apicompat", flag.ContinueOnError)

	var baseVersion string
	fs.StringVar(&baseVersion, "base", "", "previous version to compare with")

	if err := fs.Parse(args); err != nil {
		return false, err
	}
	if fs.NArg() > 0 {
		return false, fmt.Errorf("usage: apicompat [-base=version]: no arguments allowed")
	}
	if baseVersion != "" && baseVersion != module.CanonicalVersion(baseVersion) {
		return false, fmt.Errorf("-base %q must be a canonical version like v1.2.3", baseVersion)
	}

	modRoot, err := findModuleRoot(dir)
	if err != nil {
		return false, err
	}

	release, err := prepareLocalModule(modRoot)
	if err != nil {
		return false, err
	}

	base, err := prepareDownloadedModule(ctx, release.modPath, baseVersion)
	if err != nil {
		return false, err
	}

	// Check a package if it is marked on either side: removing the marker
	// is itself a break, so the base's markers count too.
	check := make(map[string]bool)
	for _, m := range []moduleInfo{base, release} {
		for rel, stable := range m.pkgPaths {
			if stable {
				check[rel] = true
			}
		}
	}
	if len(check) == 0 {
		fmt.Fprintf(w, "no packages marked %s; nothing to check\n", stableDirective)
		return true, nil
	}
	if err := loadModulePackages(ctx, &release, check); err != nil {
		return false, err
	}
	if err := loadModulePackages(ctx, &base, check); err != nil {
		return false, err
	}

	report := makeReleaseReport(base, release)
	fmt.Fprint(w, report.String())
	return report.isSuccessful(), nil
}
