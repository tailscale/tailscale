// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// The jsonimports tool formats all Go source files in the repository
// to enforce that "json" imports are consistent.
//
// As of Go 1.27, the "encoding/json/v2" and "encoding/json/jsontext"
// packages are part of the standard library.
// In order to enforce consistent usage, we apply the following rules:
//
//   - Imports of the "github.com/go-json-experiment/json" packages
//     are forbidden and rewritten to the standard library:
//     ".../json" becomes "encoding/json/v2",
//     ".../json/jsontext" becomes "encoding/json/jsontext",
//     and ".../json/v1" becomes "encoding/json".
//
//   - Imports of "encoding/json" must be explicitly imported
//     under the package name "jsonv1".
//
//   - Imports of "encoding/json/v2" must be explicitly imported
//     under the package name "jsonv2".
//
//   - Generated files are exempt; they must match their generator's
//     output exactly.
//
// The latter two rules exist to provide clarity when reading code.
// Without them, it is unclear whether "json.Marshal" refers to v1 or v2.
// With them, however, it is clear that "jsonv1.Marshal" is calling v1 and
// that "jsonv2.Marshal" is calling v2.
//
// TODO(@joetsai): At this present moment, there is no guidance given on
// whether to use v1 or v2 for newly written Go source code.
// I will write a document in the near future providing more guidance.
// Feel free to continue using v1 "encoding/json" as you are accustomed to.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"

	"tailscale.com/syncs"
	"tailscale.com/util/must"
	"tailscale.com/util/safediff"
)

func main() {
	update := flag.Bool("update", false, "update all Go source files")
	flag.Parse()

	// Change working directory to Git repository root.
	repoRoot := strings.TrimSuffix(string(must.Get(exec.Command(
		"git", "rev-parse", "--show-toplevel",
	).Output())), "\n")
	must.Do(os.Chdir(repoRoot))

	// Iterate over all indexed files in the Git repository.
	var printMu sync.Mutex
	var group sync.WaitGroup
	sema := syncs.NewSemaphore(runtime.NumCPU())
	var numDiffs int
	files := string(must.Get(exec.Command("git", "ls-files").Output()))
	for file := range strings.Lines(files) {
		sema.Acquire()
		group.Go(func() {
			defer sema.Release()

			// Ignore non-Go source files.
			file = strings.TrimSuffix(file, "\n")
			if !strings.HasSuffix(file, ".go") {
				return
			}

			// Format all "json" imports in the Go source file.
			srcIn := must.Get(os.ReadFile(file))
			srcOut := mustFormatFile(srcIn)

			// Print differences with each formatted file.
			if !bytes.Equal(srcIn, srcOut) {
				numDiffs++

				printMu.Lock()
				fmt.Println(file)
				lines, _ := safediff.Lines(string(srcIn), string(srcOut), -1)
				for line := range strings.Lines(lines) {
					fmt.Print("\t", line)
				}
				fmt.Println()
				printMu.Unlock()

				// If -update is specified, write out the changes.
				if *update {
					mode := must.Get(os.Stat(file)).Mode()
					must.Do(os.WriteFile(file, srcOut, mode))
				}
			}
		})
	}
	group.Wait()

	// Report whether any differences were detected.
	if numDiffs > 0 && !*update {
		fmt.Printf(`%d files with "json" imports that need formatting`+"\n", numDiffs)
		fmt.Println("Please run:")
		fmt.Println("\t./tool/go run tailscale.com/cmd/jsonimports -update")
		os.Exit(1)
	}
}
