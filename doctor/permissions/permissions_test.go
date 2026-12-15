// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package permissions

import (
	"fmt"
	"os"
	"runtime"
	"strings"
	"testing"
)

func TestPermissionsImpl(t *testing.T) {
	var out strings.Builder
	logf := func(format string, args ...any) {
		msg := fmt.Sprintf(format, args...)
		t.Log(msg)
		out.WriteString(msg)
		out.WriteByte('\n')
	}
	if err := permissionsImpl(logf); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "linux" {
		return
	}
	got := out.String()
	for _, want := range []string{
		fmt.Sprintf("ruid=%d(", os.Getuid()),
		fmt.Sprintf("euid=%d(", os.Geteuid()),
		fmt.Sprintf("rgid=%d(", os.Getgid()),
		fmt.Sprintf("egid=%d(", os.Getegid()),
	} {
		if !strings.Contains(got, want) {
			t.Errorf("permissionsImpl output %q does not contain %q", got, want)
		}
	}
}
