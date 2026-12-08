// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package must

import "testing"

func Do(err error) {}

func Get[T any](v T, err error) T { return v }

func Get2[T any, U any](v1 T, v2 U, err error) (T, U) { return v1, v2 }

func ForTest(t testing.TB) forTest { return forTest{} }

type forTest struct{}

func (forTest) Do(err error) {}

func (forTest) Get(v any, err error) any { return v }

func (forTest) Get2(v1, v2 any, err error) (any, any) { return v1, v2 }
