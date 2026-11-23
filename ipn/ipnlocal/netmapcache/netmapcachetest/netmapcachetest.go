// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package netmapcachetest provides a shared contract test suite for
// implementations of [netmapcache.Store].
package netmapcachetest

import (
	"errors"
	"slices"
	"testing"

	"tailscale.com/ipn/ipnlocal/netmapcache"
	"tailscale.com/util/set"
)

// RunStoreContractTests runs the full Store interface contract test suite
// against the store returned by newStore. It is intended to be called from
// test functions in packages that provide a [netmapcache.Store] implementation.
func RunStoreContractTests(t *testing.T, newStore func(*testing.T) netmapcache.Store) {
	t.Helper()

	t.Run("StoreAndLoad", func(t *testing.T) {
		store := newStore(t)
		want := []byte("kind of blue")
		if err := store.Store(t.Context(), "miles", want); err != nil {
			t.Fatalf("store value: %v", err)
		}
		got, err := store.Load(t.Context(), "miles")
		if err != nil {
			t.Fatalf("load value: %v", err)
		}
		if string(got) != string(want) {
			t.Errorf("Load = %q, want %q", got, want)
		}
	})

	t.Run("LoadMissing", func(t *testing.T) {
		store := newStore(t)
		_, err := store.Load(t.Context(), "miles-dovis")
		if !errors.Is(err, netmapcache.ErrKeyNotFound) {
			t.Errorf("Load missing key: got err %v, want ErrKeyNotFound", err)
		}
	})

	t.Run("Overwrite", func(t *testing.T) {
		store := newStore(t)
		v1 := []byte("so what")
		v2 := []byte("all blues")
		if err := store.Store(t.Context(), "miles", v1); err != nil {
			t.Fatalf("store initial value: %v", err)
		}
		if err := store.Store(t.Context(), "miles", v2); err != nil {
			t.Fatalf("store replacement value: %v", err)
		}
		got, err := store.Load(t.Context(), "miles")
		if err != nil {
			t.Fatalf("load after overwrite: %v", err)
		}
		if string(got) != string(v2) {
			t.Errorf("Load after overwrite = %q, want %q", got, v2)
		}
	})

	t.Run("OverwriteSameContent", func(t *testing.T) {
		store := newStore(t)
		v := []byte("so what")
		if err := store.Store(t.Context(), "miles", v); err != nil {
			t.Fatalf("store initial value: %v", err)
		}
		if err := store.Store(t.Context(), "miles", v); err != nil {
			t.Fatalf("store same value again: %v", err)
		}
		got, err := store.Load(t.Context(), "miles")
		if err != nil {
			t.Fatalf("load after same-content overwrite: %v", err)
		}
		if string(got) != string(v) {
			t.Errorf("Load after same-content overwrite = %q, want %q", got, v)
		}
	})

	t.Run("Remove", func(t *testing.T) {
		store := newStore(t)
		v := []byte("all blues")
		if err := store.Store(t.Context(), "miles", v); err != nil {
			t.Fatalf("store initial value: %v", err)
		}
		got, err := store.Load(t.Context(), "miles")
		if err != nil {
			t.Fatalf("load initial value: %v", err)
		} else if string(got) != string(v) {
			t.Fatalf("load initial value = %q, want %q", got, v)
		}
		if err := store.Remove(t.Context(), "miles"); err != nil {
			t.Fatalf("remove key: %v", err)
		}
		_, err = store.Load(t.Context(), "miles")
		if !errors.Is(err, netmapcache.ErrKeyNotFound) {
			t.Errorf("Load after Remove: got err %v, want ErrKeyNotFound", err)
		}
	})

	t.Run("RemoveMissing", func(t *testing.T) {
		store := newStore(t)
		if err := store.Remove(t.Context(), "nonexistent-key"); err != nil {
			t.Errorf("Remove nonexistent key: got %v, want nil", err)
		}
	})

	t.Run("ListEmpty", func(t *testing.T) {
		store := newStore(t)
		var got []string
		for key, err := range store.List(t.Context(), "") {
			if err != nil {
				t.Fatalf("list all keys: %v", err)
			}
			got = append(got, key)
		}
		if len(got) != 0 {
			t.Errorf("List empty store: got %v, want nothing", got)
		}
	})

	t.Run("ListPrefix", func(t *testing.T) {
		store := newStore(t)
		for _, kv := range []struct{ k, v string }{
			{"peer-a", "so what"},
			{"peer-b", "all blues"},
			{"user-x", "blue in green"},
		} {
			if err := store.Store(t.Context(), kv.k, []byte(kv.v)); err != nil {
				t.Fatalf("store %q: %v", kv.k, err)
			}
		}
		var got []string
		for key, err := range store.List(t.Context(), "peer-") {
			if err != nil {
				t.Fatalf("list with prefix: %v", err)
			}
			got = append(got, key)
		}
		want := []string{"peer-a", "peer-b"}
		if !slices.Equal(got, want) {
			t.Errorf("List(peer-) = %v, want %v", got, want)
		}
	})

	t.Run("Clear", func(t *testing.T) {
		store := newStore(t)
		for _, k := range []string{"miles", "dewey", "davis"} {
			if err := store.Store(t.Context(), k, []byte(k)); err != nil {
				t.Fatalf("store %q: %v", k, err)
			}
		}
		if err := store.Clear(t.Context()); err != nil {
			t.Fatalf("clear store: %v", err)
		}
		var got []string
		for key, err := range store.List(t.Context(), "") {
			if err != nil {
				t.Fatalf("list after clear: %v", err)
			}
			got = append(got, key)
		}
		if len(got) != 0 {
			t.Errorf("List after Clear: got %v, want nothing", got)
		}
		// Store must be usable after Clear.
		v := []byte("all blues")
		if err := store.Store(t.Context(), "miles", v); err != nil {
			t.Errorf("store after clear: %v", err)
		}
		got2, err := store.Load(t.Context(), "miles")
		if err != nil {
			t.Errorf("load after clear: %v", err)
		}
		if string(got2) != string(v) {
			t.Errorf("Load after Clear+Store = %q, want %q", got2, string(v))
		}
	})

	t.Run("RemoveStaleItems", func(t *testing.T) {
		t.Run("Basic", func(t *testing.T) {
			// Keys not in wantKeys are removed, wanted keys survive.
			store := newStore(t)
			for _, kv := range []struct{ k, v string }{
				{"peer-a", "so what"}, {"peer-b", "all blues"}, {"user-x", "blue in green"},
			} {
				if err := store.Store(t.Context(), kv.k, []byte(kv.v)); err != nil {
					t.Fatalf("store %q: %v", kv.k, err)
				}
			}
			want := set.Of(netmapcache.CacheKey("peer-a"), netmapcache.CacheKey("peer-b"))
			removed, err := store.RemoveStaleItems(t.Context(), want)
			if err != nil {
				t.Fatalf("RemoveStaleItems: %v", err)
			}
			slices.Sort(removed)
			if wantRemoved := []netmapcache.CacheKey{"user-x"}; !slices.Equal(removed, wantRemoved) {
				t.Errorf("removed = %v, want %v", removed, wantRemoved)
			}
			for _, k := range []string{"peer-a", "peer-b"} {
				if _, err := store.Load(t.Context(), k); err != nil {
					t.Errorf("key %q should still exist: %v", k, err)
				}
			}
			if _, err := store.Load(t.Context(), "user-x"); !errors.Is(err, netmapcache.ErrKeyNotFound) {
				t.Errorf("key %q should be gone, got err %v", "user-x", err)
			}
		})

		t.Run("EmptyWantKeys", func(t *testing.T) {
			// Empty wantKeys removes everything.
			store := newStore(t)
			for _, k := range []string{"davis", "miles"} {
				if err := store.Store(t.Context(), k, []byte(k)); err != nil {
					t.Fatalf("store %q: %v", k, err)
				}
			}
			removed, err := store.RemoveStaleItems(t.Context(), make(set.Set[netmapcache.CacheKey]))
			if err != nil {
				t.Fatalf("RemoveStaleItems: %v", err)
			}
			slices.Sort(removed)
			if want := []netmapcache.CacheKey{"davis", "miles"}; !slices.Equal(removed, want) {
				t.Errorf("removed = %v, want %v", removed, want)
			}
			var remaining []string
			for key, err := range store.List(t.Context(), "") {
				if err != nil {
					t.Fatalf("list after RemoveStaleItems: %v", err)
				}
				remaining = append(remaining, key)
			}
			if len(remaining) != 0 {
				t.Errorf("store not empty after RemoveStaleItems({}): %v", remaining)
			}
		})

		t.Run("AllWanted", func(t *testing.T) {
			// When all existing keys are wanted, nothing is removed.
			store := newStore(t)
			for _, k := range []string{"davis", "miles"} {
				if err := store.Store(t.Context(), k, []byte(k)); err != nil {
					t.Fatalf("store %q: %v", k, err)
				}
			}
			want := set.Of(netmapcache.CacheKey("davis"), netmapcache.CacheKey("miles"))
			removed, err := store.RemoveStaleItems(t.Context(), want)
			if err != nil {
				t.Fatalf("RemoveStaleItems: %v", err)
			}
			if len(removed) != 0 {
				t.Errorf("removed = %v, want nothing", removed)
			}
			for _, k := range []string{"davis", "miles"} {
				if _, err := store.Load(t.Context(), k); err != nil {
					t.Errorf("key %q should still exist: %v", k, err)
				}
			}
		})
	})
}
