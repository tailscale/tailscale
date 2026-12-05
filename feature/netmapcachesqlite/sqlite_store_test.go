// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_netmapcachesqlite && !ts_omit_cachenetmap

package netmapcachesqlite

import (
	"crypto/sha256"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"tailscale.com/ipn/ipnlocal/netmapcache"
	"tailscale.com/ipn/ipnlocal/netmapcache/netmapcachetest"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/types/netmap"
	"tailscale.com/util/set"
)

// TestStoreContract runs the shared Store interface contract suite against SQLiteStore.
func TestStoreContract(t *testing.T) {
	netmapcachetest.RunStoreContractTests(t, func(t *testing.T) netmapcache.Store {
		t.Helper()
		store, err := newStore(t.Context(), t.TempDir(), t.Logf)
		if err != nil {
			t.Fatalf("create store: %v", err)
		}
		t.Cleanup(func() { store.Close(t.Context()) })
		return store
	})
}

func TestNewStore(t *testing.T) {
	t.Run("FreshDirectory", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "netmap-cache.sqlite3")
		v := []byte("all blues")

		if _, err := os.Stat(dbPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected no db file before newStore; stat err: %v", err)
		}
		store, err := newStore(t.Context(), dir, t.Logf)
		if err != nil {
			t.Fatalf("newStore failed: %v", err)
		}
		t.Cleanup(func() { store.Close(t.Context()) })

		if _, err := os.Stat(dbPath); err != nil {
			t.Fatalf("db file not created: %v", err)
		}
		if err := store.Store(t.Context(), "miles", v); err != nil {
			t.Fatalf("store value: %v", err)
		}
		got, err := store.Load(t.Context(), "miles")
		if err != nil {
			t.Fatalf("load value: %v", err)
		}
		if string(got) != string(v) {
			t.Errorf("Load = %q, want %q", got, string(v))
		}
	})

	t.Run("ExistingValid", func(t *testing.T) {
		dir := t.TempDir()
		v := []byte("all blues")

		s1, err := newStore(t.Context(), dir, t.Logf)
		if err != nil {
			t.Fatalf("newStore failed: %v", err)
		}
		if err := s1.Store(t.Context(), "miles", v); err != nil {
			t.Fatalf("store initial value: %v", err)
		}
		if err := s1.Close(t.Context()); err != nil {
			t.Fatalf("close initial store: %v", err)
		}

		s2, err := newStore(t.Context(), dir, t.Logf)
		if err != nil {
			t.Fatalf("reopen store: %v", err)
		}
		t.Cleanup(func() { s2.Close(t.Context()) })

		got, err := s2.Load(t.Context(), "miles")
		if err != nil {
			t.Fatalf("load persisted value: %v", err)
		}
		if string(got) != string(v) {
			t.Errorf("Load = %q, want %q", got, string(v))
		}
	})

	t.Run("StaleSchema", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "netmap-cache.sqlite3")
		v := []byte("so what")

		db, err := createDatabase(t.Context(), dbPath)
		if err != nil {
			t.Fatalf("createDatabase: %v", err)
		}
		contentHash := sha256.Sum256(v)
		if _, err := db.ExecContext(t.Context(), upsertObjectSQL, contentHash[:], v); err != nil {
			t.Fatalf("seed object: %v", err)
		}
		if _, err := db.ExecContext(t.Context(), upsertItemSQL, "6d696c6573" /* hex("miles") */, contentHash[:]); err != nil {
			t.Fatalf("seed item: %v", err)
		}
		if _, err := db.ExecContext(t.Context(), "UPDATE schema_version SET version = 0"); err != nil {
			t.Fatalf("downgrade schema version: %v", err)
		}
		db.Close()

		store, err := newStore(t.Context(), dir, t.Logf)
		if err != nil {
			t.Fatalf("newStore on stale db: %v", err)
		}
		t.Cleanup(func() { store.Close(t.Context()) })

		if _, err := store.Load(t.Context(), "miles"); !errors.Is(err, netmapcache.ErrKeyNotFound) {
			t.Errorf("load key after stale rebuild: got %v, want ErrKeyNotFound", err)
		}
	})
}

func TestOpenStore(t *testing.T) {
	t.Run("NonExistent", func(t *testing.T) {
		store, err := openStore(t.Context(), t.TempDir(), t.Logf)
		if err != nil {
			t.Fatalf("openStore on empty dir: %v", err)
		}
		if store != nil {
			store.Close(t.Context())
			t.Errorf("openStore on empty dir: got non-nil store, want nil")
		}
	})

	t.Run("ExistingValid", func(t *testing.T) {
		dir := t.TempDir()
		v := []byte("all blues")

		s1, err := newStore(t.Context(), dir, t.Logf)
		if err != nil {
			t.Fatalf("newStore failed: %v", err)
		}
		if err := s1.Store(t.Context(), "miles", v); err != nil {
			t.Fatalf("store initial value: %v", err)
		}
		if err := s1.Close(t.Context()); err != nil {
			t.Fatalf("close initial store: %v", err)
		}

		s2, err := openStore(t.Context(), dir, t.Logf)
		if err != nil {
			t.Fatalf("openStore failed: %v", err)
		}
		if s2 == nil {
			t.Fatal("openStore returned nil, want non-nil store")
		}
		t.Cleanup(func() { s2.Close(t.Context()) })

		got, err := s2.Load(t.Context(), "miles")
		if err != nil {
			t.Fatalf("load persisted value: %v", err)
		}
		if string(got) != string(v) {
			t.Errorf("Load = %q, want %q", got, string(v))
		}
	})

	t.Run("StaleSchema", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "netmap-cache.sqlite3")

		db, err := createDatabase(t.Context(), dbPath)
		if err != nil {
			t.Fatalf("createDatabase: %v", err)
		}
		if _, err := db.ExecContext(t.Context(), "UPDATE schema_version SET version = 0"); err != nil {
			t.Fatalf("downgrade schema version: %v", err)
		}
		db.Close()

		store, err := openStore(t.Context(), dir, t.Logf)
		if err != nil {
			t.Fatalf("openStore on stale db: %v", err)
		}
		if store != nil {
			store.Close(t.Context())
			t.Errorf("openStore on stale db: got non-nil store, want nil")
		}
		if _, err := os.Stat(dbPath); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("stale db file still exists after openStore: stat err %v", err)
		}
	})
}

func TestFilePermissions(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "netmap-cache.sqlite3")

	store, err := newStore(t.Context(), dir, t.Logf)
	if err != nil {
		t.Fatalf("newStore failed: %v", err)
	}
	t.Cleanup(func() { store.Close(t.Context()) })

	fi, err := os.Stat(dbPath)
	if err != nil {
		t.Fatalf("stat db file: %v", err)
	}
	if got := fi.Mode() & 0777; got != 0600 {
		t.Errorf("db file mode = %04o, want 0600", got)
	}
}

func TestCacheRoundTrip(t *testing.T) {
	dir := t.TempDir()
	nm := newTestNetmap(t)

	s1, err := newStore(t.Context(), dir, t.Logf)
	if err != nil {
		t.Fatalf("newStore failed: %v", err)
	}
	cache1 := netmapcache.NewCache(s1)
	if err := cache1.Store(t.Context(), nm); err != nil {
		t.Fatalf("store netmap: %v", err)
	}
	loaded, err := cache1.Load(t.Context())
	if err != nil {
		t.Fatalf("load netmap: %v", err)
	}
	if !loaded.Cached {
		t.Error("loaded.Cached = false, want true")
	}
	if !loaded.SelfNode.Valid() {
		t.Error("loaded.SelfNode is invalid")
	}
	if loaded.SelfNode.Name() != nm.SelfNode.Name() {
		t.Errorf("loaded SelfNode.Name = %q, want %q", loaded.SelfNode.Name(), nm.SelfNode.Name())
	}
	if err := s1.Close(t.Context()); err != nil {
		t.Fatalf("close store: %v", err)
	}

	// Reopen and verify data survived.
	s2, err := newStore(t.Context(), dir, t.Logf)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	t.Cleanup(func() { s2.Close(t.Context()) })

	loaded2, err := netmapcache.NewCache(s2).Load(t.Context())
	if err != nil {
		t.Fatalf("load netmap after reopen: %v", err)
	}
	if !loaded2.Cached {
		t.Error("loaded2.Cached = false, want true")
	}
	if loaded2.SelfNode.Name() != nm.SelfNode.Name() {
		t.Errorf("loaded2 SelfNode.Name = %q, want %q", loaded2.SelfNode.Name(), nm.SelfNode.Name())
	}
}

func TestRemoveStaleItemsSQLite(t *testing.T) {
	newSQLiteStore := func(t *testing.T) *SQLiteStore {
		t.Helper()
		store, err := newStore(t.Context(), t.TempDir(), t.Logf)
		if err != nil {
			t.Fatalf("create store: %v", err)
		}
		s := store.(*SQLiteStore)
		t.Cleanup(func() { s.Close(t.Context()) })
		return s
	}

	countRows := func(t *testing.T, s *SQLiteStore, table string) int {
		t.Helper()
		var n int
		if err := s.db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM "+table).Scan(&n); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		return n
	}

	t.Run("OrphanObjectsDeleted", func(t *testing.T) {
		// Removing all items must clean up the orphaned object rows too.
		s := newSQLiteStore(t)
		if err := s.Store(t.Context(), "miles", []byte("blue")); err != nil {
			t.Fatalf("store: %v", err)
		}
		if _, err := s.RemoveStaleItems(t.Context(), make(set.Set[netmapcache.CacheKey])); err != nil {
			t.Fatalf("RemoveStaleItems: %v", err)
		}
		if n := countRows(t, s, "objects"); n != 0 {
			t.Errorf("objects after full removal = %d, want 0", n)
		}
	})

	t.Run("SharedObjectKept", func(t *testing.T) {
		// Two items with identical content share one object row.
		// Removing one item must not delete the shared object.
		s := newSQLiteStore(t)
		sameContent := []byte("kind of blue")
		if err := s.Store(t.Context(), "miles", sameContent); err != nil {
			t.Fatalf("store a: %v", err)
		}
		if err := s.Store(t.Context(), "davis", sameContent); err != nil {
			t.Fatalf("store b: %v", err)
		}
		if n := countRows(t, s, "objects"); n != 1 {
			t.Fatalf("expected 1 shared object, got %d", n)
		}

		// Only keep item "miles", remove "davis" and keep the object.
		if _, err := s.RemoveStaleItems(t.Context(), set.Of(netmapcache.CacheKey("miles"))); err != nil {
			t.Fatalf("RemoveStaleItems: %v", err)
		}
		if n := countRows(t, s, "objects"); n != 1 {
			t.Errorf("shared object was deleted, objects = %d, want 1", n)
		}

		// Remove everything.
		if _, err := s.RemoveStaleItems(t.Context(), make(set.Set[netmapcache.CacheKey])); err != nil {
			t.Fatalf("RemoveStaleItems: %v", err)
		}
		if n := countRows(t, s, "objects"); n != 0 {
			t.Errorf("orphaned object not removed, objects = %d, want 0", n)
		}
	})

	t.Run("RemoveLeaveOrphan", func(t *testing.T) {
		// Remove does not delete the object, only the item.
		s := newSQLiteStore(t)
		if err := s.Store(t.Context(), "miles", []byte("flamenco sketches")); err != nil {
			t.Fatalf("store: %v", err)
		}
		if err := s.Remove(t.Context(), "miles"); err != nil {
			t.Fatalf("remove: %v", err)
		}
		if n := countRows(t, s, "objects"); n != 1 {
			t.Fatalf("expected 1 orphaned object after Remove, got %d", n)
		}
		// Delete the stale objects.
		if _, err := s.RemoveStaleItems(t.Context(), make(set.Set[netmapcache.CacheKey])); err != nil {
			t.Fatalf("RemoveStaleItems: %v", err)
		}
		if n := countRows(t, s, "objects"); n != 0 {
			t.Errorf("orphaned object not removed, objects = %d, want 0", n)
		}
	})
}

// newTestNetmap returns a minimal valid netmap for testing.
func newTestNetmap(t *testing.T) *netmap.NetworkMap {
	t.Helper()
	return &netmap.NetworkMap{
		AllCaps: set.Of(nodecap.CacheNetworkMaps),
		SelfNode: (&tailcfg.Node{
			Name: "modal-jazz.ts.net.",
			User: tailcfg.UserID(1),
			Addresses: []netip.Prefix{
				netip.MustParsePrefix("100.64.0.1/32"),
			},
		}).View(),
		UserProfiles: map[tailcfg.UserID]tailcfg.UserProfileView{
			tailcfg.UserID(1): (&tailcfg.UserProfile{
				LoginName:   "miles@ahead.jazz",
				DisplayName: "Miles Dewey Davis III",
			}).View(),
		},
		DERPMap: &tailcfg.DERPMap{
			Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
				1: {},
			},
		},
	}
}
