// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/bitsorg/bits-store/internal/index"
)

// expireSetup: gcSetup's bucket with a nightly's build (nn99) and its BOM, past their
// expiry, beside objects that must stay; listed and read. It returns the keys.
func expireSetup(t *testing.T) (*Server, *memStore, *index.Index, map[string]string) {
	s, m, x, _ := gcSetup(t)
	ctx := context.Background()
	keys := map[string]string{
		"build":     "TT/el9/store/nn/nn99/ROOT-master-1.el9.tar.gz",
		"bom":       "MM/release_n-1/ROOT.el9.json",
		"certified": "TT/el9/store/aa/aa/a-1-1.el9.tar.gz",
		"later":     "TT/el9/store/ll/ll11/l-1-1.el9.tar.gz",
		"unmarked":  "TT/el9/store/uu/uu11/u-1-1.el9.tar.gz", // the index says expired, its metadata not
	}
	m.objs[keys["build"]] = []byte("nightly")
	m.objs[keys["bom"]] = []byte(`{"build_id": "release_n-1", "packages": [{"hash": "nn99", "effective_architecture": "el9"},` +
		`{"hash": "bb22", "effective_architecture": "el9"}]}`)
	m.objs[keys["later"]] = []byte("tomorrow")
	m.objs[keys["unmarked"]] = []byte("no expiry of its own")
	now := s.now().Add(s.verifyEvery)
	s.now = func() time.Time { return now }
	s.verifyDue(ctx, map[string]time.Time{})
	s.readManifests(ctx)
	past, future := now.Add(-time.Hour).UTC().Truncate(time.Second), now.Add(time.Hour).UTC().Truncate(time.Second)
	for name, at := range map[string]time.Time{"build": past, "bom": past, "certified": past, "later": future, "unmarked": past} {
		k := keys[name]
		if name != "unmarked" {
			m.meta[k] = map[string]string{"bits-expire": at.Format(time.RFC3339)}
		}
		o, _, _ := x.Get(ctx, s.place["s3"], k)
		o.Key, o.Expire = k, at
		if err := x.Put(ctx, s.place["s3"], o, now); err != nil {
			t.Fatal(err)
		}
	}
	return s, m, x, keys
}

// What expired goes, its BOM's entries with it; a certified package, an object not yet
// expired, and one whose own metadata names no expiry stay.
func TestExpiryDeletes(t *testing.T) {
	s, m, x, keys := expireSetup(t)
	ctx := context.Background()
	if roots, _, _ := x.Roots(ctx, s.place["s3"], s.manifestKeys.IDs()); !roots["bb22"] {
		t.Fatal("the BOM keeps bb22 before")
	}
	s.expireDue(ctx)
	for name, gone := range map[string]bool{"build": true, "bom": true, "certified": false, "later": false, "unmarked": false} {
		if m.has(keys[name]) == gone {
			t.Errorf("%s: gone %v, want %v", name, !gone, gone)
		}
		if _, ok := indexed(t, s, "s3", keys[name]); ok == gone {
			t.Errorf("%s: indexed %v", name, ok)
		}
	}
	if roots, _, _ := x.Roots(ctx, s.place["s3"], s.manifestKeys.IDs()); roots["bb22"] || roots["nn99"] {
		t.Fatal("the expired BOM still keeps its packages")
	}
}

// While the index may not stand for the bucket (no manifest keys, say), nothing goes.
func TestExpiryRefused(t *testing.T) {
	s, m, _, keys := expireSetup(t)
	s.manifestKeys = nil
	s.expireDue(context.Background())
	if !m.has(keys["build"]) || !m.has(keys["bom"]) {
		t.Fatal("deleted though refused")
	}
}

// An upload of the name under way keeps it for the next pass.
func TestExpiryWaitsForAnUpload(t *testing.T) {
	s, m, _, keys := expireSetup(t)
	s.uploads.lease(s.place["s3"], "TT/el9/store/nn/nn99/", s.now())
	s.expireDue(context.Background())
	if !m.has(keys["build"]) || m.has(keys["bom"]) {
		t.Fatal("not as leased")
	}
}

// A later build's BOM, not expired, lists the nightly's package (reused): it stays.
func TestExpiryKeepsWhatALaterBOMLists(t *testing.T) {
	s, m, _, keys := expireSetup(t)
	ctx := context.Background()
	later := "MM/release_n-2/ROOT.el9.json"
	m.objs[later] = []byte(`{"build_id": "release_n-2", "packages": [{"hash": "nn99", "effective_architecture": "el9"}]}`)
	now := s.now().Add(s.verifyEvery)
	s.now = func() time.Time { return now }
	s.verifyDue(ctx, map[string]time.Time{})
	s.readManifests(ctx)
	s.expireDue(ctx)
	if !m.has(keys["build"]) || m.has(keys["bom"]) {
		t.Fatal("not kept by the later BOM, or its own BOM kept")
	}
}

// Objects kept, earliest, beyond a batch do not hold up the others.
func TestExpiryReadsPastWhatItKeeps(t *testing.T) {
	s, m, x, keys := expireSetup(t)
	ctx := context.Background()
	o, _, _ := x.Get(ctx, s.place["s3"], keys["certified"])
	for i := range expireBatch + 1 {
		o.Key, o.Expire = fmt.Sprintf("TT/el9/store/aa/aa/z%04d", i), s.now().Add(-48*time.Hour)
		x.Put(ctx, s.place["s3"], o, s.now())
	}
	s.expireDue(ctx)
	if m.has(keys["build"]) {
		t.Fatal("the expired build is held up")
	}
}

// A failing bucket stops the pass after 10 failures in a row.
func TestExpiryStopsOnFailures(t *testing.T) {
	s, m, x, _ := expireSetup(t)
	ctx := context.Background()
	o := index.Object{Size: 1, ETag: "e", Expire: s.now().Add(-time.Hour)}
	for i := range 12 {
		o.Key = fmt.Sprintf("MM/f/%02d", i)
		x.Put(ctx, s.place["s3"], o, s.now())
	}
	stats := 0
	m.onStat = func(key string) error {
		if strings.HasPrefix(key, "MM/f/") {
			stats++
			return errors.New("down")
		}
		return nil
	}
	s.expireDue(ctx)
	if stats != 10 {
		t.Fatalf("%d failed stats", stats)
	}
	s.expireDue(ctx) // those that failed are left for a day: the other two are tried
	if stats != 12 {
		t.Fatalf("%d failed stats, a pass later", stats)
	}
}
