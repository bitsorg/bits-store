// SPDX-License-Identifier: Apache-2.0

package server

import (
	"cmp"
	"context"
	"fmt"
	"log"
	"maps"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/bitsorg/bits-store/internal/index"
)

// Expiry (config "expire"): an object whose uploader set expire_days (a nightly's build
// and its BOM) is deleted once that passed. A package a manifest not itself expired
// lists stays (certified, or reused by a later build), so a bucket of packages goes
// only while its index stands for it (gcRefused).
const (
	expireEvery   = time.Hour
	expireBatch   = 1000 // objects read from the index at a time
	expireTimeout = 30 * time.Minute
)

// expireDue deletes what expired in each keyed bucket.
func (s *Server) expireDue(ctx context.Context) {
	if s.index == nil {
		return
	}
	packages, mans, places := map[string]bool{}, map[string][]string{}, map[string]bool{}
	for _, b := range s.bindings {
		at := s.place[b.Volume]
		switch {
		case b.Gate != "": // a group's builds: no manifests to keep them
		case b.Format == "tarballs":
			packages[at] = true
		case b.Format == "manifests":
			mans[at] = append(mans[at], strings.TrimSuffix(b.KeyPrefix, "/"))
		}
	}
	for n, st := range s.stores {
		if !st.Anonymous() {
			places[s.place[n]] = true
		}
	}
	for _, at := range slices.Sorted(maps.Keys(places)) {
		bctx, cancel := context.WithTimeout(ctx, expireTimeout)
		s.expireBucket(bctx, at, s.keyed(at), packages[at], mans[at])
		cancel()
	}
}

// expireBucket deletes the bucket's expired objects; with packages, none a manifest
// keeps, and none at all while the index may not stand for the bucket. An object that
// failed is left for a day; the pass stops after 10 failures in a row.
func (s *Server) expireBucket(ctx context.Context, at, volume string, packages bool, mans []string) {
	now := s.now()
	due, err := s.index.Expired(ctx, at, now, index.Object{}, expireBatch)
	if err != nil || len(due) == 0 {
		if err != nil {
			s.errorf("index_read_failed", volume, "expiry: volume %q: %v", volume, err)
		}
		return
	}
	kept := map[string]bool{}
	if packages {
		why, err := s.gcRefused(ctx, at, volume, mans)
		if why == "" && err == nil {
			kept, err = s.index.Kept(ctx, at, now)
		}
		if why == "" && err == nil {
			why, err = s.strayRoots(ctx, at, volume, kept)
		}
		if why != "" || err != nil {
			s.warnf("expiry_refused", volume, "expiry: volume %q: objects past their expiry kept: %s",
				volume, cmp.Or(why, fmt.Sprint(err)))
			return
		}
	}
	if s.expireLeft == nil {
		s.expireLeft = map[string]time.Time{} // the verify loop's alone
	}
	var deleted, failed int
	var freed int64
	for len(due) > 0 && failed < 10 && ctx.Err() == nil {
		for _, o := range due {
			if failed >= 10 || ctx.Err() != nil {
				break
			}
			if kept[strings.ToLower(path.Base(path.Dir(o.Key)))] || now.Sub(s.expireLeft[at+" "+o.Key]) < 24*time.Hour {
				continue
			}
			switch ok, err := s.expireOne(ctx, at, volume, o, now); {
			case err != nil:
				s.warnf("expiry_failed", o.Key, "expiry: %s: %v; tried again in a day", o.Key, err)
				s.expireLeft[at+" "+o.Key] = now
				failed++
			case ok:
				deleted, freed, failed = deleted+1, freed+o.Size, 0
			}
		}
		if ctx.Err() != nil {
			break
		}
		if due, err = s.index.Expired(ctx, at, now, due[len(due)-1], expireBatch); err != nil {
			s.errorf("index_read_failed", volume, "expiry: volume %q: %v", volume, err)
			break
		}
	}
	if deleted > 0 { // a BOM gone: what it listed is no longer kept by it
		if _, err := s.index.DropGoneManifests(context.WithoutCancel(ctx), at); err != nil {
			s.errorf("index_write_failed", volume, "expiry: volume %q: manifests: %v", volume, err)
		}
		log.Printf("expiry: volume %q: %d deleted (%s)", volume, deleted, bytesOf(freed))
	}
	if failed >= 10 || ctx.Err() != nil {
		log.Printf("expiry: volume %q: stopped (10 failures in a row, or %s): the next pass goes on", volume, expireTimeout)
	}
	for k, t := range s.expireLeft {
		if now.Sub(t) >= 24*time.Hour {
			delete(s.expireLeft, k)
		}
	}
}

// expireOne deletes o when the bucket holds it as indexed and its own metadata says
// it expired; its name and folder leased, as an upload leases them. False: left.
func (s *Server) expireOne(ctx context.Context, at, volume string, o index.Object, now time.Time) (bool, error) {
	for _, l := range []string{o.Key, path.Dir(o.Key) + "/"} {
		if !s.uploads.lease(at, l, now) {
			return false, nil // an upload under way: the next pass
		}
		defer s.uploads.release(at, l)
	}
	st := s.stores[volume]
	octx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	fi, found, err := st.Stat(octx, o.Key)
	if err != nil {
		return false, err
	}
	if !found || fi.Size != o.Size || fi.ETag != o.ETag || expireOf(fi).IsZero() || expireOf(fi).After(now) {
		return false, nil // gone, or not as indexed: the next listing settles it
	}
	if err := st.Remove(octx, o.Key); err != nil {
		return false, err
	}
	s.forgetDeleted(context.WithoutCancel(ctx), at, o.Key, o.ETag)
	log.Printf("expiry: deleted %s %s (expired %s)", o.Key, bytesOf(o.Size), o.Expire.UTC().Format(time.RFC3339))
	return true, nil
}
