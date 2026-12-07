// SPDX-License-Identifier: Apache-2.0

package index

import (
	"context"
	"strings"
	"time"
)

// Common is an indexed common manifest: its ETag and its .sig's when read, and
// whether it verified with the keys now in force.
type Common struct {
	ETag, SigETag string
	Verified      bool
}

// Commons returns the bucket's common manifests by key; verified with keys (their ids).
func (x *Index) Commons(ctx context.Context, bucket, keys string) (map[string]Common, error) {
	rows, err := x.db.QueryContext(ctx, `SELECT key, etag, sig_etag, keys = ? AND verified_by != ''
		FROM manifests WHERE bucket = ? AND kind = ?`, keys, bucket, KindCommon)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]Common{}
	for rows.Next() {
		var k string
		var c Common
		if err := rows.Scan(&k, &c.ETag, &c.SigETag, &c.Verified); err != nil {
			return nil, err
		}
		out[k] = c
	}
	return out, rows.Err()
}

// Unread is how many of the bucket's manifests could not be read, or were read
// with packages skipped (not objects, or hashes not strings), and the first few.
func (x *Index) Unread(ctx context.Context, bucket string) (n int, some []string, err error) {
	const where = ` FROM manifests WHERE bucket = ? AND (kind = ? OR skipped > 0)`
	if err = x.db.QueryRowContext(ctx, `SELECT count(*)`+where, bucket, KindUnread).Scan(&n); err != nil || n == 0 {
		return n, nil, err
	}
	rows, err := x.db.QueryContext(ctx, `SELECT key`+where+` ORDER BY key LIMIT 3`, bucket, KindUnread)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			return 0, nil, err
		}
		some = append(some, k)
	}
	return n, some, rows.Err()
}

// Strays lists the bucket's common-manifest-*.json objects not read as common
// manifests (outside the manifests bindings, or of another kind): a collection
// reads them itself, for their roots.
func (x *Index) Strays(ctx context.Context, bucket string) ([]string, error) {
	rows, err := x.db.QueryContext(ctx, `SELECT o.key FROM objects o
		LEFT JOIN manifests m ON m.bucket = o.bucket AND m.key = o.key
		WHERE o.bucket = ? AND o.key GLOB '*common-manifest-*.json' AND (m.kind IS NULL OR m.kind != ?)
		ORDER BY o.key`, bucket, KindCommon)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// Kept are the hashes a manifest lists (a common manifest or a BOM) that is not itself
// past its expiry at now: what an expiry pass keeps.
func (x *Index) Kept(ctx context.Context, bucket string, now time.Time) (map[string]bool, error) {
	rows, err := x.rdb.QueryContext(ctx, `SELECT DISTINCT e.hash FROM manifest_entries e
		JOIN manifests m ON m.bucket = e.bucket AND m.key = e.key
		LEFT JOIN objects o ON o.bucket = m.bucket AND o.key = m.key
		WHERE e.bucket = ? AND m.kind IN (?, ?) AND (o.expire IS NULL OR o.expire = 0 OR o.expire > ?)`,
		bucket, KindCommon, KindBOM, ms(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			return nil, err
		}
		out[strings.ToLower(h)] = true
	}
	return out, rows.Err()
}

// Roots are the hashes a collection keeps: those any manifest lists (common
// manifests and BOMs, of any build); and the architectures that common manifests
// verified with keys (their ids) list, the only ones a collection may sweep.
func (x *Index) Roots(ctx context.Context, bucket, keys string) (hashes, certified map[string]bool, err error) {
	hashes, certified = map[string]bool{}, map[string]bool{}
	rows, err := x.db.QueryContext(ctx, `
		SELECT e.hash, m.kind = ? AND ? != '' AND m.keys = ? AND m.verified_by != '', e.arch
		  FROM manifest_entries e JOIN manifests m ON m.bucket = e.bucket AND m.key = e.key
		  WHERE e.bucket = ? AND m.kind IN (?, ?)`,
		KindCommon, keys, keys, bucket, KindCommon, KindBOM)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var h, a string
		var verified bool
		if err := rows.Scan(&h, &verified, &a); err != nil {
			return nil, nil, err
		}
		hashes[strings.ToLower(h)] = true
		if verified {
			certified[a] = true
		}
	}
	return hashes, certified, rows.Err()
}
