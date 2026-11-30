// SPDX-License-Identifier: Apache-2.0

package server

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bitsorg/bits-store/internal/index"
	"github.com/bitsorg/bits-store/internal/token"
)

// The admin API: its own listener (-admin-listen), for bits-console's admin pages.
const (
	adminPrefix   = "/_admin/"
	adminLifetime = 15 * time.Minute // the longest an admin token may live
	readLately    = 30 * 24 * time.Hour
)

// The admin API's views (GET), actions (PUT) and questions too long for a URL (POST):
// each path must be in one, else any method its token allows answers it.
var (
	adminViews = map[string]bool{adminPrefix + "summary": true, adminPrefix + "objects": true,
		adminPrefix + "object": true, adminPrefix + "access": true, adminPrefix + "withdrawn": true,
		adminPrefix + "gc": true, adminPrefix + "gc/files": true, adminPrefix + "gc/log": true,
		adminPrefix + "problems": true, adminPrefix + "git": true, adminPrefix + "fills": true}
	adminActions = map[string]bool{adminPrefix + "withdraw": true, adminPrefix + "lift": true,
		adminPrefix + "delete": true, adminPrefix + "gc/plan": true, adminPrefix + "gc/apply": true,
		adminPrefix + "written": true}
	adminQuestions = map[string]bool{adminPrefix + "where": true}
)

// ServeAdmin answers the admin API with the current Server.
func (r *Reloader) ServeAdmin(w http.ResponseWriter, req *http.Request) {
	r.cur.Load().ServeAdmin(w, req)
}

// ServeAdmin answers /_admin/ to an admin key's token allowed the path, logging each request.
func (s *Server) ServeAdmin(w http.ResponseWriter, r *http.Request) {
	code, t, p := s.serveAdmin(w, r)
	who := "-"
	if t != nil {
		who = fmt.Sprintf("sub=%q jti=%q", t.Sub, t.Jti)
	}
	log.Printf("admin %s %s %q %d %s", r.RemoteAddr, r.Method, p, code, who)
}

func (s *Server) serveAdmin(w http.ResponseWriter, r *http.Request) (int, *token.Token, string) {
	p, rawQuery, _ := strings.Cut(r.RequestURI, "?")
	if !strings.HasPrefix(p, adminPrefix) {
		return fail(w, http.StatusNotFound), nil, p
	}
	write := r.Method == http.MethodPut // an action, its JSON in the body
	ask := r.Method == http.MethodPost  // a question, its JSON in the body
	if r.Method != http.MethodGet && r.Method != http.MethodHead && !write && !ask {
		w.Header().Set("Allow", "GET, HEAD, PUT, POST")
		return fail(w, http.StatusMethodNotAllowed), nil, p
	}
	segs, err := token.ParsePath(p)
	if err != nil {
		return fail(w, http.StatusBadRequest), nil, p
	}
	scheme, tok, _ := strings.Cut(r.Header.Get("Authorization"), " ") // the header only, never a cookie
	if !strings.EqualFold(scheme, "Bearer") || len(r.Header.Values("Authorization")) != 1 {
		return fail(w, http.StatusUnauthorized), nil, p
	}
	t, err := s.verify(tok, s.now())
	switch {
	case err != nil:
		log.Printf("admin %s %s %q: %v", r.RemoteAddr, r.Method, p, err)
		return fail(w, http.StatusUnauthorized), nil, p
	case t.Signer != "admin" || time.Duration(t.Exp-t.Iat)*time.Second > adminLifetime:
		log.Printf("admin %s %s %q: not an admin key's token of %v at most", r.RemoteAddr, r.Method, p, adminLifetime)
		return fail(w, http.StatusUnauthorized), nil, p
	case !t.Allows(r.Method, segs):
		return fail(w, http.StatusForbidden), t, p
	}
	if acts, asks := adminActions[p], adminQuestions[p]; (acts || asks || adminViews[p]) && (acts != write || asks != ask) {
		switch {
		case acts:
			w.Header().Set("Allow", "PUT")
		case asks:
			w.Header().Set("Allow", "POST")
		default:
			w.Header().Set("Allow", "GET, HEAD")
		}
		return fail(w, http.StatusMethodNotAllowed), t, p
	}
	switch p {
	case adminPrefix + "withdraw":
		return s.adminWithdraw(w, r, t), t, p
	case adminPrefix + "lift":
		return s.adminLift(w, r, t), t, p
	case adminPrefix + "delete":
		return s.adminDelete(w, r, t), t, p
	case adminPrefix + "written":
		return s.adminWritten(w, r, t), t, p
	case adminPrefix + "gc/plan":
		return s.adminGCPlan(w, r, t), t, p
	case adminPrefix + "gc/apply":
		return s.adminGCApply(w, r, t), t, p
	case adminPrefix + "gc/log":
		return s.adminGCLog(w, rawQuery), t, p
	case adminPrefix + "gc":
		return s.adminGC(w), t, p
	case adminPrefix + "gc/files":
		return s.adminGCFiles(w, rawQuery), t, p
	case adminPrefix + "problems":
		return s.adminProblems(w, r, rawQuery), t, p
	case adminPrefix + "withdrawn":
		if s.withdrawn == nil {
			return fail(w, http.StatusNotFound), t, p
		}
		return writeJSON(w, map[string]any{"withdrawn": s.withdrawn.all()}), t, p
	case adminPrefix + "summary":
		return s.adminSummary(w, r), t, p
	case adminPrefix + "objects":
		return s.adminObjects(w, r, rawQuery), t, p
	case adminPrefix + "object":
		return s.adminObject(w, r, rawQuery), t, p
	case adminPrefix + "where":
		return s.adminWhere(w, r), t, p
	case adminPrefix + "fills":
		return s.adminFills(w, rawQuery), t, p
	case adminPrefix + "git":
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		json.NewEncoder(w).Encode(map[string]any{"repos": s.gitRepos(r.Context())})
		return http.StatusOK, t, p
	case adminPrefix + "access":
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		json.NewEncoder(w).Encode(s.access)
		return http.StatusOK, t, p
	}
	return fail(w, http.StatusNotFound), t, p
}

// Summary is what the store holds, by volume and binding, from the index.
type Summary struct {
	At         time.Time       `json:"at"`
	ReadsSince *time.Time      `json:"reads_since"` // when reads began to be counted; nil: not yet
	Volumes    []VolumeSummary `json:"volumes"`
	Errors     int64           `json:"index_errors"`
}

// VolumeSummary is one bucket (named by its first volume) and its bindings.
type VolumeSummary struct {
	Volume   string           `json:"volume"`
	Where    string           `json:"where"`   // the endpoint and bucket
	Indexed  bool             `json:"indexed"` // an anonymous volume is not
	Listed   *time.Time       `json:"listed"`  // when its last listing began; nil: never
	Drift    *Drift           `json:"drift"`
	Objects  int64            `json:"objects"`
	Bytes    int64            `json:"bytes"`
	Bindings []BindingSummary `json:"bindings"`
}

// Drift is what the last listing found the index to differ in.
type Drift struct {
	Missing int64 `json:"missing"` // listed, not indexed
	Changed int64 `json:"changed"` // listed otherwise
	Extra   int64 `json:"extra"`   // indexed, not listed
}

// BindingSummary is a binding's objects; a tarballs binding's by architecture (a
// gated one's by group/architecture), with those a certified build lists.
type BindingSummary struct {
	Prefix     string  `json:"prefix"`
	KeyPrefix  string  `json:"key_prefix"`
	Format     string  `json:"format"`
	Public     bool    `json:"public"`
	Gate       string  `json:"gate,omitempty"`
	Objects    int64   `json:"objects"`
	Bytes      int64   `json:"bytes"`
	ReadLately int64   `json:"read_lately"` // objects read in the last 30 days
	Certified  *Tally  `json:"certified,omitempty"`
	By         []Tally `json:"by,omitempty"`
}

// Tally counts objects and their bytes.
type Tally struct {
	Name    string `json:"name,omitempty"`
	Objects int64  `json:"objects"`
	Bytes   int64  `json:"bytes"`
}

func (s *Server) adminSummary(w http.ResponseWriter, r *http.Request) int {
	if s.index == nil {
		return fail(w, http.StatusNotFound)
	}
	body, err := s.summary.get(r.Context(), s.now(), metricsEvery, s.now, func(ctx context.Context) ([]byte, error) {
		sum, err := s.summarize(ctx, s.now())
		if err != nil {
			log.Printf("admin summary: %v", err)
			return nil, err
		}
		return json.Marshal(sum)
	})
	if err != nil {
		return fail(w, http.StatusInternalServerError)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(body)
	return http.StatusOK
}

func (s *Server) summarize(ctx context.Context, now time.Time) (*Summary, error) {
	sum := &Summary{At: now.UTC(), Errors: s.index.Errors(), Volumes: []VolumeSummary{}}
	if since, err := s.index.ReadsSince(ctx); err != nil {
		return nil, err
	} else if !since.IsZero() {
		since = since.UTC()
		sum.ReadsSince = &since
	}
	first := map[string]string{} // bucket -> its first volume by name, one with keys if any (as /metrics)
	for _, n := range slices.Sorted(maps.Keys(s.stores)) {
		if f, ok := first[s.place[n]]; !ok || s.stores[f].Anonymous() && !s.stores[n].Anonymous() {
			first[s.place[n]] = n
		}
	}
	for _, at := range slices.Sorted(maps.Values(first)) {
		v, err := s.summarizeVolume(ctx, at, now)
		if err != nil {
			return nil, err
		}
		sum.Volumes = append(sum.Volumes, v)
	}
	return sum, nil
}

func (s *Server) summarizeVolume(ctx context.Context, name string, now time.Time) (VolumeSummary, error) {
	bucket := s.place[name]
	v := VolumeSummary{Volume: name, Where: bucket, Indexed: !s.stores[name].Anonymous(), Bindings: []BindingSummary{}}
	var owner map[[2]string]string
	if v.Indexed {
		at, d, ok, err := s.index.Verified(ctx, bucket)
		if err != nil {
			return v, err
		}
		if ok {
			at = at.UTC()
			v.Listed, v.Drift = &at, &Drift{d.Missing, d.Changed, d.Extra}
		}
		c, err := s.index.Total(ctx, bucket)
		if err != nil {
			return v, err
		}
		v.Objects, v.Bytes = c.Objects, c.Bytes
		if owner, _, err = s.index.Certified(ctx, bucket, s.manifestKeys.IDs()); err != nil {
			return v, err
		}
	}
	for _, b := range s.bindings {
		if s.place[b.Volume] != bucket {
			continue
		}
		bs := BindingSummary{Prefix: b.Prefix, KeyPrefix: b.KeyPrefix, Format: b.Format, Public: b.Public, Gate: b.Gate}
		if v.Indexed {
			if err := s.summarizeBinding(ctx, bucket, &b, owner, now, &bs); err != nil {
				return v, err
			}
		}
		v.Bindings = append(v.Bindings, bs)
	}
	slices.SortFunc(v.Bindings, func(a, b BindingSummary) int { return strings.Compare(a.Prefix, b.Prefix) })
	return v, nil
}

// summarizeBinding counts the objects under b's key prefix in one query; a tarballs
// binding's, row by row as /metrics, by architecture (<arch>/store/<h2>/<hash>/<file>;
// behind a gate <group>/ first).
func (s *Server) summarizeBinding(ctx context.Context, bucket string, b *Binding, owner map[[2]string]string,
	now time.Time, bs *BindingSummary) error {
	p := strings.TrimSuffix(b.KeyPrefix, "/")
	c, read, err := s.index.Tally(ctx, bucket, p, now.Add(-readLately))
	bs.Objects, bs.Bytes, bs.ReadLately = c.Objects, c.Bytes, read
	if err != nil || b.Format != "tarballs" {
		return err
	}
	skip := len(p) + 1
	if p == "" {
		skip = 0
	}
	if b.Gate == "" {
		bs.Certified = &Tally{}
	}
	by := map[string]*Tally{}
	err = s.index.Each(ctx, bucket, p, func(o index.Object) {
		if len(o.Key) <= skip {
			return
		}
		rest := o.Key[skip:]
		name := ""
		if b.Gate != "" {
			grp, k, _ := strings.Cut(rest, "/")
			arch, _, _ := strings.Cut(k, "/")
			if grp == "" || arch == "" {
				return // as /metrics: under no architecture
			}
			name = grp + "/" + arch
		} else {
			seg := strings.SplitN(rest, "/", 6)
			if name = seg[0]; name == "" {
				return
			}
			if len(seg) >= 5 && seg[1] == "store" && owner[[2]string{seg[0], seg[3]}] != "" {
				bs.Certified.Objects, bs.Certified.Bytes = bs.Certified.Objects+1, bs.Certified.Bytes+o.Size
			}
		}
		t := by[name]
		if t == nil {
			t = &Tally{Name: name}
			by[name] = t
		}
		t.Objects, t.Bytes = t.Objects+1, t.Bytes+o.Size
	})
	for _, n := range slices.Sorted(maps.Keys(by)) {
		bs.By = append(bs.By, *by[n])
	}
	slices.SortStableFunc(bs.By, func(a, b Tally) int { return cmp.Compare(b.Bytes, a.Bytes) })
	return err
}

// keptCache is the collection's verdict (DefaultGC) on each package file of a bucket,
// by key: why it stays, or that it would go. Recomputed at most every keptEvery.
type keptCache struct {
	mu      sync.Mutex
	buckets map[string]*verdicts
}

// verdicts are a bucket's; its lock is held while they are planned.
type verdicts struct {
	mu  sync.Mutex
	at  time.Time
	why map[string]string
}

const (
	keptEvery = 5 * time.Minute
	keptTime  = 10 * time.Minute // the longest a plan for verdicts may take
)

// kept plans a bucket's packages as the collection would (refusals aside) and
// returns the verdicts; nil for a bucket without tarballs bindings.
func (s *Server) kept(ctx context.Context, bucket string) (map[string]string, error) {
	c := &s.keptBy
	c.mu.Lock()
	if c.buckets == nil {
		c.buckets = map[string]*verdicts{}
	}
	v := c.buckets[bucket]
	if v == nil {
		v = &verdicts{}
		c.buckets[bucket] = v
	}
	c.mu.Unlock()
	v.mu.Lock() // one plan of a bucket at a time; other buckets go on
	defer v.mu.Unlock()
	if v.why != nil && s.now().Sub(v.at) < keptEvery && !s.now().Before(v.at) {
		return v.why, nil
	}
	var prefixes []string
	grouped := false
	for _, b := range s.bindings {
		if b.Format == "tarballs" && s.place[b.Volume] == bucket && !s.stores[b.Volume].Anonymous() {
			prefixes, grouped = append(prefixes, strings.TrimSuffix(b.KeyPrefix, "/")), b.Gate != "" // a gated bucket holds gated bindings only
		}
	}
	if prefixes == nil {
		return nil, nil
	}
	// the plan outlives a request given up: the next one finds it
	pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), keptTime)
	defer cancel()
	var roots, certified map[string]bool
	var err error
	if !grouped {
		if roots, certified, err = s.index.Roots(pctx, bucket, s.manifestKeys.IDs()); err != nil {
			return nil, err
		}
	}
	p := &GCPlan{bucket: bucket, why: map[string]string{}}
	if err := s.planTree(pctx, p, prefixes, grouped, roots, certified, DefaultGC); err != nil {
		return nil, err
	}
	v.at, v.why = s.now(), p.why
	return p.why, nil
}

// ObjectRow is one object a search found; a package's architecture, hash and file
// (and group behind a gate), and the collection's verdict on it.
type ObjectRow struct {
	Key     string     `json:"key"`
	Size    int64      `json:"size"`
	ETag    string     `json:"etag"`
	Written time.Time  `json:"written"`
	Reads   int64      `json:"reads"`
	ReadAt  *time.Time `json:"read_at"`
	Writer  string     `json:"writer,omitempty"` // the group whose token wrote it, when known
	Origin  string     `json:"origin,omitempty"` // upload or fill, when it came through the service
	By      string     `json:"by,omitempty"`     // the subject of the token that wrote or fetched it
	Group   string     `json:"group,omitempty"`  // the folder behind a gate
	Arch    string     `json:"arch,omitempty"`
	Hash    string     `json:"hash,omitempty"`
	File    string     `json:"file,omitempty"`
	Kept    string     `json:"kept,omitempty"`
}

const searchLimit = 500 // rows an answer holds at most

var searchScan = 100000 // rows a search looks at, at most, before it answers with next

// adminObjects searches one binding (?binding=<prefix>) from the index: under a
// folder (under), by text in the key (q), manifest kind (kind), write date (since,
// before), the collection's verdict (kept); after a key (after), limit rows; or the
// first limit rows by order (reads, written), without next. Each
// filter is applied here, so searchScan bounds the rows looked at; the answer's next
// continues it ("" at the end).
func (s *Server) adminObjects(w http.ResponseWriter, r *http.Request, rawQuery string) int {
	if s.index == nil {
		return fail(w, http.StatusNotFound)
	}
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return failMsg(w, http.StatusBadRequest, "query")
	}
	b := s.binding(q.Get("binding"))
	if b == nil {
		return failMsg(w, http.StatusNotFound, "no such binding")
	}
	prefix := strings.TrimSuffix(b.KeyPrefix, "/")
	if u := q.Get("under"); u != "" {
		if _, err := token.ParsePath("/" + u); err != nil {
			return failMsg(w, http.StatusBadRequest, "under")
		}
		prefix = strings.TrimPrefix(prefix+"/"+u, "/")
	}
	text, after, kind, kept, limit := strings.ToLower(q.Get("q")), q.Get("after"), q.Get("kind"), q.Get("kept"), 100
	order, origin, by := q.Get("order"), q.Get("origin"), q.Get("by")
	var since, before time.Time
	switch {
	case len(text) > 200:
		return failMsg(w, http.StatusBadRequest, "q")
	case after != "" && (order != "" || !strings.HasPrefix(after, strings.TrimPrefix(prefix+"/", "/"))):
		return failMsg(w, http.StatusBadRequest, "after")
	case order != "" && order != index.OrderReads && order != index.OrderWritten:
		return failMsg(w, http.StatusBadRequest, "order")
	case origin != "" && origin != index.OriginUpload && origin != index.OriginFill:
		return failMsg(w, http.StatusBadRequest, "origin")
	case by != "" && by != "people":
		return failMsg(w, http.StatusBadRequest, "by")
	case kind != "" && (b.Format != "manifests" || !slices.Contains([]string{index.KindBOM, index.KindCommon, "none"}, kind)):
		return failMsg(w, http.StatusBadRequest, "kind")
	case kept != "" && (b.Format != "tarballs" || !slices.Contains(whys, kept)):
		return failMsg(w, http.StatusBadRequest, "kept")
	}
	if n := q.Get("limit"); n != "" {
		if limit, err = strconv.Atoi(n); err != nil || limit < 1 || limit > searchLimit {
			return failMsg(w, http.StatusBadRequest, "limit")
		}
	}
	for name, t := range map[string]*time.Time{"since": &since, "before": &before} {
		if v := q.Get(name); v != "" {
			if *t, err = parseDay(v); err != nil {
				return failMsg(w, http.StatusBadRequest, name)
			}
		}
	}
	bucket := s.place[b.Volume]
	var verdicts map[string]string
	if b.Format == "tarballs" {
		if verdicts, err = s.kept(r.Context(), bucket); err != nil {
			log.Printf("admin objects: %v", err)
			return fail(w, http.StatusInternalServerError)
		}
	}
	rows, next, last, scanned := []ObjectRow{}, "", "", 0
	paged, max := order == "", 0 // in another order, the first rows only: a bounded sort
	if !paged {
		max = searchScan + 1
	}
	err = s.index.Search(r.Context(), bucket, prefix, after, order, max, func(o index.Object, k string) bool {
		if scanned++; scanned > searchScan {
			if paged {
				next = last // looked at enough: the rest after it
			}
			return false
		}
		last = o.Key
		switch {
		case text != "" && !strings.Contains(strings.ToLower(o.Key), text),
			!since.IsZero() && o.Mtime.Before(since), !before.IsZero() && !o.Mtime.Before(before),
			kind != "" && k != kind, origin != "" && o.Origin != origin,
			by != "" && (o.Origin != index.OriginUpload || strings.HasPrefix(o.Sub, "build:")),
			kept != "" && verdicts[o.Key] != kept:
			return true
		}
		row := objectRow(b, o, verdicts[o.Key])
		if len(rows) == limit {
			if paged {
				next = rows[limit-1].Key // a row more: the rest after the last one sent
			}
			return false
		}
		rows = append(rows, row)
		return true
	})
	if err != nil {
		log.Printf("admin objects: %v", err)
		return fail(w, http.StatusInternalServerError)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(map[string]any{"objects": rows, "next": next})
	return http.StatusOK
}

// objectRow is o of binding b as the admin API shows it, with the verdict kept.
func objectRow(b *Binding, o index.Object, kept string) ObjectRow {
	row := ObjectRow{Key: o.Key, Size: o.Size, ETag: o.ETag, Written: o.Mtime.UTC(), Reads: o.Reads,
		Writer: o.Grp, Origin: o.Origin, By: o.Sub, Kept: kept}
	if !o.ReadAt.IsZero() {
		at := o.ReadAt.UTC()
		row.ReadAt = &at
	}
	skip := len(strings.TrimSuffix(b.KeyPrefix, "/")) + 1
	if b.KeyPrefix == "" {
		skip = 0
	}
	if b.Format == "tarballs" && len(o.Key) > skip {
		rest := o.Key[skip:]
		if b.Gate != "" {
			row.Group, rest, _ = strings.Cut(rest, "/")
		}
		if m := packageKey.FindStringSubmatch(rest); m != nil {
			row.Arch, row.Hash, row.File = m[1], m[3], path.Base(rest)
		}
	}
	return row
}

var whys = []string{WhyListed, WhyUncert, WhyYoung, WhyRead, WhyNewest, WhyOther, WhyGoes}

// parseDay reads a date (2006-01-02, UTC) or an RFC 3339 time.
func parseDay(v string) (time.Time, error) {
	if t, err := time.Parse(time.DateOnly, v); err == nil {
		return t, nil
	}
	return time.Parse(time.RFC3339, v)
}

// ObjectDetail is one object: as a search shows it, with its SHA-256; its metadata
// in the bucket (a HEAD); a package's manifests (BOMs and common manifests listing
// its hash); a manifest's kind and builds, as the index read them.
type ObjectDetail struct {
	ObjectRow
	SHA256   string            `json:"sha256,omitempty"`
	InBucket *bool             `json:"in_bucket"`           // nil: the bucket did not answer
	Meta     map[string]string `json:"meta,omitempty"`      // its user metadata there (bits-group, bits-signature, sha256, ...)
	ListedBy []index.Listing   `json:"listed_by,omitempty"` // a package's
	Kind     string            `json:"kind,omitempty"`      // a manifest's: bom, common, none
	Builds   []string          `json:"builds,omitempty"`    // a BOM's build, a common manifest's sources
}

// adminObject answers one object of a binding (?binding=<prefix>&key=<key>).
func (s *Server) adminObject(w http.ResponseWriter, r *http.Request, rawQuery string) int {
	if s.index == nil {
		return fail(w, http.StatusNotFound)
	}
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return failMsg(w, http.StatusBadRequest, "query")
	}
	b := s.binding(q.Get("binding"))
	key := q.Get("key")
	if b == nil {
		return failMsg(w, http.StatusNotFound, "no such binding")
	}
	if p := strings.TrimSuffix(b.KeyPrefix, "/"); p != "" && !strings.HasPrefix(key, p+"/") || key == "" {
		return failMsg(w, http.StatusBadRequest, "key")
	}
	ctx, bucket := r.Context(), s.place[b.Volume]
	o, ok, err := s.index.Get(ctx, bucket, key)
	if err != nil {
		log.Printf("admin object: %v", err)
		return fail(w, http.StatusInternalServerError)
	} else if !ok {
		return fail(w, http.StatusNotFound)
	}
	o.Key = key
	var verdicts map[string]string
	if b.Format == "tarballs" {
		if verdicts, err = s.kept(ctx, bucket); err != nil {
			log.Printf("admin object: %v", err)
			return fail(w, http.StatusInternalServerError)
		}
	}
	d := ObjectDetail{ObjectRow: objectRow(b, o, verdicts[key]), SHA256: o.SHA256}
	if d.Hash != "" {
		if d.ListedBy, err = s.index.ListedBy(ctx, bucket, d.Arch, d.Hash, s.manifestKeys.IDs()); err != nil {
			log.Printf("admin object: %v", err)
			return fail(w, http.StatusInternalServerError)
		}
	}
	if b.Format == "manifests" {
		if d.Kind, d.Builds, err = s.index.Builds(ctx, bucket, key); err != nil {
			log.Printf("admin object: %v", err)
			return fail(w, http.StatusInternalServerError)
		}
	}
	sctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	fi, found, err := s.stores[b.Volume].Stat(sctx, key)
	cancel()
	if err != nil {
		log.Printf("admin object: stat %s: %v", key, err) // shown as not known: nil
	} else {
		d.InBucket, d.Meta = &found, fi.Meta
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(d)
	return http.StatusOK
}

// binding is the binding of exactly that prefix, nil when none.
func (s *Server) binding(prefix string) *Binding {
	for i := range s.bindings {
		if s.bindings[i].Prefix == prefix {
			return &s.bindings[i]
		}
	}
	return nil
}

// Access is who may do what, as the configuration in force says: the token keys
// (ids and signers), the volumes (no key values: the environment holds them), the
// bindings with their gates, readers and withdrawn builds, the manifest keys' ids,
// the restricted builds' signer route and the fetch budgets (not the site's
// addresses: no topology beyond what the page needs).
type Access struct {
	Issuer         string          `json:"issuer"`
	Audience       string          `json:"audience"`
	MaxLifetime    string          `json:"max_lifetime"`
	URLLifetime    string          `json:"url_lifetime"`
	Keys           []AccessKey     `json:"keys"`
	Volumes        []AccessVolume  `json:"volumes"`
	Bindings       []AccessBinding `json:"bindings"`
	ManifestKeys   []string        `json:"manifest_keys"`   // their ids
	RestrictedSign string          `json:"restricted_sign"` // the signer's route; "": none
	Trusted        []string        `json:"fetch_trusted"`   // domains fetched from without a budget
	PerSubject     int             `json:"fetch_per_subject"`
	PerDomain      int             `json:"fetch_per_domain"`
}

// AccessKey is a token key: its id and signer (user, build or admin).
type AccessKey struct {
	ID     string `json:"id"`
	Signer string `json:"signer"`
}

// AccessVolume is a bucket and whether the service holds keys for it.
type AccessVolume struct {
	Name     string `json:"name"`
	Endpoint string `json:"endpoint"`
	Bucket   string `json:"bucket"`
	Keys     bool   `json:"keys"` // false: anonymous, read only
}

// AccessBinding is a path the service answers and what reaches it.
type AccessBinding struct {
	Prefix    string              `json:"prefix"`
	Volume    string              `json:"volume"`
	KeyPrefix string              `json:"key_prefix"`
	Format    string              `json:"format"`
	Public    bool                `json:"public"`
	Gate      string              `json:"gate,omitempty"`
	Readers   map[string][]string `json:"readers,omitempty"`
	Deny      []string            `json:"deny,omitempty"`
}

// accessOf is c as GET /_admin/access shows it, with its checked bindings bs.
func accessOf(c *Config, bs []Binding, mkeys index.Keys) Access {
	a := Access{Issuer: c.Issuer, Audience: c.Audience, MaxLifetime: cmp.Or(c.MaxLifetime, "168h"),
		URLLifetime: cmp.Or(c.URLLifetime, "5m"), Keys: []AccessKey{}, Volumes: []AccessVolume{},
		Bindings: []AccessBinding{}, ManifestKeys: []string{}, RestrictedSign: c.RestrictedSigner.Route,
		Trusted: append([]string{}, c.Fetch.Trusted...), PerSubject: cmp.Or(c.Fetch.PerSubject, 100),
		PerDomain: cmp.Or(c.Fetch.PerDomain, 100)}
	for _, id := range slices.Sorted(maps.Keys(c.Keys)) {
		a.Keys = append(a.Keys, AccessKey{id, c.Keys[id].Signer})
	}
	for _, n := range slices.Sorted(maps.Keys(c.Volumes)) {
		v := c.Volumes[n]
		a.Volumes = append(a.Volumes, AccessVolume{n, v.Endpoint, v.Bucket, v.AccessKeyEnv != ""})
	}
	for _, b := range bs {
		readers := map[string][]string{} // copies: never the running bindings'
		for g, rs := range b.Readers {
			readers[g] = slices.Clone(rs)
		}
		a.Bindings = append(a.Bindings, AccessBinding{b.Prefix, b.Volume, b.KeyPrefix, b.Format, b.Public, b.Gate,
			readers, slices.Clone(b.Deny)})
	}
	slices.SortFunc(a.Bindings, func(x, y AccessBinding) int { return strings.Compare(x.Prefix, y.Prefix) })
	if ids := mkeys.IDs(); ids != "" {
		a.ManifestKeys = strings.Split(ids, ",")
	}
	return a
}

// adminWithdraw withdraws a gated binding's build (PUT {"binding", "sha256", "key",
// "why"}) as its deny would, from now on; kept in -data's withdrawn.json.
func (s *Server) adminWithdraw(w http.ResponseWriter, r *http.Request, t *token.Token) int {
	var req struct {
		Binding string `json:"binding"`
		SHA256  string `json:"sha256"`
		Key     string `json:"key"`
		Why     string `json:"why"`
	}
	if !readJSON(w, r, &req) {
		return failMsg(w, http.StatusBadRequest, "body")
	}
	b, why := s.binding(req.Binding), strings.TrimSpace(req.Why)
	switch {
	case s.withdrawn == nil:
		return fail(w, http.StatusNotFound)
	case b == nil:
		return failMsg(w, http.StatusNotFound, "no such binding")
	case b.Gate == "":
		return failMsg(w, http.StatusBadRequest, "binding: a gated one") // others are read from the bucket itself
	case !validSHA256(req.SHA256):
		return failMsg(w, http.StatusBadRequest, "sha256")
	case why == "" || len(why) > 500:
		return failMsg(w, http.StatusBadRequest, "why")
	case req.Key != "" && (len(req.Key) > 1024 || !under(b, req.Key)):
		return failMsg(w, http.StatusBadRequest, "key")
	}
	x, added, err := s.withdrawn.add(Withdrawal{req.Binding, req.SHA256, req.Key, t.Sub, s.now().UTC(), why})
	if err != nil {
		log.Printf("admin withdraw: %v", err)
		return fail(w, http.StatusInternalServerError)
	}
	if added {
		log.Printf("admin: %q withdrew %s from %q (%q): %q", t.Sub, x.SHA256, x.Binding, x.Key, x.Why)
	}
	return writeJSON(w, map[string]any{"withdrawal": x, "added": added})
}

// adminLift lifts a withdrawal (PUT {"binding", "sha256"}); denied stays true when
// the binding's deny in config.json withdraws that build too.
func (s *Server) adminLift(w http.ResponseWriter, r *http.Request, t *token.Token) int {
	var req struct {
		Binding string `json:"binding"`
		SHA256  string `json:"sha256"`
	}
	if !readJSON(w, r, &req) {
		return failMsg(w, http.StatusBadRequest, "body")
	}
	if s.withdrawn == nil {
		return fail(w, http.StatusNotFound)
	}
	ok, err := s.withdrawn.lift(req.Binding, req.SHA256)
	if err != nil {
		log.Printf("admin lift: %v", err)
		return fail(w, http.StatusInternalServerError)
	} else if !ok {
		return failMsg(w, http.StatusNotFound, "not withdrawn")
	}
	log.Printf("admin: %q lifted the withdrawal of %q from %q", t.Sub, req.SHA256, req.Binding)
	b := s.binding(req.Binding)
	return writeJSON(w, map[string]any{"lifted": true, "denied": b != nil && b.deny[req.SHA256]})
}

// under says whether key is one of b's objects.
func under(b *Binding, key string) bool {
	p := strings.TrimSuffix(b.KeyPrefix, "/")
	return p == "" || strings.HasPrefix(key, p+"/")
}

// readJSON decodes a small JSON body (4 KiB at most, known fields only) into v.
func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	return readJSONUpTo(w, r, v, 4<<10)
}

// readJSONUpTo decodes a JSON body of max bytes at most (known fields only) into v.
func readJSONUpTo(w http.ResponseWriter, r *http.Request, v any, max int64) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, max))
	d.DisallowUnknownFields()
	return d.Decode(v) == nil && d.Decode(&struct{}{}) == io.EOF
}

func writeJSON(w http.ResponseWriter, v any) int {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(v)
	return http.StatusOK
}

const maxWritten = 10 // keys a PUT /_admin/written takes

// adminWritten indexes manifests a writer put in a bucket itself (PUT {"bucket", "keys"}),
// as the bucket has them now: read on the next tick, never drift for the next listing.
func (s *Server) adminWritten(w http.ResponseWriter, r *http.Request, t *token.Token) int {
	var req struct {
		Bucket string   `json:"bucket"`
		Keys   []string `json:"keys"`
	}
	if !readJSON(w, r, &req) || len(req.Keys) == 0 || len(req.Keys) > maxWritten {
		return failMsg(w, http.StatusBadRequest, "body")
	}
	if s.index == nil {
		return fail(w, http.StatusNotFound)
	}
	places := map[string]bool{} // each key's, one in all
	for _, k := range req.Keys {
		found := false
		for _, b := range s.bindings {
			_, bucket, _ := strings.Cut(s.place[b.Volume], " ")
			if b.Format == "manifests" && bucket == req.Bucket && under(&b, k) && !s.stores[b.Volume].Anonymous() {
				places[s.place[b.Volume]], found = true, true
			}
		}
		if !found || len(k) > 1024 || strings.HasPrefix(k, stagingPrefix+"/") {
			return failMsg(w, http.StatusBadRequest, "key")
		}
	}
	if len(places) != 1 {
		return failMsg(w, http.StatusBadRequest, "bucket: on more than one endpoint")
	}
	at := slices.Collect(maps.Keys(places))[0]
	ctx, st, out := r.Context(), s.stores[s.keyed(at)], map[string]string{}
	for _, k := range req.Keys {
		o, known, err := s.index.Get(ctx, at, k) // before the Stat: Forget only what was seen
		if err != nil {
			log.Printf("admin written: %s: %v", k, err)
			return fail(w, http.StatusInternalServerError)
		}
		fi, there, err := st.Stat(ctx, k)
		if err != nil {
			log.Printf("admin written: %s: %v", k, err)
			return failMsg(w, http.StatusBadGateway, "the bucket did not answer")
		}
		switch now := s.now(); { // after the Stat: never before a listing that began meanwhile
		case !there && known:
			out[k], err = "gone", s.index.Forget(ctx, at, k, o.ETag)
		case !there:
			out[k] = "gone"
		case known && o.Size == fi.Size && o.ETag == fi.ETag:
			out[k] = "same"
		default:
			out[k] = map[bool]string{true: "changed", false: "new"}[known]
			err = s.index.Put(ctx, at, index.Object{Key: k, Size: fi.Size, ETag: fi.ETag, Mtime: now}, now)
		}
		if err != nil {
			log.Printf("admin written: %s: %v", k, err)
			return fail(w, http.StatusInternalServerError)
		}
		if out[k] != "same" {
			log.Printf("admin written: %q %s by %q", k, out[k], t.Sub)
		}
	}
	return writeJSON(w, map[string]any{"keys": out})
}

// adminDelete deletes one package file of a tarballs binding (PUT {"binding", "key",
// "etag", "why"}) as seen (the index's ETag), alike in the bucket, and only one a
// collection could sweep: outside a gate, never one its manifests keep (keptRoots).
func (s *Server) adminDelete(w http.ResponseWriter, r *http.Request, t *token.Token) int {
	var req struct {
		Binding string `json:"binding"`
		Key     string `json:"key"`
		ETag    string `json:"etag"`
		Why     string `json:"why"`
	}
	if !readJSON(w, r, &req) {
		return failMsg(w, http.StatusBadRequest, "body")
	}
	b, why := s.binding(req.Binding), strings.TrimSpace(req.Why)
	switch {
	case s.index == nil:
		return fail(w, http.StatusNotFound)
	case b == nil:
		return failMsg(w, http.StatusNotFound, "no such binding")
	case b.Format != "tarballs":
		return failMsg(w, http.StatusBadRequest, "binding: a tarballs one")
	case !under(b, req.Key) || len(req.Key) > 1024:
		return failMsg(w, http.StatusBadRequest, "key")
	case req.ETag == "":
		return failMsg(w, http.StatusBadRequest, "etag")
	case why == "" || len(why) > 500:
		return failMsg(w, http.StatusBadRequest, "why")
	}
	ctx, bucket := r.Context(), s.place[b.Volume]
	volume := s.keyed(bucket)
	if volume == "" {
		return failMsg(w, http.StatusConflict, "no volume with keys for its bucket")
	}
	o, ok, err := s.index.Get(ctx, bucket, req.Key)
	if err == nil && !ok {
		return fail(w, http.StatusNotFound)
	}
	row := objectRow(b, o, "")
	switch {
	case err != nil:
		log.Printf("admin delete: %v", err)
		return fail(w, http.StatusInternalServerError)
	case row.Hash == "" || !strings.HasPrefix(row.Hash, path.Base(path.Dir(path.Dir(req.Key)))) ||
		b.Gate != "" && !groupName.MatchString(row.Group):
		return failMsg(w, http.StatusBadRequest, "key: a package file") // as a collection has them
	case o.ETag != req.ETag:
		return failMsg(w, http.StatusConflict, "changed since seen")
	}
	dir := path.Dir(req.Key) + "/" // its folder, as an upload leases it
	if !s.uploads.lease(bucket, dir, s.now()) {
		return failMsg(w, http.StatusConflict, "busy")
	}
	defer s.uploads.release(bucket, dir)
	if b.Gate == "" { // a gated binding's builds no manifest lists; asked with the lease held
		var mans []string
		for _, m := range s.bindings {
			if m.Format == "manifests" && s.place[m.Volume] == bucket && !s.stores[m.Volume].Anonymous() {
				mans = append(mans, strings.TrimSuffix(m.KeyPrefix, "/"))
			}
		}
		roots, _, why, err := s.keptRoots(ctx, bucket, volume, mans)
		switch {
		case err != nil:
			log.Printf("admin delete: %v", err)
			return fail(w, http.StatusInternalServerError)
		case why != "":
			return failMsg(w, http.StatusConflict, "its bucket is not to be collected now: "+why)
		case roots[strings.ToLower(row.Hash)]:
			return failMsg(w, http.StatusConflict, "a manifest lists it")
		}
	}
	st := s.stores[volume]
	sctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	fi, found, err := st.Stat(sctx, req.Key)
	switch {
	case err != nil:
		log.Printf("admin delete: stat %q: %v", req.Key, err)
		return fail(w, http.StatusBadGateway)
	case !found:
		return failMsg(w, http.StatusNotFound, "not in the bucket")
	case fi.Size != o.Size || fi.ETag != o.ETag:
		return failMsg(w, http.StatusConflict, "changed in the bucket")
	}
	if err := st.Remove(sctx, req.Key); err != nil {
		log.Printf("admin delete: %q: %v", req.Key, err)
		return fail(w, http.StatusBadGateway)
	}
	s.forgetDeleted(ctx, bucket, req.Key, o.ETag)
	log.Printf("admin: %q deleted %q of %s (%d bytes, %s): %q", t.Sub, req.Key, bucket, o.Size, o.ETag, why)
	return writeJSON(w, map[string]any{"deleted": req.Key, "size": o.Size})
}

// forgetDeleted drops a key deleted here from the found cache and the index.
func (s *Server) forgetDeleted(ctx context.Context, bucket, key, etag string) {
	s.found.forget(bucket, key)
	if err := s.index.Forget(ctx, bucket, key, etag); err != nil {
		log.Printf("the index keeps %q until the next listing: %v", key, err)
	}
}

// keyed is the volume with keys for the bucket at (the first by name, as a
// collection takes it); "": none.
func (s *Server) keyed(at string) string {
	for _, n := range slices.Sorted(maps.Keys(s.stores)) {
		if s.place[n] == at && !s.stores[n].Anonymous() {
			return n
		}
	}
	return ""
}
