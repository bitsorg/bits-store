// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/bitsorg/bits-store/internal/token"
)

// A pypi binding (README): pip reads a project's page here, made from the index's
// (PEP 691 JSON) with each file's link pointing back here; a file is fetched into
// the store on its first read, which is sent to the index meanwhile.
const (
	pypiIndex    = "https://pypi.org/simple"
	pypiJSON     = "application/vnd.pypi.simple.v1+json"
	pageTTL      = 10 * time.Minute // a page is asked of the index again after this
	maxPages     = 5000             // pages kept
	maxPagesSize = 256 << 20        // and their size, about: a large project's page is some MB
	maxPageBytes = 64 << 20
	pageTimeout  = 30 * time.Second

	maxRoomWaiting = 1000 // files waiting for room to be fetched
)

var (
	roomWait = 10 * time.Minute // a file waits this long for room, then is not kept
)

var errNoProject = errors.New("no such project")

// pyFile is one file a page lists, with its SHA-256 (files without are left out).
type pyFile struct {
	Name, URL, SHA256 string
	RequiresPython    *string
	Yanked            json.RawMessage
}

type pyPage struct {
	at    time.Time
	files []pyFile
	size  int // about, in bytes
}

// flight is one fetch that others wait for: val and err are set before done closes.
type flight[T any] struct {
	done chan struct{}
	val  T
	err  error
	set  bool
}

// errUnfinished ends a flight whose fetch panicked.
var errUnfinished = errors.New("the fetch did not finish")

// pageCache keeps the index's pages: a fresh one for pageTTL, an older one when
// the index cannot answer. A reload shares it. One fetch of a page at a time.
type pageCache struct {
	mu   sync.Mutex
	m    map[string]*pyPage
	size int
	busy map[string]*flight[*pyPage] // pages being fetched: others take their answer
}

func (c *pageCache) page(ctx context.Context, client *http.Client, index, project string, now time.Time) (*pyPage, error) {
	k := index + "\x00" + project
	c.mu.Lock()
	old := c.m[k]
	if old != nil && now.Sub(old.at) < pageTTL && !now.Before(old.at) {
		c.mu.Unlock()
		return old, nil
	}
	if f := c.busy[k]; f != nil {
		c.mu.Unlock()
		select {
		case <-f.done:
			return f.val, f.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if c.busy == nil {
		c.busy = map[string]*flight[*pyPage]{}
	}
	f := &flight[*pyPage]{done: make(chan struct{})}
	c.busy[k] = f
	c.mu.Unlock()
	defer func() { // after a panic too
		c.mu.Lock()
		if !f.set {
			f.err = errUnfinished
		}
		delete(c.busy, k)
		close(f.done)
		c.mu.Unlock()
	}()
	p, err := fetchPage(context.WithoutCancel(ctx), client, index, project, now) // for the others too
	failed, stale := err, err != nil && old != nil && !errors.Is(err, errNoProject)
	c.mu.Lock()
	switch {
	case err == nil:
		if c.m == nil || len(c.m) >= maxPages || c.size+p.size > maxPagesSize {
			c.m, c.size = map[string]*pyPage{}, 0 // simple bound: start over
		}
		if o := c.m[k]; o != nil {
			c.size -= o.size
		}
		c.m[k] = p
		c.size += p.size
	case stale:
		p, err = old, nil
	}
	f.val, f.err, f.set = p, err, true
	c.mu.Unlock()
	if stale {
		log.Printf("pypi page %s: %v; the one of %s served", project, failed, old.at.UTC().Format(time.RFC3339))
	}
	return p, err
}

func fetchPage(ctx context.Context, client *http.Client, index, project string, now time.Time) (*pyPage, error) {
	ctx, cancel := context.WithTimeout(ctx, pageTimeout)
	defer cancel()
	base := strings.TrimSuffix(index, "/") + "/" + project + "/"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", pypiJSON)
	req.Header.Set("User-Agent", "bits-store")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return nil, errNoProject
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("the index answered %d", resp.StatusCode)
	}
	var doc struct {
		Files []struct {
			Filename       string            `json:"filename"`
			URL            string            `json:"url"`
			Hashes         map[string]string `json:"hashes"`
			RequiresPython *string           `json:"requires-python"`
			Yanked         json.RawMessage   `json:"yanked"`
		} `json:"files"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxPageBytes)).Decode(&doc); err != nil {
		return nil, fmt.Errorf("the index's page: %v", err)
	}
	u := resp.Request.URL // where the page was, after redirects: its links' base
	p := &pyPage{at: now}
	for _, f := range doc.Files {
		ref, err := url.Parse(f.URL)
		if err != nil || !sha256Hex.MatchString(f.Hashes["sha256"]) {
			continue
		}
		abs := u.ResolveReference(ref)
		if abs.Scheme != "https" && abs.Scheme != u.Scheme {
			continue // https, or as the index itself
		}
		abs.Fragment = ""
		p.files = append(p.files, pyFile{f.Filename, abs.String(), f.Hashes["sha256"], f.RequiresPython, f.Yanked})
		p.size += 200 + len(f.Filename) + len(p.files[len(p.files)-1].URL) + len(f.Yanked)
	}
	return p, nil
}

// servePyPI answers a pypi binding's read: a project's page, or a file, from the
// store or, the first time, from the index while it is fetched into the store.
func (s *Server) servePyPI(w http.ResponseWriter, r *http.Request, b *Binding, key string, t *token.Token, now time.Time) int {
	parts := strings.Split(b.unprefixed(key), "/") // simple/<project> or files/<project>/<sha256>/<file>
	if parts[0] == "simple" && !strings.Contains(r.Header.Get("Accept"), pypiJSON) {
		return failMsg(w, http.StatusNotAcceptable, "accept "+pypiJSON)
	}
	if parts[0] == "files" {
		if _, ok, err := s.stores[b.Volume].Stat(r.Context(), key); err != nil {
			s.errorf("volume_request_failed", key, "stat %s: %v", key, err)
			return fail(w, http.StatusBadGateway)
		} else if ok {
			return s.redirect(w, r, b, key, t, now)
		}
	}
	page, err := s.pages.page(r.Context(), s.fetchClient, b.index(), parts[1], now)
	switch {
	case errors.Is(err, errNoProject):
		return fail(w, http.StatusNotFound)
	case err != nil:
		s.errorf("pypi_page_failed", parts[1], "pypi page %s: %v", parts[1], err)
		return fail(w, http.StatusBadGateway)
	case parts[0] == "simple":
		return s.pypiPage(w, b, parts[1], page)
	}
	for _, f := range page.files {
		if f.SHA256 == parts[2] && f.Name == parts[3] {
			s.pypiFetch(b, key, f, t, now)
			w.Header().Set("Location", f.URL)
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusFound)
			return http.StatusFound
		}
	}
	return fail(w, http.StatusNotFound) // not on the index's page, nor in the store
}

func (s *Server) pypiPage(w http.ResponseWriter, b *Binding, project string, page *pyPage) int {
	type file struct {
		Filename       string            `json:"filename"`
		URL            string            `json:"url"`
		Hashes         map[string]string `json:"hashes"`
		RequiresPython *string           `json:"requires-python,omitempty"`
		Yanked         json.RawMessage   `json:"yanked,omitempty"`
	}
	files := make([]file, 0, len(page.files))
	for _, f := range page.files {
		link := b.Prefix + "/files/" + project + "/" + f.SHA256 + "/" + f.Name
		if segs, err := token.ParsePath(link); err != nil {
			continue // a name the store cannot hold: left out
		} else if rb, k, _ := s.resolve(segs); rb != b || k == "" {
			continue
		}
		files = append(files, file{f.Name, link,
			map[string]string{"sha256": f.SHA256}, f.RequiresPython, f.Yanked})
	}
	w.Header().Set("Content-Type", pypiJSON)
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(map[string]any{"meta": map[string]string{"api-version": "1.0"}, "name": project, "files": files})
	return http.StatusOK
}

// pypiFetch fetches f into the store at key in the background, once, as a sources
// fetch is; with no room it waits for some, as pip reads a project's files in a
// burst (throttled, beyond the budget: not kept, make its host trusted).
func (s *Server) pypiFetch(b *Binding, key string, f pyFile, t *token.Token, now time.Time) {
	host := strings.ToLower(strings.TrimSuffix(urlHost(f.URL), "."))
	var budget *fetchPolicy
	if !s.policy.isTrusted(host) {
		budget = s.policy
	}
	k := s.place[b.Volume] + "\x00" + key
	sub := "anonymous" // a public binding's read: one subject for all
	if t != nil {
		sub = t.Sub
	}
	job, fresh, err := s.fetches.join(k, sub, domainOf(host), budget, now)
	if errors.Is(err, errFull) && s.fetches.waiting.Add(1) > maxRoomWaiting {
		s.fetches.waiting.Add(-1) // too many waiting already: not kept this time (refused below)
	} else if errors.Is(err, errFull) {
		go func() {
			defer s.fetches.waiting.Add(-1)
			job, fresh, err := s.fetches.joinWaiting(context.Background(), time.Now().Add(roomWait), k, sub, domainOf(host), budget, s.now)
			s.pypiFetchJob(b, key, f, sub, k, job, fresh, err)
		}()
		return
	}
	go s.pypiFetchJob(b, key, f, sub, k, job, fresh, err)
}

// pypiFetchJob runs a fetch join gave: a fresh one, not one running already.
func (s *Server) pypiFetchJob(b *Binding, key string, f pyFile, sub, k string, job *fetchJob, fresh bool, err error) {
	host := strings.ToLower(strings.TrimSuffix(urlHost(f.URL), "."))
	if err != nil {
		s.meters.refuse(b.Format, host, map[bool]string{true: "throttled", false: "full"}[errors.Is(err, errThrottled)])
		s.warnf("fill_refused", key, "fetch %s from %s: %v", key, f.URL, err)
		return
	} else if !fresh {
		return
	}
	n, err := s.fetch(b.Volume, b.MaxSize, key, f.URL, sub, f.SHA256)
	s.meters.fill(b.Format, host, n, err)
	if err != nil {
		s.errorf("fill_failed", key, "fetch %s from %s failed after %d bytes: %v", key, f.URL, n, err)
	} else {
		log.Printf("fetched %s from %s: %d bytes", key, f.URL, n)
	}
	s.fetches.finish(k, job, err, s.now())
}

// index is the index a pypi binding mirrors.
func (b *Binding) index() string {
	switch {
	case b.Index != "":
		return b.Index
	case b.Format == "crates":
		return cratesIndex
	}
	return pypiIndex
}
