// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// git runs git for a test, isolated from the host's configuration and proxies.
func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := gitIn(dir, args...)
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(out)
}

func gitIn(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", append([]string{"-c", "protocol.version=2", "-c", "init.defaultBranch=main",
		"-c", "user.name=t", "-c", "user.email=t@t"}, args...)...)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null", "GIT_TERMINAL_PROMPT=0"}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return out.String(), err
}

// gitUpstream is a repository served by git http-backend, counting the fetches
// made of it (protocol v2's command=fetch); like GitHub, it sends no file wanted
// by its id past haves (refused here, omitted there).
type gitUpstream struct {
	srv     *httptest.Server
	work    string
	fetches atomic.Int32
}

func newGitUpstream(t *testing.T) *gitUpstream {
	root := t.TempDir()
	u := &gitUpstream{work: filepath.Join(root, "work")}
	git(t, root, "init", "-q", "--bare", "up.git")
	git(t, filepath.Join(root, "up.git"), "config", "uploadpack.allowFilter", "true")
	git(t, filepath.Join(root, "up.git"), "config", "uploadpack.allowAnySHA1InWant", "true")
	git(t, root, "init", "-q", "work")
	git(t, u.work, "remote", "add", "origin", filepath.Join(root, "up.git"))
	exe, _ := exec.Command("git", "--exec-path").Output()
	h := &cgi.Handler{Path: filepath.Join(strings.TrimSpace(string(exe)), "git-http-backend"),
		Env: []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1", "GIT_CONFIG_NOSYSTEM=1"}}
	u.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			b, _ := io.ReadAll(r.Body)
			if bytes.Contains(b, []byte("command=fetch")) {
				u.fetches.Add(1)
				if u.filePastHaves(b) {
					http.Error(w, "a file wanted past haves", http.StatusBadRequest)
					return
				}
			}
			r.Body, r.ContentLength, r.TransferEncoding = io.NopCloser(bytes.NewReader(b)), int64(len(b)), nil
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(u.srv.Close)
	return u
}

func (u *gitUpstream) filePastHaves(body []byte) bool {
	if !bytes.Contains(body, []byte("have ")) {
		return false
	}
	for _, l := range strings.Split(string(body), "want ")[1:] {
		if len(l) >= 40 {
			if typ, _ := gitIn(filepath.Join(u.work, "..", "up.git"), "cat-file", "-t", l[:40]); strings.TrimSpace(typ) == "blob" {
				return true
			}
		}
	}
	return false
}

// commit adds a file and tags the commit (moved with force, as upstreams do).
func (u *gitUpstream) commit(t *testing.T, file, text, tag string) string {
	os.MkdirAll(filepath.Join(u.work, filepath.Dir(file)), 0o755)
	os.WriteFile(filepath.Join(u.work, file), []byte(text), 0o644)
	git(t, u.work, "add", "-A")
	git(t, u.work, "commit", "-q", "-m", text)
	git(t, u.work, "tag", "-f", tag)
	git(t, u.work, "push", "-q", "-f", "origin", "main", "refs/tags/"+tag)
	return git(t, u.work, "rev-parse", tag)
}

// The git binding: clones and fetches through the store come from its partial
// mirror, filled from upstream by the refs asked for; a tag held never moves.
func TestGit(t *testing.T) {
	t.Setenv("TEST_AK", "a")
	t.Setenv("TEST_SK", "s")
	anyAddr(t)
	defer func(s string) { gitScheme = s }(gitScheme)
	gitScheme = "http"
	up := newGitUpstream(t)
	v1 := up.commit(t, "dir/a.txt", "one", "v1")
	s, err := New(&Config{Issuer: "i", Audience: "a", Keys: map[string]KeyConfig{"k": {X: strings.Repeat("A", 43), Signer: "user"}},
		Volumes: map[string]VolumeConf{"s3": {Endpoint: "https://s3.example.org", Bucket: "bits", Region: "r",
			AccessKeyEnv: "TEST_AK", SecretKeyEnv: "TEST_SK"}},
		Bindings: []Binding{{Prefix: "/git", Volume: "s3", KeyPrefix: "GIT", Format: "git", Public: true}}})
	if err != nil {
		t.Fatal(err)
	}
	s.git.root = t.TempDir()
	var at atomic.Int64 // the store's clock, moved by the test
	at.Store(time.Now().UnixNano())
	s.now = func() time.Time { return time.Unix(0, at.Load()) }
	later := func() { at.Add(int64(refsTTL + time.Minute)) }
	store := httptest.NewServer(s)
	t.Cleanup(store.Close)
	url := store.URL + "/git/" + strings.TrimPrefix(up.srv.URL, "http://") + "/up"

	// a clone as bits makes it, then the tag it builds: files from the store
	c := t.TempDir()
	git(t, c, "clone", "-q", "--bare", "--filter=tree:0", url, "c.git")
	cg := filepath.Join(c, "c.git")
	git(t, cg, "fetch", "-q", "--filter=tree:0", "origin", "refs/tags/v1:refs/tags/v1")
	mirror := filepath.Join(s.git.root, "GIT", strings.TrimPrefix(up.srv.URL, "http://"), "up.git")
	file := git(t, up.work, "rev-parse", v1+":dir/a.txt")
	if _, err := gitOut(context.Background(), mirror, nil, "cat-file", "-e", file); err == nil {
		t.Fatal("a clone and a fetch of commits: the store fetched files")
	}
	if got := git(t, cg, "show", "v1:dir/a.txt"); got != "one" { // the checkout names its files
		t.Fatalf("v1:dir/a.txt through the store: %q", got)
	}
	tree := git(t, up.work, "rev-parse", v1+"^{tree}")
	if got := git(t, mirror, "for-each-ref", "--format=%(objectname)", "refs/bits"); got != tree {
		t.Fatalf("kept: %q, want the checkout's tree %s only", got, tree)
	}
	if rs := s.gitRepos(context.Background()); len(rs) != 1 || rs[0].Repo != strings.TrimPrefix(up.srv.URL, "http://")+"/up" || rs[0].Kept != 1 ||
		rs[0].Refreshed == nil || rs[0].Bytes == 0 {
		t.Fatalf("the admin API's repositories: %+v", rs)
	}
	gone, stop := context.WithCancel(context.Background())
	stop()
	if rs := s.gitRepos(gone); len(rs) != 0 {
		t.Fatalf("after the request ended: %+v", rs)
	}
	// a checkout of many files: git sends its fetch of them chunked (over http.postBuffer)
	for i := 0; i < 4000; i++ {
		os.WriteFile(filepath.Join(up.work, fmt.Sprintf("many-%04d.txt", i)), []byte(fmt.Sprint(i)), 0o644)
	}
	many := up.commit(t, "many-done.txt", "many", "many")
	wt := filepath.Join(c, "wt")
	git(t, c, "clone", "-q", "--no-checkout", "--filter=tree:0", url, wt)
	git(t, wt, "-c", "http.postBuffer=131072", "checkout", "-q", many)
	if got := git(t, wt, "show", "HEAD:many-3999.txt"); got != "3999" {
		t.Fatalf("a checkout of 4001 files through the store: %q", got)
	}
	git(t, up.work, "rm", "-q", "many-*.txt", "many-done.txt")
	git(t, up.work, "commit", "-q", "-m", "fewer")
	git(t, up.work, "push", "-q", "origin", "main")
	// a new tag upstream: fetched by name (git names it), at once
	v2 := up.commit(t, "b.txt", "two", "v2")
	git(t, cg, "fetch", "-q", "--filter=tree:0", "origin", "refs/tags/v2:refs/tags/v2")
	if got := git(t, cg, "rev-parse", "v2"); got != v2 {
		t.Fatalf("a new tag: %q, want %s", got, v2)
	}
	// a tag moved upstream: the store keeps it as it was
	moved := up.commit(t, "c.txt", "three", "v1")
	later()
	if got := git(t, c, "ls-remote", url, "refs/tags/v1"); !strings.HasPrefix(got, v1) || moved == v1 {
		t.Fatalf("a moved tag: %q, want %s (not %s)", got, v1, moved)
	}
	// branches follow upstream
	if got := git(t, c, "ls-remote", url, "refs/heads/main"); !strings.HasPrefix(got, moved) {
		t.Fatalf("main: %q, want %s", got, moved)
	}

	// two clients at once, different new tags and the same one: all served, one
	// upstream fill for the tag both ask
	up.commit(t, "d.txt", "four", "v4")
	up.commit(t, "e.txt", "five", "v5")
	later()
	before := up.fetches.Load()
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for i, tag := range []string{"v4", "v5", "v5", "v5"} {
		wg.Add(1)
		go func(i int, tag string) {
			defer wg.Done()
			d := t.TempDir()
			if out, err := gitIn(d, "clone", "-q", "--bare", "--filter=tree:0", url, "x.git"); err != nil {
				errs <- err
				t.Log(out)
				return
			}
			out, err := gitIn(filepath.Join(d, "x.git"), "fetch", "-q", "--filter=tree:0", "origin", "refs/tags/"+tag+":refs/tags/"+tag)
			if err == nil {
				out, err = gitIn(filepath.Join(d, "x.git"), "show", tag+":"+map[string]string{"v4": "d.txt", "v5": "e.txt"}[tag])
			}
			if err != nil {
				t.Log(out)
				errs <- err
			}
		}(i, tag)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	// a refresh, then per new tag its files as checked out: not once per client
	if n := up.fetches.Load() - before; n > 5 {
		t.Fatalf("%d fetches upstream for 4 clients of 2 new tags", n)
	}

	if b := do(s, "GET", "/metrics", nil).Body.String(); !strings.Contains(b, `bits_store_fills_total{format="git",result="ok"} `) ||
		!strings.Contains(b, `bits_store_requests_total{binding="/git",format="git",method="POST",code="200"} `) {
		t.Fatalf("git's fills or requests not metered:\n%s", b)
	}
	// upstream down: what is held is still served
	up.srv.Close()
	later()
	if got := git(t, c, "ls-remote", url, "refs/tags/v2"); !strings.HasPrefix(got, v2) {
		t.Fatalf("upstream down: %q", got)
	}
}

// Requests git's mirror does not take: a push, an old client (sent upstream).
func TestGitRequests(t *testing.T) {
	t.Setenv("TEST_AK", "a")
	t.Setenv("TEST_SK", "s")
	s, err := New(&Config{Issuer: "i", Audience: "a", Keys: map[string]KeyConfig{"k": {X: strings.Repeat("A", 43), Signer: "user"}},
		Volumes: map[string]VolumeConf{"s3": {Endpoint: "https://s3.example.org", Bucket: "bits", Region: "r",
			AccessKeyEnv: "TEST_AK", SecretKeyEnv: "TEST_SK"}},
		Bindings: []Binding{{Prefix: "/git", Volume: "s3", KeyPrefix: "GIT", Format: "git", Public: true}}})
	if err != nil {
		t.Fatal(err)
	}
	s.git.root = t.TempDir()
	for name, c := range map[string]struct {
		method, target, proto string
		code                  int
		loc                   string
	}{
		"push":                {"GET", "/git/github.com/a/b/info/refs?service=git-receive-pack", "version=2", 403, ""},
		"receive-pack":        {"POST", "/git/github.com/a/b/git-receive-pack", "version=2", 401, ""},
		"protocol v0":         {"GET", "/git/github.com/a/b/info/refs?service=git-upload-pack", "", 302, "https://github.com/a/b/info/refs?service=git-upload-pack"},
		"not pkt-lines":       {"POST", "/git/github.com/a/b/git-upload-pack", "version=2", 400, ""},
		"a full clone":        {"POST", "/git/github.com/a/b/git-upload-pack", "version=2", 400, ""},
		"an option as a want": {"POST", "/git/github.com/a/b/git-upload-pack", "version=2", 400, ""},
	} {
		body := "hello"
		if name == "a full clone" { // no filter: refused before any fetch upstream
			body = pkt("command=fetch\n") + "0001" + pkt("want "+strings.Repeat("ab", 20)+"\n") + "0000"
		}
		if name == "an option as a want" {
			body = pkt("command=fetch\n") + "0001" + pkt("filter tree:0\n") + pkt("want --output=/tmp/x\n") + "0000"
		}
		r := httptest.NewRequest(c.method, c.target, strings.NewReader(body))
		if c.proto != "" {
			r.Header.Set("Git-Protocol", c.proto)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != c.code || w.Header().Get("Location") != c.loc {
			t.Errorf("%s: %d %q, want %d %q", name, w.Code, w.Header().Get("Location"), c.code, c.loc)
		}
	}
	// one subject's git http-backends at their limit: the next waits, then is refused
	git(t, t.TempDir(), "init", "-q", "--bare", filepath.Join(s.git.root, "GIT", "github.com", "a", "b.git"))
	defer func(w time.Duration) { gitSlotWait = w }(gitSlotWait)
	gitSlotWait = 20 * time.Millisecond
	refs := func() *deadlineWriter {
		r := httptest.NewRequest("GET", "/git/github.com/a/b/info/refs?service=git-upload-pack", nil)
		r.Header.Set("Git-Protocol", "version=2")
		w := &deadlineWriter{ResponseRecorder: httptest.NewRecorder()}
		s.ServeHTTP(w, r)
		return w
	}
	for range maxGitBackendsAnon {
		s.git.backends.take(context.Background(), "anonymous", 0)
	}
	if w := refs(); w.Code != 503 || w.Header().Get("Retry-After") == "" {
		t.Fatalf("over the limit: %d %v", w.Code, w.Header())
	}
	s.git.backends.give("anonymous")
	if w := refs(); w.Code != 200 || len(w.set) == 0 || time.Until(w.set[len(w.set)-1]) > fetchStall {
		t.Fatalf("a backend free: %d %s, deadlines %v", w.Code, w.Body, w.set)
	}
}

// A request waiting for a git http-backend is woken when one ends; the limit in
// all holds across subjects.
func TestGitSlots(t *testing.T) {
	var g gitSlots
	ctx := context.Background()
	for i := range maxGitBackends {
		if !g.take(ctx, fmt.Sprint("s", i%(maxGitBackends/maxGitBackendsPerSub)), 0) {
			t.Fatalf("slot %d", i)
		}
	}
	if g.take(ctx, "other", 0) {
		t.Fatal("past the limit in all")
	}
	var anon gitSlots
	for range maxGitBackendsAnon {
		anon.take(ctx, "anonymous", 0)
	}
	if anon.take(ctx, "anonymous", 0) || !anon.take(ctx, "build:1", 0) {
		t.Fatal("without a token: past its limit, or a token's subject kept out")
	}
	got := make(chan bool)
	go func() { got <- g.take(ctx, "other", time.Hour) }()
	time.Sleep(20 * time.Millisecond)
	g.give("s0")
	select {
	case ok := <-got:
		if !ok || g.n != maxGitBackends || g.by["s0"] != maxGitBackendsPerSub-1 {
			t.Fatalf("woken: %v, %d, %v", ok, g.n, g.by)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("not woken")
	}
}

// A git binding needs a volume with keys (the repositories' bundles go there) and
// fetches nothing by size.
func TestGitConfig(t *testing.T) {
	t.Setenv("TEST_AK", "a")
	t.Setenv("TEST_SK", "s")
	vols := map[string]VolumeConf{
		"s3":  {Endpoint: "https://s3.example.org", Bucket: "bits", Region: "r", AccessKeyEnv: "TEST_AK", SecretKeyEnv: "TEST_SK"},
		"pub": {Endpoint: "https://s3.example.org", Bucket: "open", Region: "r"}}
	for name, c := range map[string]struct {
		b  Binding
		ok bool
	}{
		"public":    {Binding{Prefix: "/git", Volume: "s3", KeyPrefix: "GIT", Format: "git", Public: true}, true},
		"private":   {Binding{Prefix: "/git", Volume: "s3", KeyPrefix: "GIT", Format: "git"}, true},
		"anonymous": {Binding{Prefix: "/git", Volume: "pub", KeyPrefix: "GIT", Format: "git", Public: true}, false},
		"max_size":  {Binding{Prefix: "/git", Volume: "s3", KeyPrefix: "GIT", Format: "git", MaxSize: 1}, false},
		"index":     {Binding{Prefix: "/git", Volume: "s3", KeyPrefix: "GIT", Format: "git", Index: "https://x/simple"}, false},
	} {
		_, err := New(&Config{Issuer: "i", Audience: "a", Keys: map[string]KeyConfig{"k": {X: strings.Repeat("A", 43), Signer: "user"}},
			Volumes: vols, Bindings: []Binding{c.b}})
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func pkt(s string) string { return fmt.Sprintf("%04x%s", len(s)+4, s) }

// A repository upstream does not have is not made: nothing kept for a wrong path.
func TestGitNoSuchRepository(t *testing.T) {
	t.Setenv("TEST_AK", "a")
	t.Setenv("TEST_SK", "s")
	anyAddr(t)
	var free atomic.Int64 // read by the server's handlers, set before it starts
	free.Store(50)
	was := diskSpace
	t.Cleanup(func() { diskSpace = was }) // after the server's close
	diskSpace = func(string) (int64, int64, error) { return 100, free.Load(), nil }
	defer func(s string) { gitScheme = s }(gitScheme)
	gitScheme = "http"
	up := newGitUpstream(t)
	s, err := New(&Config{Issuer: "i", Audience: "a", Keys: map[string]KeyConfig{"k": {X: strings.Repeat("A", 43), Signer: "user"}},
		Volumes: map[string]VolumeConf{"s3": {Endpoint: "https://s3.example.org", Bucket: "bits", Region: "r",
			AccessKeyEnv: "TEST_AK", SecretKeyEnv: "TEST_SK"}},
		Bindings: []Binding{{Prefix: "/git", Volume: "s3", KeyPrefix: "GIT", Format: "git", Public: true}}})
	if err != nil {
		t.Fatal(err)
	}
	s.git.root = t.TempDir()
	store := httptest.NewServer(s)
	t.Cleanup(store.Close)
	host := strings.TrimPrefix(up.srv.URL, "http://")
	if out, err := gitIn(t.TempDir(), "ls-remote", store.URL+"/git/"+host+"/none"); err == nil {
		t.Fatalf("a repository upstream has not: %s", out)
	}
	if _, err := os.Stat(filepath.Join(s.git.root, "GIT", host, "none.git")); !os.IsNotExist(err) {
		t.Fatalf("kept: %v", err)
	}
	// -data low on space: no new repository; one held is still served
	up.commit(t, "a.txt", "one", "v1")
	free.Store(9)
	if out, err := gitIn(t.TempDir(), "ls-remote", store.URL+"/git/"+host+"/up"); err == nil {
		t.Fatalf("a new repository on a full disk: %s", out)
	}
	if _, err := os.Stat(filepath.Join(s.git.root, "GIT", host, "up.git")); !os.IsNotExist(err) {
		t.Fatalf("made: %v", err)
	}
	free.Store(50)
	if out, err := gitIn(t.TempDir(), "ls-remote", store.URL+"/git/"+host+"/up"); err != nil {
		t.Fatalf("with space: %v %s", err, out)
	}
	free.Store(9)
	if out, err := gitIn(t.TempDir(), "ls-remote", store.URL+"/git/"+host+"/up"); err != nil {
		t.Fatalf("one held, the disk full: %v %s", err, out)
	}
}

// S6: what upstream says HEAD is becomes an argument of git: a branch name only.
func TestSymrefHeadIsABranch(t *testing.T) {
	for out, want := range map[string]string{
		"ref: refs/heads/main\tHEAD\nabc\tHEAD\n": "refs/heads/main",
		"ref: --upload-pack=x\tHEAD\n":            "",
		"ref: refs/tags/v1\tHEAD\n":               "",
		"abc\tHEAD\n":                             "",
	} {
		if got := symrefHead(out); got != want {
			t.Errorf("%q: %q, want %q", out, got, want)
		}
	}
}

// The trees wanted are kept by one git process, a tree kept already among them.
func TestGitKeepOneProcess(t *testing.T) {
	dir := t.TempDir()
	repo := filepath.Join(dir, "r.git")
	git(t, dir, "init", "-q", "--bare", "r.git")
	var trees []string
	for _, text := range []string{"one", "two"} {
		f := filepath.Join(dir, text)
		os.WriteFile(f, []byte(text), 0o644)
		b := git(t, repo, "hash-object", "-w", f)
		trees = append(trees, gitMkTree(t, repo, "100644 blob "+b+"\t"+text+"\n"))
	}
	log := filepath.Join(dir, "calls")
	wrapper := filepath.Join(dir, "git")
	os.WriteFile(wrapper, []byte("#!/bin/sh\necho \"$@\" >> "+log+"\nexec git \"$@\"\n"), 0o755)
	defer func(g string) { gitBinary = g }(gitBinary)
	gitBinary = wrapper
	ctx := context.Background()
	if err := gitKeep(ctx, repo, trees[:1]); err != nil {
		t.Fatal(err)
	}
	os.Remove(log)
	if err := gitKeep(ctx, repo, trees); err != nil {
		t.Fatal(err)
	}
	calls, _ := os.ReadFile(log)
	if n := strings.Count(string(calls), "update-ref"); n != 1 {
		t.Fatalf("%d update-ref processes", n)
	}
	if got := git(t, repo, "for-each-ref", "--format=%(objectname)", "refs/bits"); strings.Count(got, "\n") != 1 {
		t.Fatalf("kept: %q", got)
	}
	// a failure to keep them fails no fetch
	os.WriteFile(wrapper, []byte("#!/bin/sh\ncase \"$*\" in *update-ref*) exit 1;; esac\nexec git \"$@\"\n"), 0o755)
	srv, _, _ := setup(t)
	if err := srv.gitPrepare(ctx, repo, "https://example.org/r", gitReq{command: "fetch", wants: trees}, nil, time.Now()); err != nil {
		t.Fatalf("a fetch failed by its trees not kept: %v", err)
	}
}

func gitMkTree(t *testing.T, repo, entries string) string {
	t.Helper()
	cmd := exec.Command("git", "mktree")
	cmd.Dir, cmd.Stdin = repo, strings.NewReader(entries)
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

// deadlineWriter records the write deadlines set on it; each write takes delay.
type deadlineWriter struct {
	*httptest.ResponseRecorder
	set   []time.Time
	delay time.Duration
}

func (d *deadlineWriter) Write(b []byte) (int, error) {
	time.Sleep(d.delay)
	return d.ResponseRecorder.Write(b)
}

func (d *deadlineWriter) SetWriteDeadline(t time.Time) error { d.set = append(d.set, t); return nil }

// A git http-backend's answer: a client is cut when its writes block for more than
// fetchStall per stallBytes; time between writes never counts.
func TestGitStallWriter(t *testing.T) {
	defer func(d time.Duration) { fetchStall = d }(fetchStall)
	fetchStall = 100 * time.Millisecond
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		w := newStallWriter(rw)
		for range 3 { // git computing a pack: longer than fetchStall between writes
			time.Sleep(fetchStall * 2)
			if _, err := w.Write([]byte("progress\n")); err != nil {
				t.Errorf("cut while the client reads: %v", err)
				return
			}
		}
	}))
	defer srv.Close()
	resp, err := srv.Client().Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if strings.Count(string(b), "progress") != 3 {
		t.Fatalf("the answer: %q", b)
	}
	// writes that block: cut once they add up past fetchStall short of stallBytes
	d := &deadlineWriter{ResponseRecorder: httptest.NewRecorder(), delay: fetchStall / 3}
	w := newStallWriter(d)
	var errs []error
	for range 4 {
		_, err := w.Write([]byte("x"))
		errs = append(errs, err)
	}
	if errs[0] != nil || errs[3] != errStalled || len(d.set) != 4 {
		t.Fatalf("slow writes: %v, %d deadlines", errs, len(d.set))
	}
}
