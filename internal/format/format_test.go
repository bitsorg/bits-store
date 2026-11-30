// SPDX-License-Identifier: Apache-2.0

package format

import (
	"crypto/md5"
	"encoding/hex"
	"strings"
	"testing"
)

// routeCase is one conformance case: the segments under a prefix, and the key
// they name ("" when the path names nothing).
type routeCase struct {
	rest []string
	key  string
}

// conformance holds every registered format's cases; a format without any fails.
var conformance = map[string][]routeCase{
	"blob": {
		{[]string{"x"}, "x"},
		{[]string{"x86_64-el10-gcc14-opt", "ab", "h"}, "x86_64-el10-gcc14-opt/ab/h"},
		{nil, ""},
	},
	"manifests": {
		{[]string{"common-manifest-x86_64-el9.json"}, "common-manifest-x86_64-el9.json"},
		{[]string{"rev-index", "x86_64-el9", "zlib", "v1.3-1"}, "rev-index/x86_64-el9/zlib/v1.3-1"},
		{nil, ""},
	},
	"tarballs": {
		{[]string{"x86_64-el9", "0123456789abcdef0123456789abcdef01234567"}, "dir:x86_64-el9/store/01/0123456789abcdef0123456789abcdef01234567"},
		{[]string{"x86_64-el9", "0123456789ABCDEF0123456789abcdef01234567"}, ""},
		{[]string{"x86_64-el9", "0123456789abcdef"}, ""},
		{[]string{"x86_64-el9", "0123456789abcdef0123456789abcdef01234567", "f.tar.gz"}, ""},
		{[]string{"0123456789abcdef0123456789abcdef01234567"}, ""},
	},
	"git": {
		{[]string{"github.com", "root-project", "root", "info", "refs"}, "github.com/root-project/root"},
		{[]string{"github.com", "root-project", "root.git", "git-upload-pack"}, "github.com/root-project/root"},
		{[]string{"gitlab.cern.ch", "a", "b", "c", "info", "refs"}, "gitlab.cern.ch/a/b/c"},
		{[]string{"127.0.0.1:8443", "up", "info", "refs"}, "127.0.0.1:8443/up"},
		{[]string{"GitHub.com", "a", "info", "refs"}, ""},
		{[]string{"github.com", "info", "refs"}, ""},
		{[]string{"github.com", "a", "git-receive-pack"}, ""},
		{[]string{"github.com", "a", "objects", "info", "packs"}, ""},
		{[]string{"github.com", ".git", "git-upload-pack"}, ""},
		{[]string{"github.com", "a.git", "x", "info", "refs"}, ""},
		{[]string{"github.com", "a", "b.git", "git-upload-pack"}, "github.com/a/b"},
	},
	"pypi": {
		{[]string{"simple", "scikit-learn"}, "simple/scikit-learn"},
		{[]string{"simple", "Scikit_Learn"}, ""}, // as PEP 503 normalises it only
		{[]string{"simple", "a--b"}, ""},
		{[]string{"files", "numpy", strings.Repeat("ab", 32), "numpy-2.1.0-cp313-cp313-manylinux_2_17_x86_64.whl"},
			"files/numpy/" + strings.Repeat("ab", 32) + "/numpy-2.1.0-cp313-cp313-manylinux_2_17_x86_64.whl"},
		{[]string{"files", "numpy", strings.Repeat("ab", 32), "numpy-2.1.0.tar.gz"}, "files/numpy/" + strings.Repeat("ab", 32) + "/numpy-2.1.0.tar.gz"},
		{[]string{"files", "numpy", strings.Repeat("AB", 32), "numpy-2.1.0.tar.gz"}, ""},
		{[]string{"files", "numpy", strings.Repeat("ab", 32), "numpy-2.1.0.exe"}, ""},
		{[]string{"files", "storm", strings.Repeat("ab", 32), "storm-0.23.tar.bz2"}, "files/storm/" + strings.Repeat("ab", 32) + "/storm-0.23.tar.bz2"},
		{[]string{"files", "x", strings.Repeat("ab", 32), "x-1.0.tar.xz"}, "files/x/" + strings.Repeat("ab", 32) + "/x-1.0.tar.xz"},
		{[]string{"files", "x", strings.Repeat("ab", 32), "x-1.0.tar.bz2.asc"}, ""},
		{[]string{"files", "numpy", strings.Repeat("ab", 32)}, ""},
		{[]string{"simple"}, ""},
	},
	"crates": {
		{[]string{"index", "config.json"}, "index/config.json"},
		{[]string{"index", "1", "a"}, "index/1/a"},
		{[]string{"index", "2", "cc"}, "index/2/cc"},
		{[]string{"index", "3", "l", "log"}, "index/3/l/log"},
		{[]string{"index", "se", "rd", "serde"}, "index/se/rd/serde"},
		{[]string{"index", "se", "rd", "Serde"}, ""}, // index paths are lower case
		{[]string{"index", "xx", "rd", "serde"}, ""},
		{[]string{"index", "3", "x", "log"}, ""},
		{[]string{"crates", "serde", "1.0.215", "download"}, "files/serde/serde-1.0.215.crate"},
		{[]string{"crates", "Inflector", "0.11.4", "download"}, "files/Inflector/Inflector-0.11.4.crate"},
		{[]string{"crates", "x", "1.0.0-beta.1+build.5", "download"}, "files/x/x-1.0.0-beta.1+build.5.crate"},
		{[]string{"crates", "serde", "latest", "download"}, ""},
		{[]string{"crates", "serde", "1.0.215"}, ""},
		{[]string{"crates", "../x", "1.0.0", "download"}, ""},
	},
	"sources": {
		{[]string{"9e", "9e107d9d372bb6826bd81d3542a419d6", "a.tar.gz"}, "9e/9e107d9d372bb6826bd81d3542a419d6/a.tar.gz"},
		{[]string{"9f", "9e107d9d372bb6826bd81d3542a419d6", "a.tar.gz"}, ""},
		{[]string{"9e", "9E107D9D372BB6826BD81D3542A419D6", "a.tar.gz"}, ""},
		{[]string{"9e", "9e107d9d372bb6826bd81d3542a419d", "a.tar.gz"}, ""},
		{[]string{"9e", "9e107d9d372bb6826bd81d3542a419d6"}, ""},
		{[]string{"9e", "9e107d9d372bb6826bd81d3542a419d6", "a", "b"}, ""},
	},
}

func TestConformance(t *testing.T) {
	for _, name := range Names() {
		f, _ := Lookup(name)
		cases := conformance[name]
		if len(cases) == 0 {
			t.Errorf("%s: no conformance cases", name)
		}
		for _, c := range cases {
			it, err := f.Route(c.rest)
			got := it.Key
			if it.Dir != "" {
				got = "dir:" + it.Dir // a folder item, the object found in it
			}
			if c.key == "" && err == nil || c.key != "" && (err != nil || got != c.key) {
				t.Errorf("%s: Route(%q) = %q, %v; want %q", name, c.rest, got, err, c.key)
			}
		}
	}
}

func TestRegisterTwicePanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("a second blob was accepted")
		}
	}()
	Register(Blob{})
}

// keyOf is the sources key of a URL, as bits names its cache.
func keyOf(u string) Item {
	sum := md5.Sum([]byte(u))
	h := hex.EncodeToString(sum[:])
	return Item{Key: h[:2] + "/" + h + "/" + u[strings.LastIndex(u, "/")+1:]}
}

func TestSourcesOrigin(t *testing.T) {
	const src = "https://example.org/dl/pkg-1.0.tar.gz"
	if err := (Sources{}).Origin(keyOf(src), src); err != nil {
		t.Fatalf("the URL of its own path refused: %v", err)
	}
	if err := (Sources{}).Origin(keyOf("http://example.org/pkg-1.0.tar.gz"), "http://example.org/pkg-1.0.tar.gz"); err != nil {
		t.Fatalf("plain http refused: %v", err)
	}
	for _, other := range []string{src + "?x", "https://example.org/dl/v2/pkg-1.0.tar.gz"} {
		if (Sources{}).Origin(keyOf(src), other) == nil {
			t.Errorf("%s accepted for the path of %s", other, src)
		}
	}
	h := strings.Split(keyOf(src).Key, "/")[1]
	if (Sources{}).Origin(Item{Key: h[:2] + "/" + h + "/other.tar.gz"}, src) == nil {
		t.Error("a file other than the URL's last segment accepted")
	}
	for _, bad := range []string{
		"ftp://example.org/dl/pkg-1.0.tar.gz",
		"https://user@example.org/dl/pkg-1.0.tar.gz",
		"https:///dl/pkg-1.0.tar.gz",
		"https://example.org/dl/pkg\x01.tar.gz",
		"https://example.org/dl/pkg-é.tar.gz",
		"file:///etc/passwd",
	} {
		if (Sources{}).Origin(keyOf(bad), bad) == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestTarballNames(t *testing.T) {
	it, _ := (Tarballs{}).Route([]string{"x86_64-el9", "0123456789abcdef0123456789abcdef01234567"})
	for name, ok := range map[string]bool{
		"ROOT-6.32.02-1.x86_64-el9.tar.gz": true,
		"zlib-v1.3.x86_64-el9.tar.gz":      true,
		"ROOT-6.32.02-1.x86_64-el8.tar.gz": false,
		"ROOT-6.32.02-1.x86_64-el9.tgz":    false,
		".x86_64-el9.tar.gz":               false,
		"a/b.x86_64-el9.tar.gz":            false,
	} {
		if err := (Tarballs{}).ObjectName(it, name); (err == nil) != ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestTarballFirst(t *testing.T) {
	for want, names := range map[string][]string{
		"ROOT-6-2.a.tar.gz":      {"ROOT-6-10.a.tar.gz", "ROOT-6-2.a.tar.gz"},
		"ROOT-6-1.a.tar.gz":      {"ROOT-6-local1.a.tar.gz", "ROOT-6-1.a.tar.gz", "ROOT-6-0123456789abcdef0123456789abcdef01234567.a.tar.gz"},
		"ROOT-6-local1.a.tar.gz": {"ROOT-6-local2.a.tar.gz", "ROOT-6-local1.a.tar.gz"},
		"zlib-v1.3.x86.tar.gz":   {"zlib-v1.3.x86.tar.gz"},
	} {
		if got := (Tarballs{}).First(names); got != want {
			t.Errorf("First(%q) = %q, want %q", names, got, want)
		}
	}
}

func TestRevisionsOf(t *testing.T) {
	if err := (Manifests{}).RevisionsOf([]string{"rev-index", "x86_64-el9", "zlib", "v1.3-alice2"}); err != nil {
		t.Error(err)
	}
	for _, rest := range [][]string{{"rev-index", "a", "b"}, {"other", "a", "b", "c"}, {"rev-index", "a", "b", "c", "d"}} {
		if err := (Manifests{}).RevisionsOf(rest); err == nil {
			t.Errorf("%q accepted", rest)
		}
	}
}
