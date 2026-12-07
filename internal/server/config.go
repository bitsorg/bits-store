// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/bitsorg/bits-store/internal/format"
	"github.com/bitsorg/bits-store/internal/token"
)

// Config is the service's configuration file (JSON). Secrets are not in it: a
// volume names the environment variables that hold its S3 keys.
type Config struct {
	Listen      string                `json:"listen"`
	Issuer      string                `json:"issuer"`
	Audience    string                `json:"audience"`
	MaxLifetime string                `json:"max_lifetime"` // e.g. "168h"; empty: 7 days
	URLLifetime string                `json:"url_lifetime"` // presigned URLs; empty: 5m
	Keys        map[string]KeyConfig  `json:"keys"`
	Volumes     map[string]VolumeConf `json:"volumes"`
	Bindings    []Binding             `json:"bindings"`
	Fetch       FetchConf             `json:"fetch"`
	AccessLog   string                `json:"access_log"`   // all, errors (default: and writes) or none
	IndexVerify string                `json:"index_verify"` // a bucket listed against the index; empty: 24h
	// The common manifests' signing keys (PEM, bits' keys/*.pem); none: no manifest counts as verified.
	ManifestKeys []string `json:"manifest_keys"`
	// Signs each build a gated binding stores (bits checks it before reuse); needed by one.
	RestrictedSigner SignerConf `json:"restricted_signer"`
	// Revoked tokens, by their jti (the console's store.token event names it): refused
	// until they expire. A reload takes a new list.
	DeniedJti []string `json:"denied_jti"`
	// Delete, hourly, the objects past the expiry their uploader set (expire.go).
	Expire bool `json:"expire"`
}

// FetchConf says where fetches may go (fetch.go). Site addresses (private ones and
// site_ranges) only for site_hosts; hosts outside trusted have a daily budget.
type FetchConf struct {
	SiteRanges []string `json:"site_ranges"`           // CIDRs of the site network
	SiteHosts  []string `json:"site_hosts"`            // host names on it a fetch may reach
	Trusted    []string `json:"trusted"`               // domains fetched from without a budget
	PerSubject int      `json:"untrusted_per_subject"` // fetches a day, per token subject; 0: 100
	PerDomain  int      `json:"untrusted_per_domain"`  // fetches a day, per domain; 0: 100
}

// KeyConfig is a token signing key: raw Ed25519 public key, base64url.
type KeyConfig struct {
	X      string `json:"x"`
	Signer string `json:"signer"`
}

// VolumeConf is an S3 bucket. With no key variables, URLs are presigned
// anonymously, which works only for a public bucket.
type VolumeConf struct {
	Endpoint     string `json:"endpoint"` // https://s3.cern.ch
	Bucket       string `json:"bucket"`
	Region       string `json:"region"` // set, so presigning needs no network
	AccessKeyEnv string `json:"access_key_env"`
	SecretKeyEnv string `json:"secret_key_env"`
	AllowHTTP    bool   `json:"allow_http"` // a test MinIO; never for real keys
}

// Binding maps a logical prefix to a volume and key prefix; its format names
// the objects under it. Public bindings need no token.
type Binding struct {
	Prefix    string `json:"prefix"`     // "/sources/archives"
	Volume    string `json:"volume"`     // a key of Volumes
	KeyPrefix string `json:"key_prefix"` // "SOURCES/cache"; empty: bucket root
	Format    string `json:"format"`     // empty: "blob", the path is the key
	Public    bool   `json:"public"`
	MaxSize   int64  `json:"max_size"` // bytes a fetch may bring (Mirror formats, pypi); 0: 32 GiB
	Index     string `json:"index"`    // pypi: the index mirrored (PEP 691); empty: https://pypi.org/simple; crates: its sparse index, https://index.crates.io
	URL       string `json:"url"`      // crates: the binding's address as cargo reaches it (https://host/prefix)
	Gate      string `json:"gate"`     // "group": each group's builds its own, read by it and its readers
	// With a gate: the groups that also read a group's builds, {"sft": ["lhcb"]}.
	Readers map[string][]string `json:"readers"`
	// With a gate: builds withdrawn, by their sha256 ("sha256:<hex>"): not read, nor stored again.
	Deny      []string `json:"deny"`
	deny      map[string]bool
	segs      []string
	format    format.Format
	mirror    format.Mirror    // the format, when it fetches what is missing
	folder    format.Folder    // the format, when its items are folders holding one object
	revisions format.Revisions // the format, when it answers ?revisions
}

const defaultMaxSize = 32 << 30

// unprefixed is a key or folder relative to the binding's key prefix, as its format names it.
func (b *Binding) unprefixed(k string) string {
	if b.KeyPrefix == "" {
		return k
	}
	return strings.TrimPrefix(k, b.KeyPrefix+"/")
}

// LoadConfig reads and checks a configuration file.
func LoadConfig(path string) (*Config, error) {
	_, c, err := readConfig(path)
	return c, err
}

// readConfig is LoadConfig with the bytes it parsed.
func readConfig(path string) ([]byte, *Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	c, err := parseConfig(b, path)
	return b, c, err
}

func parseConfig(b []byte, path string) (*Config, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil || dec.More() {
		return nil, fmt.Errorf("%s: not one JSON object: %v", path, err)
	}
	return &c, nil
}

func duration(s string, def time.Duration) (time.Duration, error) {
	if s == "" {
		return def, nil
	}
	return time.ParseDuration(s)
}

// verifier builds the token verifier from the configuration and checks it.
func (c *Config) verifier() (*token.Verifier, error) {
	life, err := duration(c.MaxLifetime, 0)
	if err != nil || c.MaxLifetime != "" && life <= 0 {
		return nil, fmt.Errorf("max_lifetime: a positive duration, or empty for 7 days")
	}
	v := &token.Verifier{Issuer: c.Issuer, Audience: c.Audience, MaxLifetime: life, Keys: map[string]token.Key{}}
	for kid, k := range c.Keys {
		pub, err := base64.RawURLEncoding.Strict().DecodeString(k.X)
		if err != nil || len(pub) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("key %q: not a base64url Ed25519 public key", kid)
		}
		v.Keys[kid] = token.Key{Public: pub, Signer: k.Signer}
	}
	if len(c.DeniedJti) > 0 {
		denied := make(map[string]bool, len(c.DeniedJti))
		for _, j := range c.DeniedJti {
			if j == "" || len(j) > 200 {
				return nil, fmt.Errorf("denied_jti: a token's jti, not %q", j)
			}
			denied[j] = true
		}
		v.Denied = func(jti string) bool { return denied[jti] } // read-only once built
	}
	return v, v.Check()
}

// bindings checks the bindings and orders them longest prefix first. Within one
// bucket, key prefixes must not overlap: authorisation is on the logical path, so
// two bindings reaching the same keys would let one prefix's token read the other's.
func (c *Config) bindings() ([]Binding, error) {
	if len(c.Bindings) == 0 {
		return nil, fmt.Errorf("no bindings")
	}
	seen := map[string]bool{}
	byBucket := map[string][]string{} // endpoint and bucket -> key prefixes
	where := func(v VolumeConf) string {
		return normEndpoint(v.Endpoint) + " " + v.Bucket
	}
	staged := map[string]bool{} // buckets a keyed volume writes STAGING/ into
	for _, v := range c.Volumes {
		if v.AccessKeyEnv != "" {
			staged[where(v)] = true
		}
	}
	gated := map[string]string{} // a gated binding's bucket name -> where: only gated bindings there
	for _, b := range c.Bindings {
		if v, ok := c.Volumes[b.Volume]; ok && b.Gate != "" {
			gated[v.Bucket] = where(v)
		}
	}
	out := make([]Binding, 0, len(c.Bindings))
	for _, b := range c.Bindings {
		segs, err := token.ParsePath(b.Prefix)
		if err != nil || seen[b.Prefix] {
			return nil, fmt.Errorf("binding %q: bad or duplicate prefix", b.Prefix)
		}
		vol, ok := c.Volumes[b.Volume]
		if !ok {
			return nil, fmt.Errorf("binding %q: no volume %q", b.Prefix, b.Volume)
		}
		if b.KeyPrefix != "" {
			if _, err := token.ParsePath("/" + b.KeyPrefix); err != nil {
				return nil, fmt.Errorf("binding %q: key_prefix breaks the path rules", b.Prefix)
			}
		}
		if staged[where(vol)] && overlap(b.KeyPrefix, stagingPrefix) {
			return nil, fmt.Errorf("binding %q: key_prefix overlaps the staging prefix %s", b.Prefix, stagingPrefix)
		}
		for _, other := range byBucket[where(vol)] {
			if overlap(other, b.KeyPrefix) {
				return nil, fmt.Errorf("binding %q: key_prefix %q overlaps %q in the same bucket", b.Prefix, b.KeyPrefix, other)
			}
		}
		if b.Format == "" {
			b.Format = "blob"
		}
		if b.format, ok = format.Lookup(b.Format); !ok {
			return nil, fmt.Errorf("binding %q: no format %q (have %s)", b.Prefix, b.Format,
				strings.Join(format.Names(), ", "))
		}
		b.mirror, _ = b.format.(format.Mirror)
		b.folder, _ = b.format.(format.Folder)
		b.revisions, _ = b.format.(format.Revisions)
		fetches := b.mirror != nil || b.Format == "pypi" || b.Format == "crates"
		switch {
		case !fetches && b.MaxSize != 0:
			return nil, fmt.Errorf("binding %q: max_size is for formats that fetch", b.Prefix)
		case b.MaxSize < 0 || b.MaxSize > maxFetch:
			return nil, fmt.Errorf("binding %q: max_size up to %d", b.Prefix, int64(maxFetch))
		case fetches && b.MaxSize == 0:
			b.MaxSize = defaultMaxSize
		}
		if b.Format != "pypi" && b.Format != "crates" && b.Index != "" {
			return nil, fmt.Errorf("binding %q: index is a pypi or crates binding's", b.Prefix)
		}
		if u, err := url.Parse(b.URL); (b.Format == "crates") != (b.URL != "") ||
			b.URL != "" && (err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" || u.RawQuery != "" ||
				!strings.HasSuffix(strings.TrimSuffix(u.Path, "/"), b.Prefix)) {
			return nil, fmt.Errorf("binding %q: url, a crates binding's only, is its http(s)://host%s", b.Prefix, b.Prefix)
		}
		if u, err := url.Parse(b.Index); b.Index != "" && (err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "") {
			return nil, fmt.Errorf("binding %q: index is an https:// URL", b.Prefix)
		}
		if b.Gate != "" && (b.Gate != "group" || b.Format != "tarballs" || b.Public) {
			return nil, fmt.Errorf("binding %q: gate is \"group\", for a tarballs binding not public", b.Prefix)
		}
		for g, rs := range b.Readers {
			if b.Gate == "" || !groupName.MatchString(g) || slices.ContainsFunc(rs, func(r string) bool { return !groupName.MatchString(r) }) {
				return nil, fmt.Errorf("binding %q: readers are named groups, of a gated binding", b.Prefix)
			}
		}
		b.deny = map[string]bool{}
		for _, d := range b.Deny {
			if b.Gate == "" || !strings.HasPrefix(d, "sha256:") || !sha256Hex.MatchString(d[len("sha256:"):]) {
				return nil, fmt.Errorf("binding %q: deny is sha256:<lower-case hex> of a gated binding's builds", b.Prefix)
			}
			b.deny[d] = true
		}
		if at, ok := gated[vol.Bucket]; ok && (at != where(vol) || b.Gate == "") {
			return nil, fmt.Errorf("binding %q: bucket %q is a gated binding's, for gated bindings only", b.Prefix, vol.Bucket)
		}
		byBucket[where(vol)] = append(byBucket[where(vol)], b.KeyPrefix)
		seen[b.Prefix] = true
		b.segs = segs
		out = append(out, b)
	}
	sort.SliceStable(out, func(i, j int) bool { return len(out[i].segs) > len(out[j].segs) })
	return out, nil
}

// overlap reports whether two key prefixes reach common keys: one is empty, equal
// to, or a whole-segment prefix of the other.
func overlap(a, b string) bool {
	return a == "" || b == "" || a == b || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}

// normEndpoint spells an endpoint one way: lower-case host, no default port.
func normEndpoint(e string) string {
	u, err := url.Parse(e)
	if err != nil {
		return e
	}
	host := strings.ToLower(u.Hostname())
	if p := u.Port(); p != "" && !(u.Scheme == "https" && p == "443" || u.Scheme == "http" && p == "80") {
		host += ":" + p
	}
	return u.Scheme + "://" + host
}
