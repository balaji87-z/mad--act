// Package registry asks the npm registry when each version of a package was
// published. The registry keeps that time for versions it later removed,
// which is what makes it usable as the start of an attack window.
package registry

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const DefaultURL = "https://registry.npmjs.org"

type Client struct {
	// BaseURL is the address of the registry, without a trailing slash. It
	// can be a company mirror.
	BaseURL string
	HTTP    *http.Client
}

func New(baseURL string) *Client {
	if baseURL == "" {
		baseURL = DefaultURL
	}
	return &Client{BaseURL: strings.TrimRight(baseURL, "/"), HTTP: &http.Client{Timeout: 60 * time.Second}}
}

// ErrNotFound is returned for a package the registry does not know.
var ErrNotFound = fmt.Errorf("the registry does not know the package")

// PublishTimes returns the time each version of the package was published,
// by version. Entries that are not versions ("created", "modified") are left
// out.
func (c *Client) PublishTimes(ctx context.Context, name string) (map[string]time.Time, error) {
	var doc struct {
		Time map[string]string `json:"time"`
	}
	if err := c.get(ctx, name, &doc); err != nil {
		return nil, err
	}
	return publishTimes(doc.Time), nil
}

// Package is what the registry says about a package today.
type Package struct {
	// Times is the publish time of every version there has ever been,
	// removed ones included.
	Times map[string]time.Time
	// Latest is the version an install without a version rule gets.
	Latest string

	versions map[string]json.RawMessage
}

// Version is the description of one version that can still be downloaded.
type Version struct {
	// InstallScripts are the scripts npm runs by itself during an install,
	// by name: preinstall, install and postinstall.
	InstallScripts map[string]string
	// Dependencies are the packages the version pulls in, optional ones
	// included, with the version rule for each.
	Dependencies map[string]string
	// Peers are the packages the version expects beside it, which npm
	// installs as well unless they are marked optional.
	Peers map[string]string
}

// Package asks for everything the tool reads about a package: the publish
// times, and the description of each version that is still there.
func (c *Client) Package(ctx context.Context, name string) (*Package, error) {
	var doc struct {
		Time     map[string]string          `json:"time"`
		Versions map[string]json.RawMessage `json:"versions"`
		Tags     map[string]string          `json:"dist-tags"`
	}
	if err := c.get(ctx, name, &doc); err != nil {
		return nil, err
	}
	return &Package{Times: publishTimes(doc.Time), Latest: doc.Tags["latest"], versions: doc.Versions}, nil
}

// Version returns the description of a version, and false when the registry
// no longer hands the version out.
func (p *Package) Version(version string) (Version, bool) {
	raw, ok := p.versions[version]
	if !ok {
		return Version{}, false
	}
	// A package.json is written by hand, so a field may hold anything.
	// Whatever is not text is left out.
	var doc struct {
		Scripts  map[string]any `json:"scripts"`
		Deps     map[string]any `json:"dependencies"`
		Optional map[string]any `json:"optionalDependencies"`
		Peers    map[string]any `json:"peerDependencies"`
		PeerMeta map[string]struct {
			Optional bool `json:"optional"`
		} `json:"peerDependenciesMeta"`
	}
	_ = json.Unmarshal(raw, &doc)
	v := Version{InstallScripts: map[string]string{}, Dependencies: map[string]string{}, Peers: map[string]string{}}
	for dep, rule := range doc.Peers {
		if rule, ok := rule.(string); ok && !doc.PeerMeta[dep].Optional {
			v.Peers[dep] = rule
		}
	}
	for _, name := range []string{"preinstall", "install", "postinstall"} {
		if script, ok := doc.Scripts[name].(string); ok && strings.TrimSpace(script) != "" {
			v.InstallScripts[name] = script
		}
	}
	for _, deps := range []map[string]any{doc.Deps, doc.Optional} {
		for dep, rule := range deps {
			if rule, ok := rule.(string); ok {
				v.Dependencies[dep] = rule
			}
		}
	}
	return v, true
}

func (c *Client) get(ctx context.Context, name string, into any) error {
	// A scoped name keeps its "@" and has its "/" escaped: @scope%2Fname.
	escaped := strings.Replace(url.PathEscape(name), "%40", "@", 1)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/"+escaped, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "mad-act (+https://github.com/balaji87-z/mad-act)")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("asking the npm registry about %s: %w", name, err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return ErrNotFound
	default:
		return fmt.Errorf("asking the npm registry about %s: %s", name, resp.Status)
	}

	// The answer also holds every version's full description, which can run
	// to megabytes. Decoding straight from the connection keeps only the
	// fields asked for.
	if err := json.NewDecoder(resp.Body).Decode(into); err != nil {
		return fmt.Errorf("reading the npm registry's answer about %s: %w", name, err)
	}
	return nil
}

func publishTimes(stamps map[string]string) map[string]time.Time {
	times := make(map[string]time.Time, len(stamps))
	for version, stamp := range stamps {
		if version == "created" || version == "modified" {
			continue
		}
		if t, err := time.Parse(time.RFC3339, stamp); err == nil {
			times[version] = t.UTC()
		}
	}
	return times
}
