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
	// A scoped name keeps its "@" and has its "/" escaped: @scope%2Fname.
	escaped := strings.Replace(url.PathEscape(name), "%40", "@", 1)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/"+escaped, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "mad-act (+https://github.com/balaji87-z/mad-act)")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("asking the npm registry about %s: %w", name, err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, ErrNotFound
	default:
		return nil, fmt.Errorf("asking the npm registry about %s: %s", name, resp.Status)
	}

	// The answer also holds every version's full description, which can run
	// to megabytes. Decoding straight from the connection keeps only the
	// times.
	var doc struct {
		Time map[string]string `json:"time"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return nil, fmt.Errorf("reading the npm registry's answer about %s: %w", name, err)
	}
	times := make(map[string]time.Time, len(doc.Time))
	for version, stamp := range doc.Time {
		if version == "created" || version == "modified" {
			continue
		}
		if t, err := time.Parse(time.RFC3339, stamp); err == nil {
			times[version] = t.UTC()
		}
	}
	return times, nil
}
