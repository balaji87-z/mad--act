// Package osv asks OSV, the open database of vulnerabilities at osv.dev,
// which npm packages have a malicious-package record, and reads those
// records.
package osv

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

const (
	DefaultURL = "https://api.osv.dev"

	// maliciousPrefix marks the records of the OpenSSF malicious-packages
	// collection, which OSV republishes. Other records describe honest bugs.
	maliciousPrefix = "MAL-"

	// batchSize is the most queries OSV accepts in one request.
	batchSize = 1000

	attempts = 3
)

type Client struct {
	// BaseURL is the address of the OSV API, without a trailing slash.
	BaseURL string
	HTTP    *http.Client
	// RetryWait is the pause before a second try; the third waits twice as
	// long. Zero means two seconds.
	RetryWait time.Duration
}

func New(baseURL string) *Client {
	if baseURL == "" {
		baseURL = DefaultURL
	}
	return &Client{BaseURL: strings.TrimRight(baseURL, "/"), HTTP: &http.Client{Timeout: 60 * time.Second}}
}

// Ref names one record and says when it last changed.
type Ref struct {
	ID       string    `json:"id"`
	Modified time.Time `json:"modified"`
}

// Record is the part of an OSV record this tool uses.
type Record struct {
	ID         string      `json:"id"`
	Summary    string      `json:"summary"`
	Details    string      `json:"details"`
	Aliases    []string    `json:"aliases"`
	Modified   time.Time   `json:"modified"`
	Published  time.Time   `json:"published"`
	Withdrawn  *time.Time  `json:"withdrawn"`
	References []Reference `json:"references"`
	Affected   []Affected  `json:"affected"`
	Database   struct {
		IOCs struct {
			Domains []string `json:"domains"`
			IPs     []string `json:"ips"`
			URLs    []string `json:"urls"`
		} `json:"iocs"`
		// CWEs are the weakness classes GitHub's advisories carry.
		CWEs []string `json:"cwe_ids"`
	} `json:"database_specific"`
}

// embeddedMaliciousCode is the weakness class GitHub gives an advisory about
// code that was planted on purpose, as opposed to an honest bug.
const embeddedMaliciousCode = "CWE-506"

// Malicious reports whether the record describes planted code: a record of
// the OpenSSF malicious-packages collection, or an advisory classed as
// embedded malicious code.
func (r *Record) Malicious() bool {
	if strings.HasPrefix(r.ID, maliciousPrefix) {
		return true
	}
	for _, cwe := range r.Database.CWEs {
		if cwe == embeddedMaliciousCode {
			return true
		}
	}
	return false
}

type Reference struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

type Affected struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Versions []string `json:"versions"`
	Ranges   []Range  `json:"ranges"`
}

type Range struct {
	Type   string  `json:"type"`
	Events []Event `json:"events"`
}

type Event struct {
	Introduced   string `json:"introduced"`
	Fixed        string `json:"fixed"`
	LastAffected string `json:"last_affected"`
	Limit        string `json:"limit"`
}

// WholePackage reports whether the record says every version is affected:
// a range that starts at the beginning and never ends.
func (a Affected) WholePackage() bool {
	for _, r := range a.Ranges {
		open := false
		for _, e := range r.Events {
			if e.Introduced == "0" {
				open = true
			}
			if e.Fixed != "" || e.LastAffected != "" || e.Limit != "" {
				open = false
				break
			}
		}
		if open {
			return true
		}
	}
	return false
}

// Malicious asks which of the npm packages have a malicious-package record.
// Only package names are sent. Names without a record are left out of the
// answer.
func (c *Client) Malicious(ctx context.Context, names []string) (map[string][]Ref, error) {
	type query struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		PageToken string `json:"page_token,omitempty"`
	}
	type answer struct {
		Results []struct {
			Vulns         []Ref  `json:"vulns"`
			NextPageToken string `json:"next_page_token"`
		} `json:"results"`
	}

	found := map[string][]Ref{}
	pending := make([]query, len(names))
	for i, name := range names {
		pending[i].Package.Name = name
		pending[i].Package.Ecosystem = "npm"
	}
	for len(pending) > 0 {
		batch := pending
		if len(batch) > batchSize {
			batch = batch[:batchSize]
		}
		pending = pending[len(batch):]

		var got answer
		if err := c.post(ctx, "/v1/querybatch", map[string]any{"queries": batch}, &got); err != nil {
			return nil, err
		}
		if len(got.Results) != len(batch) {
			return nil, fmt.Errorf("OSV answered %d of %d questions", len(got.Results), len(batch))
		}
		for i, result := range got.Results {
			name := batch[i].Package.Name
			for _, ref := range result.Vulns {
				if strings.HasPrefix(ref.ID, maliciousPrefix) {
					found[name] = append(found[name], ref)
				}
			}
			// A package with a long list of records is answered in pages.
			if result.NextPageToken != "" {
				next := batch[i]
				next.PageToken = result.NextPageToken
				pending = append(pending, next)
			}
		}
	}
	for name := range found {
		refs := found[name]
		sort.Slice(refs, func(i, j int) bool { return refs[i].ID < refs[j].ID })
	}
	return found, nil
}

// Records returns every record OSV holds for one package, malicious or not,
// in full. The ecosystem is "npm" or "GitHub Actions".
func (c *Client) Records(ctx context.Context, ecosystem, name string) ([]*Record, error) {
	type query struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		PageToken string `json:"page_token,omitempty"`
	}
	var q query
	q.Package.Name, q.Package.Ecosystem = name, ecosystem

	var records []*Record
	for {
		var got struct {
			Vulns         []*Record `json:"vulns"`
			NextPageToken string    `json:"next_page_token"`
		}
		if err := c.post(ctx, "/v1/query", q, &got); err != nil {
			return nil, err
		}
		records = append(records, got.Vulns...)
		if got.NextPageToken == "" {
			break
		}
		q.PageToken = got.NextPageToken
	}
	sort.Slice(records, func(i, j int) bool { return records[i].ID < records[j].ID })
	return records, nil
}

// ErrNoRecord is returned for an ID that OSV does not hold.
var ErrNoRecord = errors.New("there is no record with that ID")

// Record fetches one record by its ID.
func (c *Client) Record(ctx context.Context, id string) (*Record, error) {
	var record Record
	if err := c.request(ctx, http.MethodGet, "/v1/vulns/"+url.PathEscape(id), nil, &record); err != nil {
		return nil, fmt.Errorf("reading %s from OSV: %w", id, err)
	}
	return &record, nil
}

func (c *Client) post(ctx context.Context, path string, body, into any) error {
	data, err := json.Marshal(body)
	if err != nil {
		return err
	}
	if err := c.request(ctx, http.MethodPost, path, data, into); err != nil {
		return fmt.Errorf("asking OSV: %w", err)
	}
	return nil
}

// request makes one call, and tries twice more when the failure looks
// temporary: no answer, a server error, or a request to slow down.
func (c *Client) request(ctx context.Context, method, path string, body []byte, into any) error {
	var err error
	for attempt := 0; attempt < attempts; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(c.retryWait() * time.Duration(attempt)):
			}
		}
		var temporary bool
		if temporary, err = c.once(ctx, method, path, body, into); err == nil || !temporary {
			return err
		}
	}
	return err
}

func (c *Client) retryWait() time.Duration {
	if c.RetryWait > 0 {
		return c.RetryWait
	}
	return 2 * time.Second
}

func (c *Client) once(ctx context.Context, method, path string, body []byte, into any) (temporary bool, err error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, reader)
	if err != nil {
		return false, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("User-Agent", "mad-act (+https://github.com/balaji87-z/mad-act)")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return ctx.Err() == nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		text, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		temporary = resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests
		if resp.StatusCode == http.StatusNotFound && method == http.MethodGet {
			return false, ErrNoRecord
		}
		return temporary, fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(text)))
	}
	if err := json.NewDecoder(resp.Body).Decode(into); err != nil {
		return true, err
	}
	return false, nil
}
