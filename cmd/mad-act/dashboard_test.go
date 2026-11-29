package main

import (
	"encoding/xml"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const expectedDashboard = "../../testdata/expected-dashboard.html"

// The planted organisation, with its build records, must produce exactly
// the page in testdata/expected-dashboard.html.
func TestDashboardForPlantedOrganisation(t *testing.T) {
	g := newFakeGitHub(t)
	out, _ := g.scan0(t, "dashboard", 1, "acme")
	// The version of the tool differs between a build and a test.
	if *update {
		if err := os.WriteFile(expectedDashboard, []byte(out), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(expectedDashboard)
	if err != nil {
		t.Fatal(err)
	}
	if out != string(want) {
		t.Errorf("the page differs from %s; run the tests with -update and read the difference", expectedDashboard)
	}
}

func TestDashboardSaysWhereTheResponseStands(t *testing.T) {
	g := newFakeGitHub(t)
	out, _ := g.scan0(t, "dashboard", 1, "acme")
	lacks(t, "the dashboard", out,
		"<title>mad-act: acme</title>",
		`<div class="value">2</div><div class="label">open incidents</div>`,
		`<div class="value">7</div><div class="label">projects reached</div>`,
		`<div class="value">3 of 7</div><div class="label">secrets replaced</div>`,
		`<div class="label">open items</div>`,
		`<article class="card" id="2026-fast-cache">`,
		"<strong>Secrets replaced: 2 of 5</strong>",
		`<span style="width: 40%"></span>`,
		`<span class="badge confirmed">CONFIRMED</span> <span class="name">checkout-api</span>`,
		`(<a href="https://github.example/acme/checkout-api/actions/runs/1002" rel="noreferrer">build</a>)`,
		`<li class="done">Replace <code>AWS_DEPLOY_KEY</code> (cloud account): replaced on 2026-01-14</li>`,
		`<li class="todo">Replace <code>NPM_TOKEN</code> (publishes packages or images): NOT REPLACED, last changed 2025-11-02</li>`,
		`<td class="name"><code>STRIPE_API_KEY</code></td><td>payments</td><td>checkout-api</td><td><span class="badge bad">not replaced</span></td><td class="muted small">last changed 2025-06-01 (organisation secret)</td>`,
		`<td class="name"><code>WAREHOUSE_PASSWORD</code></td><td>database</td><td>data-pipeline</td><td><span class="badge ok">needs no replacing</span></td>`,
		"<summary>How to replace these secrets</summary>",
		"<p><strong><code>NPM_TOKEN</code>: npm access token</strong></p>",
		"<code>npm token revoke ID</code>",
		"<h2>Projects that could not be settled</h2>",
		"<td>docs-site</td>",
		"<h2>What this page does not cover</h2>",
	)

	// The page is well-formed, holds no script and loads nothing.
	decoder := xml.NewDecoder(strings.NewReader(out))
	decoder.Entity = xml.HTMLEntity
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("the page is not well-formed: %v", err)
		}
		start, ok := token.(xml.StartElement)
		if !ok {
			continue
		}
		switch start.Name.Local {
		case "script", "img", "link", "iframe", "object", "embed", "form":
			t.Errorf("the page holds a <%s>", start.Name.Local)
		}
		for _, attr := range start.Attr {
			if attr.Name.Local == "src" || strings.HasPrefix(strings.ToLower(attr.Name.Local), "on") {
				t.Errorf("<%s> has the attribute %s", start.Name.Local, attr.Name.Local)
			}
		}
	}
}

func TestDashboardIsWrittenToAFile(t *testing.T) {
	g := newFakeGitHub(t)
	file := filepath.Join(t.TempDir(), "page.html")
	out, _ := g.scan0(t, "dashboard", 1, "--out", file, "acme")
	if !strings.Contains(out, "dashboard written to "+file) {
		t.Errorf("output: %s", out)
	}
	page, err := os.ReadFile(file)
	if err != nil || !strings.HasPrefix(string(page), "<!DOCTYPE html>") || !strings.HasSuffix(strings.TrimSpace(string(page)), "</html>") {
		t.Errorf("the page: %v\n%.200s", err, page)
	}
}
