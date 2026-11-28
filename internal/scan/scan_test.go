package scan

import (
	"testing"

	"github.com/balaji87-z/mad-act/internal/github"
)

// On github.com the address to fetch from is built from the project's
// name. An answer from the API cannot point the fetch, and with it the
// token, at another server.
func TestWhereTheTokenGoes(t *testing.T) {
	repo := github.Repo{FullName: "acme/app", CloneURL: "https://evil.example/acme/app.git"}

	r := &repoScan{scanner: &scanner{opts: Options{Client: github.New("", "token")}}, repo: repo}
	if got := r.source(); got != "https://github.com/acme/app.git" {
		t.Errorf("source = %q", got)
	}
	if !r.tokenBelongsAt("github.com") || r.tokenBelongsAt("evil.example") || r.tokenBelongsAt("api.github.com.evil.example") {
		t.Error("on github.com the token belongs at github.com only")
	}

	// A GitHub Enterprise Server hands out its own addresses, and the
	// token is for that server only.
	r.opts.Client = github.New("https://github.example.com/api/v3", "token")
	if got := r.source(); got != repo.CloneURL {
		t.Errorf("source = %q", got)
	}
	if !r.tokenBelongsAt("github.example.com") || r.tokenBelongsAt("evil.example") || r.tokenBelongsAt("github.com") {
		t.Error("the token belongs at the server the API is on, and nowhere else")
	}
}

func TestFolderNames(t *testing.T) {
	for name, want := range map[string]string{
		"checkout-api": "checkout-api", ".github": ".github", "..": "_", ".": "_", "": "_",
		"a/b": "a_b", `a\b`: "a_b", "127.0.0.1:8080": "127.0.0.1_8080",
	} {
		if got := safe(name); got != want {
			t.Errorf("safe(%q) = %q, want %q", name, got, want)
		}
	}
}

// The address to fetch from comes from an answer of the API. One that git
// would read as an option, or as a command to run, is refused.
func TestAddressesGitMayBeHanded(t *testing.T) {
	for address, want := range map[string]bool{
		"https://github.example.com/acme/app.git": true,
		"/srv/git/app":                        true,
		"--upload-pack=touch /tmp/x":          false,
		"--upload-pack=x://y":                 false,
		"ext::sh -c 'touch /tmp/x'":           false,
		"-oProxyCommand=x":                    false,
		"git@github.example.com:acme/app.git": false,
		"relative/path":                       false,
		"":                                    false,
	} {
		if got := fetchable(address); got != want {
			t.Errorf("fetchable(%q) = %v, want %v", address, got, want)
		}
	}
}
