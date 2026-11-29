package report

import (
	"strings"
	"testing"

	"github.com/balaji87-z/mad-act/internal/secrets"
)

func TestStoreCommand(t *testing.T) {
	for _, c := range []struct {
		name, repo, where, want string
	}{
		{"NPM_TOKEN", "acme/api", "repository", "gh secret set NPM_TOKEN --repo acme/api"},
		{"NPM_TOKEN", "acme/api", "environment production", "gh secret set NPM_TOKEN --repo acme/api --env production"},
		{"NPM_TOKEN", "acme/api", "environment live site", `gh secret set NPM_TOKEN --repo acme/api --env "live site"`},
		// The command for an organisation secret would also change which
		// projects may use it, so none is given.
		{"NPM_TOKEN", "acme/api", "organisation", ""},
		{"NPM_TOKEN", "", "repository", "gh secret set NPM_TOKEN"},
		{everySecret, "acme/api", "", ""},
	} {
		if got := storeCommand(c.name, c.repo, &Store{Where: c.where}); got != c.want {
			t.Errorf("storeCommand(%q, %q, %q) = %q, want %q", c.name, c.repo, c.where, got, c.want)
		}
	}
	if got := storeCommand("NPM_TOKEN", "acme/api", nil); got != "gh secret set NPM_TOKEN --repo acme/api" {
		t.Errorf("without a record of where the secret is stored: %q", got)
	}
}

// Secrets that share a guide are listed under it together, and a project's
// task holds only the guides for its own secrets.
func TestGuidesAreGroupedAndKeptToTheProject(t *testing.T) {
	secret := func(name string, projects ...string) Secret {
		guide := secrets.GuideFor(name)
		return Secret{Name: name, Kind: secrets.Classify(name), Projects: projects, Guide: &guide}
	}
	list := []Secret{
		secret("AWS_ACCESS_KEY_ID", "api", "site (possible)"),
		secret("NPM_TOKEN", "api"),
		secret("AWS_SECRET_ACCESS_KEY", "api"),
		{Name: "VAULT_TOKEN", Projects: []string{"api"}, Shielded: true},
	}
	all := guidesFor([][]Secret{list, list}, "")
	if len(all) != 2 || all[0].ID != "aws" || strings.Join(all[0].Names, " ") != "AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY" ||
		all[1].ID != "npm" || len(all[1].Names) != 1 {
		t.Errorf("guides of the whole list: %+v", all)
	}
	site := guidesFor([][]Secret{list}, "site")
	if len(site) != 1 || site[0].ID != "aws" || strings.Join(site[0].Names, " ") != "AWS_ACCESS_KEY_ID" {
		t.Errorf("guides of site: %+v", site)
	}
}

func TestHowToWithNoNameToLookUp(t *testing.T) {
	got := howTo([]Secret{{Name: everySecret}}, false)
	if strings.Contains(got, `"mad-act guide"`) || !strings.Contains(got, `"mad-act guide NAME ..."`) {
		t.Errorf("for a job that is handed every secret: %s", got)
	}
	if got := howTo([]Secret{{Name: "NPM_TOKEN"}}, false); !strings.Contains(got, `How to replace it: "mad-act guide NPM_TOKEN" prints the steps`) {
		t.Errorf("for one secret: %s", got)
	}
}
