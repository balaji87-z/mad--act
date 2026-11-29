package secrets

import (
	"strings"
	"testing"
)

func TestGuideFor(t *testing.T) {
	for name, want := range map[string]string{
		"AWS_DEPLOY_KEY":        "aws",
		"AWS_SECRET_ACCESS_KEY": "aws",
		"GCP_SA_KEY":            "google-cloud",
		"GOOGLE_CREDENTIALS":    "google-cloud",
		"AZURE_CLIENT_SECRET":   "azure",
		"ARM_CLIENT_SECRET":     "azure",
		"CLOUDFLARE_API_TOKEN":  "cloudflare",
		"VERCEL_TOKEN":          "cloud",
		"KUBECONFIG":            "cloud",
		"VAULT_TOKEN":           "vault",
		"DOPPLER_TOKEN":         "secret-store",
		"NPM_TOKEN":             "npm",
		"NODE_AUTH_TOKEN":       "npm",
		"PYPI_API_TOKEN":        "pypi",
		"DOCKERHUB_PASSWORD":    "docker-hub",
		"GHCR_TOKEN":            "github",
		"GH_RELEASE_TOKEN":      "github",
		"INFRA_RELEASE_TOKEN":   "publishing",
		"CARGO_REGISTRY_TOKEN":  "publishing",
		"GH_PAT":                "github",
		"GITHUB_APP_KEY":        "github",
		"GITLAB_TOKEN":          "code",
		"PUSH_KEY":              "code",
		"SIGNING_KEY":           "signing",
		"SSH_PRIVATE_KEY":       "ssh",
		"STRIPE_API_KEY":        "stripe",
		"STRIPE_WEBHOOK_SECRET": "stripe",
		"PAYPAL_SECRET":         "payments",
		"SLACK_WEBHOOK":         "slack",
		"DISCORD_WEBHOOK_URL":   "chat",
		"DATABASE_URL":          "database",
		"SENTRY_AUTH_TOKEN":     "service",
		"ACME_INTERNAL_THING":   "unrecognised",
	} {
		if got := GuideFor(name).ID; got != want {
			t.Errorf("GuideFor(%q) = %q, want %q", name, got, want)
		}
	}
}

// Whatever Classify calls a secret, there is a guide for it.
func TestEveryKindHasAGuide(t *testing.T) {
	general := map[string]bool{}
	for _, e := range guides {
		if general[e.kind] {
			t.Errorf("guide %q comes after the general guide for %q, so it is never used", e.guide.ID, e.kind)
		}
		if e.words == nil {
			general[e.kind] = true
		}
	}
	kinds := []string{Unrecognised.Label}
	for _, rule := range rules {
		kinds = append(kinds, rule.kind.Label)
	}
	known := map[string]bool{}
	for _, kind := range kinds {
		known[kind] = true
	}
	for _, e := range guides {
		if !known[e.kind] {
			t.Errorf("guide %q is for %q, which is not a kind of secret", e.guide.ID, e.kind)
		}
	}
	for _, kind := range kinds {
		if !general[kind] {
			t.Errorf("no general guide for %q", kind)
		}
	}
}

func TestEveryGuideIsComplete(t *testing.T) {
	ids := map[string]bool{}
	for _, g := range Guides() {
		if ids[g.ID] {
			t.Errorf("two guides are called %q", g.ID)
		}
		ids[g.ID] = true
		for field, text := range map[string]string{"id": g.ID, "what": g.What, "cancel": g.Cancel, "new": g.New, "look": g.Look} {
			if strings.TrimSpace(text) == "" {
				t.Errorf("guide %q has no %s", g.ID, field)
			}
		}
		for field, text := range map[string]string{"cancel": g.Cancel, "new": g.New, "look": g.Look, "better": g.Better} {
			if text != "" && !strings.HasSuffix(text, ".") {
				t.Errorf("guide %q: %s does not end in a full stop", g.ID, field)
			}
			if strings.Count(text, "`")%2 != 0 {
				t.Errorf("guide %q: %s has an unclosed command", g.ID, field)
			}
		}
		if g.Source != "" && !strings.HasPrefix(g.Source, "https://") {
			t.Errorf("guide %q: source %q is not an https address", g.ID, g.Source)
		}
	}
	if len(ids) < 20 {
		t.Errorf("only %d guides", len(ids))
	}
}
