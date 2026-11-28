package secrets

import "testing"

func TestClassify(t *testing.T) {
	for name, want := range map[string]string{
		"AWS_DEPLOY_KEY":          "cloud account",
		"AWS_SECRET_ACCESS_KEY":   "cloud account",
		"KUBECONFIG":              "cloud account",
		"TF_API_TOKEN":            "cloud account",
		"VAULT_TOKEN":             "secret store",
		"NPM_TOKEN":               "publishes packages or images",
		"NODE_AUTH_TOKEN":         "publishes packages or images",
		"DOCKERHUB_PASSWORD":      "publishes packages or images",
		"REGISTRY_PASSWORD":       "publishes packages or images",
		"INFRA_RELEASE_TOKEN":     "publishes packages or images",
		"GH_PAT":                  "can change code",
		"PUSH_KEY":                "can change code",
		"SIGNING_KEY":             "signs releases",
		"GPG_PRIVATE_KEY":         "signs releases",
		"SSH_PRIVATE_KEY":         "server or deploy access",
		"STRIPE_API_KEY":          "payments",
		"STRIPE_WEBHOOK_SECRET":   "payments",
		"DATABASE_URL":            "database",
		"WAREHOUSE_PASSWORD":      "database",
		"db-password":             "database",
		"SENTRY_AUTH_TOKEN":       "monitoring or testing service",
		"SLACK_WEBHOOK":           "chat or notification",
		"DISCORD_WEBHOOK_URL":     "chat or notification",
		"ACME_INTERNAL_THING":     "not recognised",
		"DBT_CLOUD_TOKEN":         "not recognised", // DB must be a whole part
		"PATH_TO_CONFIG":          "not recognised", // PAT must be a whole part
		"HIGH_SCORE":              "not recognised", // GH must be a whole part
		"TEAM_SIZE":               "not recognised",
		"SOMETHING_NODE_AUTH_KEY": "publishes packages or images",
	} {
		if got := Classify(name).Label; got != want {
			t.Errorf("Classify(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestPowerfulSecretsComeFirst(t *testing.T) {
	order := []string{"AWS_DEPLOY_KEY", "STRIPE_API_KEY", "ACME_INTERNAL_THING", "SENTRY_AUTH_TOKEN", "SLACK_WEBHOOK"}
	for i := 1; i < len(order); i++ {
		if Classify(order[i-1]).Rank >= Classify(order[i]).Rank {
			t.Errorf("%s should rank before %s", order[i-1], order[i])
		}
	}
}
