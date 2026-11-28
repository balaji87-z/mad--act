package manifest

import "testing"

func TestAllows(t *testing.T) {
	tests := []struct {
		spec, version string
		want          Answer
	}{
		{"^6.0.0", "6.0.0", Yes},
		{"^5.0.0", "6.0.0", No},
		{"^4.5.0", "6.0.0", No},
		{"~6.0.0", "6.0.0", Yes},
		{"~5.9.0", "6.0.0", No},
		{"6.0.0", "6.0.0", Yes},
		{"=6.0.0", "6.0.0", Yes},
		{"v6.0.0", "6.0.0", Yes},
		{"6.0.1", "6.0.0", No},
		{"6", "6.0.0", Yes},
		{"6.x", "6.0.0", Yes},
		{"6.0.x", "6.0.0", Yes},
		{"5.x", "6.0.0", No},
		{"*", "6.0.0", Yes},
		{"", "6.0.0", Yes},
		{"latest", "6.0.0", Yes},
		{">=5", "6.0.0", Yes},
		{">=5.0.0 <6.0.0", "6.0.0", No},
		{">=5.0.0 <7.0.0", "6.0.0", Yes},
		{">= 5.0.0 < 7.0.0", "6.0.0", Yes},
		{">=5.0.0 <6.1.0 >5.5.0", "6.0.0", Yes},
		{"^4.0.0 || ^6.0.0", "6.0.0", Yes},
		{"^4.0.0 || ^5.0.0", "6.0.0", No},
		{"5.0.0 - 6.5.0", "6.0.0", Yes},
		{"4.0.0 - 5.9.9", "6.0.0", No},
		{"^0.7.20", "0.7.29", Yes},
		{"^0.7.20", "0.8.0", No},
		{"^1.14.0", "1.14.1", Yes},
		{"~1.13.0", "1.14.1", No},
		{"next", "6.0.0", Maybe},
		{"catalog:", "6.0.0", Maybe},
		{"workspace:*", "6.0.0", No},
		{"file:../keyv", "6.0.0", No},
		{"git+https://github.com/jaredwray/keyv.git", "6.0.0", No},
		{"github:jaredwray/keyv", "6.0.0", No},
		{"jaredwray/keyv", "6.0.0", No},
		{"https://example.com/keyv.tgz", "6.0.0", No},
	}
	for _, tt := range tests {
		if got := Allows(tt.spec, tt.version); got != tt.want {
			t.Errorf("Allows(%q, %q) = %v, want %v", tt.spec, tt.version, got, tt.want)
		}
	}
}

func TestParse(t *testing.T) {
	m, err := Parse([]byte(`{
		"name": "shop",
		"dependencies": {"keyv": "^6.0.0", "kv": "npm:keyv@^4.5.0", "@x/y": "npm:@cacheable/net@2.1.1"},
		"devDependencies": {"eslint": "^9.0.0", "broken": 3},
		"scripts": {"build": "tsc"}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if m.Name != "shop" {
		t.Errorf("name = %q", m.Name)
	}
	if len(m.Rules) != 4 {
		t.Fatalf("got %d rules, want 4: %+v", len(m.Rules), m.Rules)
	}
	keyv := m.RulesFor("keyv")
	if len(keyv) != 2 || keyv[0].Spec != "^6.0.0" || keyv[1].Name != "kv" || keyv[1].Spec != "^4.5.0" {
		t.Errorf("rules for keyv = %+v", keyv)
	}
	net := m.RulesFor("@cacheable/net")
	if len(net) != 1 || net[0].Name != "@x/y" || net[0].Spec != "2.1.1" {
		t.Errorf("rules for @cacheable/net = %+v", net)
	}
}

func TestParseRejectsBrokenJSON(t *testing.T) {
	if _, err := Parse([]byte(`{"name": `)); err == nil {
		t.Error("want an error for broken JSON")
	}
}
