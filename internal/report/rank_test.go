package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/balaji87-z/mad-act/internal/check"
	"github.com/balaji87-z/mad-act/internal/scan"
)

// usage is one project in which the jobs given would install each of the
// packages named. A name that ends in "!" is asked for by name, and one
// that ends in "+" would be installed at the next build.
func usage(project string, jobs []check.DrillJob, packages ...string) check.Usage {
	u := check.Usage{Project: project}
	var reach *check.Reach
	if len(jobs) > 0 {
		reach = &check.Reach{Jobs: jobs}
		u.Reaches = []*check.Reach{reach}
	}
	for _, name := range packages {
		use := check.Use{State: check.UsesIt, Reach: reach}
		if reach != nil {
			use.State = check.Exposed
		}
		for strings.HasSuffix(name, "!") || strings.HasSuffix(name, "+") {
			use.Direct = use.Direct || strings.HasSuffix(name, "!")
			use.AtNextBuild = use.AtNextBuild || strings.HasSuffix(name, "+")
			name = name[:len(name)-1]
		}
		use.Package = name
		u.Uses = append(u.Uses, use)
	}
	return u
}

func jobs(list ...check.DrillJob) []check.DrillJob { return list }

func rankingText(rk Ranking, top int, all bool) string {
	var out bytes.Buffer
	RankingText(&out, rk, top, all)
	return out.String()
}

func placesOf(rk Ranking) string {
	var places []string
	for _, place := range rk.Places {
		var names []string
		for _, pkg := range place.Packages {
			names = append(names, pkg.Name)
		}
		places = append(places, strings.Join(names, "+"))
	}
	return strings.Join(places, " ")
}

var rankedAt = *moment("2026-01-16T12:00:00Z")

// The packages whose jobs hold the most powerful secrets come first: more
// of the most powerful kind, then more of each kind below it, then more
// projects, then more build jobs, then the ones that arrive at once.
func TestRankingPutsThePackagesThatWouldExposeTheMostFirst(t *testing.T) {
	rk := NewRanking(rankedAt, []check.Usage{
		usage("shop", jobs(drillJob("deploy", false, "AWS_SECRET_ACCESS_KEY", "NPM_TOKEN")), "two-powerful"),
		usage("billing", jobs(drillJob("deploy", false, "AWS_SECRET_ACCESS_KEY", "STRIPE_API_KEY", "DATABASE_URL")), "one-powerful-two-data"),
		usage("site", jobs(drillJob("deploy", false, "VERCEL_TOKEN", "SLACK_WEBHOOK", "DISCORD_HOOK", "SENTRY_DSN")), "one-powerful-three-small"),
		usage("chat-a", jobs(drillJob("build", false, "SLACK_WEBHOOK")), "chatty", "chatty-once"),
		usage("chat-b", jobs(drillJob("build", false, "SLACK_WEBHOOK")), "chatty"),
		usage("lib-a", jobs(drillJob("test", false), drillJob("lint", false), drillJob("e2e", false)), "no-secrets-three-jobs"),
		usage("lib-b", jobs(drillJob("test", false)), "no-secrets-two-projects", "no-secrets-soon+", "no-secrets"),
		usage("lib-c", jobs(drillJob("test", false)), "no-secrets-two-projects"),
		usage("docs", nil, "never-built"),
	})
	want := "two-powerful one-powerful-two-data one-powerful-three-small chatty chatty-once " +
		"no-secrets-two-projects no-secrets-three-jobs no-secrets-soon no-secrets"
	if got := placesOf(rk); got != want {
		t.Errorf("order = %s\n want  %s", got, want)
	}
	for i, place := range rk.Places {
		if place.Place != i+1 {
			t.Errorf("place %d is numbered %d", i+1, place.Place)
		}
	}
	if rk.Named != 10 || rk.Installed != 9 || rk.WithSecrets != 5 || len(rk.NotInstalled) != 1 || rk.NotInstalled[0] != "never-built" {
		t.Errorf("named %d, installed %d, with secrets %d, not installed %v", rk.Named, rk.Installed, rk.WithSecrets, rk.NotInstalled)
	}

	// A package in two projects holds the secrets and jobs of both, and a
	// name both use is one secret with two holders.
	chatty := rk.Places[3]
	if len(chatty.Projects) != 2 || chatty.Jobs != 2 || len(chatty.Secrets) != 1 || len(chatty.Secrets[0].Holders) != 2 {
		t.Errorf("chatty = %+v", chatty)
	}

	text := rankingText(rk, 0, false)
	for _, want := range []string{
		"The files name 10 npm packages. A build job would install 9 of them, and 5 of those in a job\n    that holds a secret.",
		"  1.  two-powerful\n      1 project, 1 build job, 2 secrets in reach\n      Projects: shop\n      Secrets: AWS_SECRET_ACCESS_KEY (cloud account), NPM_TOKEN (publishes packages or images)\n",
		"  6.  no-secrets-two-projects\n      2 projects, 2 build jobs, no secret named in those jobs\n      Projects: lib-b, lib-c\n      A release that came out today would wait",
		"  7.  no-secrets-three-jobs\n      1 project, 3 build jobs, no secret named in those jobs\n      Projects: lib-a (3 jobs)\n",
		"  8.  no-secrets-soon\n      1 project, 1 build job, no secret named in those jobs\n      Projects: lib-b\n      A release that came out today would be installed at the next build of that project.\n",
		"Not in the ranking: 1 package that the files name where the tool found no build job that\n  installs it: never-built.",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the report lacks %q", want)
		}
	}
	// With every package in a place of its own, nothing is said of sharing.
	if strings.Contains(text, "share a place") || strings.Contains(text, "not shown") {
		t.Error("the report speaks of shared places or of places not shown")
	}
	if t.Failed() {
		t.Log(text)
	}
}

// Packages that the same jobs of the same projects would install cannot be
// told apart, and share a place. The ones somebody asked for come first.
func TestRankingPutsPackagesThatExposeTheSameInOnePlace(t *testing.T) {
	deploy := jobs(drillJob("deploy", false, "AWS_SECRET_ACCESS_KEY"))
	rk := NewRanking(rankedAt, []check.Usage{
		usage("shop", deploy, "debug", "ms", "express!", "chalk", "semver", "lodash!", "yargs", "glob", "only-here-soon+"),
		usage("billing", deploy, "debug", "ms", "express", "chalk", "semver", "lodash", "yargs", "glob"),
	})
	if got := placesOf(rk); got != "express+lodash+chalk+debug+glob+ms+semver+yargs only-here-soon" {
		t.Errorf("places = %s", got)
	}
	if rk.Installed != 9 || len(rk.Places) != 2 {
		t.Errorf("%d packages in %d places", rk.Installed, len(rk.Places))
	}
	first := rk.Places[0]
	if !first.Packages[0].Direct || !first.Packages[1].Direct || first.Packages[2].Direct {
		t.Errorf("packages = %+v", first.Packages)
	}

	rk.Folders = []string{"."}
	text := rankingText(rk, 0, false)
	for _, want := range []string{
		"share a place, so the 9\n    packages take 2 places.",
		"  1.  express, lodash, chalk, debug, glob, ms and 2 more\n      8 packages, each: 2 projects, 2 build jobs, 1 secret in reach\n      Projects: billing, shop\n",
		"In full: mad-act drill --folder . express\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the report lacks %q:\n%s", want, text)
		}
	}
	if all := rankingText(rk, 0, true); !strings.Contains(all, "  1.  express, lodash, chalk, debug, glob, ms, semver, yargs\n") {
		t.Errorf("with all, the names are cut short:\n%s", all)
	}

	// Only the first places are printed when asked, and the rest counted.
	short := rankingText(rk, 1, false)
	if strings.Contains(short, "only-here-soon") || !strings.Contains(short, "1 more place is not shown; --top 0 shows every place, and --json holds them all.") {
		t.Errorf("top 1:\n%s", short)
	}
}

// The same package with the same jobs is a place of its own when a new
// release of it would arrive sooner.
func TestRankingKeepsApartWhatArrivesSooner(t *testing.T) {
	build := jobs(drillJob("build", false, "NPM_TOKEN"))
	rk := NewRanking(rankedAt, []check.Usage{usage("app", build, "locked", "loose+", "also-locked")})
	if got := placesOf(rk); got != "loose also-locked+locked" {
		t.Errorf("places = %s", got)
	}
}

// pnpm runs the install scripts only of the packages a project allows, so
// the same job has them on for one package and off for another. The
// ranking counts such a job like any other, and both packages share a place.
func TestRankingDoesNotGoByInstallScripts(t *testing.T) {
	u := usage("app", jobs(drillJob("build", true, "NPM_TOKEN")), "held-back", "also-held-back")
	allowed := &check.Reach{Jobs: jobs(drillJob("build", false, "NPM_TOKEN"))}
	u.Reaches = append(u.Reaches, allowed)
	u.Uses = append(u.Uses, check.Use{Package: "allowed", State: check.Exposed, Reach: allowed})
	rk := NewRanking(rankedAt, []check.Usage{u})
	if got := placesOf(rk); got != "allowed+also-held-back+held-back" {
		t.Errorf("places = %s", got)
	}
	var out bytes.Buffer
	if err := RankingJSON(&out, rk); err != nil || strings.Contains(out.String(), "install_scripts_off") {
		t.Errorf("the ranking speaks of install scripts: %v\n%s", err, out.String())
	}
}

// A job that is handed every secret holds the ones GitHub names, where it
// was asked. Where it was not, the job counts ahead of every named secret.
func TestRankingOfJobsThatAreHandedEverySecret(t *testing.T) {
	handed := drillJob("release", false)
	handed.AllSecrets = true
	named := usage("named", jobs(drillJob("deploy", false, "AWS_SECRET_ACCESS_KEY", "NPM_TOKEN", "GH_PAT")), "three-powerful")

	unread := usage("unread", jobs(handed), "handed-all")
	unread.Reaches[0].StoredUnread = "no token was given"
	rk := NewRanking(rankedAt, []check.Usage{named, unread})
	if got := placesOf(rk); got != "handed-all three-powerful" {
		t.Errorf("places = %s", got)
	}
	if s := rk.Places[0].Secrets; len(s) != 1 || s[0].Name != everySecret {
		t.Errorf("secrets = %+v", s)
	}
	rk.Scan = &scan.Summary{Targets: []string{"acme"}, SecretsUnread: []scan.Failure{{Project: "acme/unread", Reason: "no token was given"}}}
	text := rankingText(rk, 0, false)
	for _, want := range []string{
		"Secrets: every secret the repository can use (handed to the job in full)",
		"- Where the secrets of acme/unread are stored, and which secrets a job that is handed all of\n    them gets: no token was given. Such a job counts as holding one secret, ahead of every named\n    one.",
		"In full: mad-act drill handed-all acme\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the report lacks %q:\n%s", want, text)
		}
	}

	read := usage("read", jobs(handed), "handed-all")
	read.Reaches[0].StoredRead = true
	read.Reaches[0].Stored = []check.Stored{{Name: "SLACK_WEBHOOK", Where: "organisation"}, {Name: "DEPLOY_KEY", Where: "repository"}}
	rk = NewRanking(rankedAt, []check.Usage{named, read})
	if got := placesOf(rk); got != "three-powerful handed-all" {
		t.Errorf("places = %s", got)
	}
	if s := rk.Places[1].Secrets; len(s) != 2 || s[0].Name != "DEPLOY_KEY" || s[1].Holders[0].Where != "organisation" {
		t.Errorf("secrets = %+v", s)
	}
}

func TestRankingSaysWhereTheFilesDoNotNameEveryPackage(t *testing.T) {
	open := usage("no-lockfile", jobs(drillJob("build", false, "NPM_TOKEN")), "left-pad!+")
	open.Open = []string{"package.json has no lockfile, so the versions of packages that its packages bring in are not recorded"}
	fetches := usage("fetches", nil)
	fetches.Notes = []string{`1 build command fetches packages outside the lockfile; the tool did not follow what they bring in: "npx $TOOL"`}
	rk := NewRanking(rankedAt, []check.Usage{open, fetches, usage("fine", nil)})
	if len(rk.Unrecorded) != 2 || rk.Unrecorded[0].Project != "no-lockfile" || rk.Read != 3 {
		t.Fatalf("unrecorded = %+v", rk.Unrecorded)
	}
	text := rankingText(rk, 10, false)
	for _, want := range []string{
		"The files name 1 npm package. A build job would install it, in a job that holds a secret.",
		"May be counted too low: the files of 2 projects do not name every package a build installs",
		"  no-lockfile\n    package.json has no lockfile, so the versions",
		"  fetches\n    1 build command fetches packages outside the lockfile;",
		"- Packages that no file names.",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the report lacks %q:\n%s", want, text)
		}
	}
}

func TestRankingOfNothing(t *testing.T) {
	text := rankingText(NewRanking(rankedAt, []check.Usage{usage("python-service", nil)}), 10, false)
	if !strings.Contains(text, "Read 1 project from files on disk") || !strings.Contains(text, "The files of those projects name no npm package.") ||
		strings.Contains(text, "----") || strings.Contains(text, "- Packages that no file names.") {
		t.Errorf("no packages:\n%s", text)
	}
	text = rankingText(NewRanking(rankedAt, []check.Usage{usage("library", nil, "left-pad", "ms")}), 10, false)
	if !strings.Contains(text, "The files name 2 npm packages, and the tool found no build job that would install any of them.\n\n") ||
		!strings.Contains(text, "Not in the ranking: 2 packages that the files name where the tool found no build job that\n  installs them: left-pad, ms.") {
		t.Errorf("no build job:\n%s", text)
	}
}

// The ranking is an exercise, and says so before anything else. Nothing in
// it reads as if a package were poisoned or a project hit.
func TestRankingReadsAsAnExercise(t *testing.T) {
	rk := NewRanking(rankedAt, []check.Usage{usage("shop", jobs(drillJob("deploy", true, "AWS_SECRET_ACCESS_KEY")), "left-pad!+", "ms")})
	text := rankingText(rk, 0, true)
	lines := strings.Split(text, "\n")
	if lines[0] != "Fire drill: which packages would expose the most if one were poisoned today?" ||
		!strings.Contains(lines[1], "This is an exercise. It is not about a real attack") {
		t.Errorf("the report starts:\n%s\n%s", lines[0], lines[1])
	}
	// What follows the heading, which says what the ranking is not.
	_, body, _ := strings.Cut(text, "\n\n")
	for _, word := range []string{"was installed", "malicious", "would have", "was hit", "is exposed", "is poisoned", "CONFIRMED", "LISTED"} {
		if strings.Contains(body, word) {
			t.Errorf("the ranking says %q:\n%s", word, text)
		}
	}
}

func TestRankingJSON(t *testing.T) {
	rk := NewRanking(rankedAt, []check.Usage{
		usage("shop", jobs(drillJob("deploy", false, "AWS_SECRET_ACCESS_KEY")), "left-pad!+", "ms"),
		usage("docs", nil, "markdown-thing"),
	})
	rk.Folders = []string{"checkouts"}
	var out bytes.Buffer
	if err := RankingJSON(&out, rk); err != nil {
		t.Fatal(err)
	}
	var got struct {
		AsOf    string   `json:"as_of"`
		Folders []string `json:"folders"`
		Read    int      `json:"projects_read"`
		Named   int      `json:"packages_named"`
		Ranking []struct {
			Place    int `json:"place"`
			Packages []struct {
				Name   string `json:"name"`
				Direct bool   `json:"asked_for_by_name"`
			} `json:"packages"`
			Projects []struct {
				Project string `json:"project"`
				Jobs    int    `json:"build_jobs"`
				Soon    bool   `json:"takes_a_new_release_at_the_next_build"`
			} `json:"projects"`
			Jobs    int `json:"build_jobs"`
			Secrets []struct {
				Name string `json:"name"`
				Kind string `json:"kind"`
				Rank int    `json:"rank"`
			} `json:"secrets_in_reach"`
		} `json:"ranking"`
		NotInstalled []string `json:"named_where_no_build_job_installs_them"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out.String())
	}
	if got.AsOf != "2026-01-16T12:00:00Z" || got.Read != 2 || got.Named != 3 || len(got.Ranking) != 2 || got.Folders[0] != "checkouts" ||
		len(got.NotInstalled) != 1 {
		t.Fatalf("ranking = %+v", got)
	}
	first := got.Ranking[0]
	if first.Place != 1 || first.Packages[0].Name != "left-pad" || !first.Packages[0].Direct || !first.Projects[0].Soon ||
		first.Jobs != 1 || first.Secrets[0].Name != "AWS_SECRET_ACCESS_KEY" || first.Secrets[0].Kind != "cloud account" || first.Secrets[0].Rank != 1 {
		t.Errorf("first place = %+v", first)
	}
	// An empty ranking is a list, and not null.
	out.Reset()
	if err := RankingJSON(&out, NewRanking(rankedAt, nil)); err != nil || !strings.Contains(out.String(), `"ranking": []`) {
		t.Errorf("empty ranking: %v\n%s", err, out.String())
	}
}
