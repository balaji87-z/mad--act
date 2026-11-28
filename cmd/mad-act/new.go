package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/Masterminds/semver/v3"

	"github.com/balaji87-z/mad-act/internal/draft"
	"github.com/balaji87-z/mad-act/internal/incident"
	"github.com/balaji87-z/mad-act/internal/osv"
	"github.com/balaji87-z/mad-act/internal/registry"
)

const newUsage = `mad-act new starts an incident file from the public record.

Usage:
  mad-act new [options] what ...

Each "what" is one of:
  package@1.2.3,1.2.4    an npm package and its poisoned versions
  package                an npm package: every version that a public record
                         calls malicious
  owner/repo@commit      a hijacked build step and the bad commit (all 40
                         characters); a label such as owner/repo@v2 names a
                         label that was moved; several are joined by commas
  MAL-2026-2307          a record of the OSV database, by its ID (MAL-... or
                         GHSA-...)

It asks two public services and types nothing in by guesswork:

  - OSV, for the records that call these versions malicious. From them it
    takes the other versions and packages of the same attack, the links
    and, where a record has them, the web addresses the malware contacts.
  - The npm registry, for the time each version was published, which is the
    start of its time window. It also says whether each version was ever
    published (a mistyped version is caught here), whether it can still be
    installed today, and what it runs or pulls in that the version before
    it did not.

What no record holds is left out, and the comment at the top of the file
lists it: what the malware goes after, how it starts, when the versions
were removed, and the traces it leaves. Fill those in from a public report.
Until then the file is valid, and the tool reads every gap the careful way.

The file is printed, or written with --out. Then:

  mad-act validate my-incident.yaml
  mad-act check --incident my-incident.yaml ~/code
  mad-act scan --incident my-incident.yaml acme

Options:
  --out file         write the file here; an existing file is not replaced
  --source url       a public report (may be repeated); needed when no OSV
                     record exists yet, because every incident file must
                     name a public source
  --id text          the file's ID (default: year, month and first name,
                     such as 2026-03-axios)
  --title text       its title
  --target what      build-secrets or browser (default: unknown)
  --starts-from how  install-script, package-code or both, for every package
  --osv-url url, --registry-url url
                     ask a mirror instead of api.osv.dev and
                     registry.npmjs.org

The names typed on the command line are sent to OSV, and those and the
names of the other packages in the records to the npm registry. Nothing
about your own projects is sent. Exit status: 0 when the file was started,
2 when it was not.
`

// newTimeout bounds one run.
const newTimeout = 5 * time.Minute

// today is the day a new incident file is dated. The tests fix it.
var today = func() time.Time { return time.Now().UTC() }

var (
	actionName = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(/[A-Za-z0-9_./-]+)?$`)
	fullCommit = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
	someCommit = regexp.MustCompile(`^[0-9a-fA-F]{7,39}$`)
)

func runNew(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("new", stderr)
	fs.Usage = func() { fmt.Fprint(stderr, newUsage) }
	var sources paths
	fs.Var(&sources, "source", "")
	out := fs.String("out", "", "")
	id := fs.String("id", "", "")
	title := fs.String("title", "", "")
	target := fs.String("target", "", "")
	startsFrom := fs.String("starts-from", "", "")
	osvURL := fs.String("osv-url", "", "")
	registryURL := fs.String("registry-url", "", "")
	what, err := parse(fs, args)
	if err != nil {
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintln(stderr, "mad-act:", err)
		return 2
	}
	if len(what) == 0 {
		fmt.Fprint(stderr, newUsage)
		return 2
	}

	ask := draft.Asked{ID: *id, Title: *title, Target: *target, StartsFrom: *startsFrom, Sources: sources, Today: today()}
	for _, w := range what {
		if err := addWhat(&ask, w); err != nil {
			return fail(err)
		}
	}
	switch ask.Target {
	case "", incident.TargetBuildSecrets, incident.TargetBrowser, incident.TargetUnknown:
	default:
		return fail(fmt.Errorf("--target %q must be %s or %s", ask.Target, incident.TargetBuildSecrets, incident.TargetBrowser))
	}
	switch ask.StartsFrom {
	case "", incident.StartsFromInstallScript, incident.StartsFromPackageCode, incident.StartsFromBoth:
	default:
		return fail(fmt.Errorf("--starts-from %q must be %s, %s or %s", ask.StartsFrom,
			incident.StartsFromInstallScript, incident.StartsFromPackageCode, incident.StartsFromBoth))
	}
	for _, source := range ask.Sources {
		if !strings.HasPrefix(source, "https://") {
			return fail(fmt.Errorf("--source %q must be an https link", source))
		}
	}
	if *out != "" {
		if _, err := os.Stat(*out); err == nil {
			return fail(fmt.Errorf("%s is already there, and is not replaced. Give another name with --out", *out))
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), newTimeout)
	defer cancel()
	client := osv.New(*osvURL)
	client.RetryWait = osvRetryWait
	started, err := draft.Start(ctx, ask, draft.Sources{OSV: client, Registry: registry.New(*registryURL)})
	if err != nil {
		return fail(err)
	}
	data, err := started.YAML()
	if err != nil {
		return fail(err)
	}

	if *out == "" {
		if _, err := stdout.Write(data); err != nil {
			return fail(err)
		}
	} else {
		// O_EXCL: a file that appeared since the check above is not replaced either.
		f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			return fail(err)
		}
		_, err = f.Write(data)
		if closeErr := f.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			return fail(err)
		}
	}

	for _, note := range started.Notes {
		fmt.Fprintln(stderr, "note:", note)
	}
	if *out != "" {
		fmt.Fprintf(stderr, "Wrote %s (%s). Read it against a public report, then: mad-act validate %s\n", *out, started.Incident.ID, *out)
	}
	return 0
}

// addWhat reads one argument: a record ID, a build step or a package.
func addWhat(ask *draft.Asked, what string) error {
	switch {
	case draft.IsRecordID(what):
		ask.Records = append(ask.Records, what)
		return nil
	case strings.HasPrefix(what, "CVE-"):
		return fmt.Errorf("%s: OSV files attacks under MAL- and GHSA- IDs. Give one of those, or the package and its versions", what)
	}

	name, after, _ := strings.Cut(what, "@")
	if strings.HasPrefix(what, "@") {
		// A scoped package: @scope/name, with the versions after a second @.
		name, after, _ = strings.Cut(what[1:], "@")
		name = "@" + name
	}
	var parts []string
	for _, part := range strings.Split(after, ",") {
		if part = strings.TrimSpace(part); part != "" {
			parts = append(parts, part)
		}
	}

	if !strings.HasPrefix(name, "@") && strings.Contains(name, "/") {
		if !actionName.MatchString(name) {
			return fmt.Errorf("%s: a build step is named owner/repo", what)
		}
		action := draft.Action{Name: name}
		for _, part := range parts {
			switch {
			case fullCommit.MatchString(part):
				action.Commits = append(action.Commits, strings.ToLower(part))
			case someCommit.MatchString(part):
				return fmt.Errorf("%s: %q looks like a shortened commit ID. Give all 40 characters", what, part)
			default:
				action.Tags = append(action.Tags, part)
			}
		}
		ask.Actions = append(ask.Actions, action)
		return nil
	}

	if !packageName.MatchString(name) {
		return fmt.Errorf("%s: %q is not the name of an npm package", what, name)
	}
	pkg := draft.Package{Name: name}
	for _, part := range parts {
		part = strings.TrimPrefix(part, "v")
		if _, err := semver.StrictNewVersion(part); err != nil {
			return fmt.Errorf("%s: %q is not an exact version, such as 1.2.3", what, part)
		}
		pkg.Versions = append(pkg.Versions, part)
	}
	for i := range ask.Packages {
		if ask.Packages[i].Name == name {
			ask.Packages[i].Versions = append(ask.Packages[i].Versions, pkg.Versions...)
			return nil
		}
	}
	ask.Packages = append(ask.Packages, pkg)
	return nil
}
