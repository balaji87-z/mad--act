package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// State is what a run has done so far. It is saved after every step, so
// that a run which stops can be picked up, and it is the record of when the
// planted attack began and ended.
type State struct {
	Owner string `json:"owner"`
	// Prefix is put before the name of every planted project.
	Prefix string `json:"prefix,omitempty"`
	// The three commits of the release-step build step: the good one that
	// the label v2 pointed at before the attack, the hijacked copy, and the
	// repaired one it was moved to afterwards.
	GoodCommit     string `json:"good_commit"`
	BadCommit      string `json:"bad_commit"`
	RepairedCommit string `json:"repaired_commit"`
	// Began is the moment just before the poisoned version was published
	// and the label moved. Removed is when the removal was started, and
	// Ended the moment just after the version was removed and the label
	// moved back.
	Began   *time.Time      `json:"attack_began,omitempty"`
	Removed *time.Time      `json:"removal_started,omitempty"`
	Ended   *time.Time      `json:"attack_ended,omitempty"`
	Done    map[string]bool `json:"steps_done"`
}

type planter struct {
	hub
	source string // planted/ in the repository
	state  *State
}

func (p *planter) stateFile() string { return filepath.Join(p.work, "state.json") }

func (p *planter) load() error {
	p.state = &State{Owner: p.owner, Prefix: p.prefix, Done: map[string]bool{}}
	data, err := os.ReadFile(p.stateFile())
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, p.state); err != nil {
		return err
	}
	if p.state.Owner != p.owner || p.state.Prefix != p.prefix {
		return fmt.Errorf("%s holds a run for %s with the prefix %q, not %s with %q", p.stateFile(), p.state.Owner, p.state.Prefix, p.owner, p.prefix)
	}
	return nil
}

func (p *planter) save() error {
	data, err := json.MarshalIndent(p.state, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(p.work, 0o755); err != nil {
		return err
	}
	return os.WriteFile(p.stateFile(), append(data, '\n'), 0o644)
}

// once runs a step unless an earlier run already finished it.
func (p *planter) once(step string, do func() error) error {
	if p.state.Done[step] {
		return nil
	}
	fmt.Fprintf(os.Stderr, "\n== %s\n", step)
	if err := do(); err != nil {
		return fmt.Errorf("%s: %w", step, err)
	}
	p.state.Done[step] = true
	return p.save()
}

func (p *planter) values() values {
	return values{Step: p.full(stepRepo), Registry: p.store(), GoodCommit: p.state.GoodCommit, BadCommit: p.state.BadCommit}
}

func (p *planter) store() string { return storeAddress(p.owner, p.prefix) }

const about = "Planted test project of mad-act. Everything in it is made up. See github.com/balaji87-z/mad-act/tree/main/planted"

// publishStore writes the package store as it is in a phase and pushes it.
func (p *planter) publishStore(phase Phase, message string) error {
	times := Times{}
	if p.state.Began != nil {
		times.Poisoned = *p.state.Began
	}
	if p.state.Removed != nil {
		times.Removed = *p.state.Removed
	}
	dir := p.clone(storeRepo)
	if err := writeRegistry(dir, filepath.Join(p.source, "tarballs"), p.store(), phase, times); err != nil {
		return err
	}
	readme := "# " + p.prefix + storeRepo + "\n\nThe package store of the planted test organisation of [mad-act](https://github.com/balaji87-z/mad-act). " +
		"It is a folder of plain files laid out the way npm, Yarn and pnpm expect a registry to answer. " +
		"Every package in it is made up and does nothing, and none of them is on the real npm registry.\n\n" +
		"One version, `fast-cache-planted` 6.0.0, stands for a poisoned package: it has an install script that prints two lines. " +
		"It was published here when the planted attack began and removed when it ended.\n\n" +
		"How the organisation was built and what the tool found: [planted/README.md](https://github.com/balaji87-z/mad-act/blob/main/planted/README.md).\n"
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte(readme), 0o644); err != nil {
		return err
	}
	if _, err := p.commit(storeRepo, message); err != nil {
		return err
	}
	return p.push(storeRepo, "main")
}

// stepAction is the release-step build step as each of its three commits
// has it. The hijacked copy differs by one printed line.
func stepAction(says string) string {
	return `name: Release step (planted)
description: A made-up build step of the planted test organisation of mad-act. It prints one line and releases nothing.
inputs:
  token:
    description: Stands for the token a real release step would be handed.
    required: false
  signing-key:
    description: Stands for a signing key.
    required: false
runs:
  using: composite
  steps:
    - shell: bash
      run: |
        echo "` + says + `"
`
}

// setup creates every project as it was before the attack and starts the
// builds that give each one a build record from before it.
func (p *planter) setup() error {
	if err := p.once("create the package store", func() error {
		if err := p.create(storeRepo, about); err != nil {
			return err
		}
		return p.publishStore(Before, "Add the made-up packages")
	}); err != nil {
		return err
	}

	if err := p.once("create the build step", func() error {
		if err := p.create(stepRepo, about); err != nil {
			return err
		}
		dir := p.clone(stepRepo)
		readme := "# " + p.prefix + stepRepo + "\n\nA made-up build step of the planted test organisation of [mad-act](https://github.com/balaji87-z/mad-act). It prints one line and releases nothing.\n\n" +
			"In the planted attack its label `v2` was moved to a hijacked copy and later moved back. The hijacked copy also only prints a line; it is kept on the branch `planted-attack` so that the projects pinned to it can still be read.\n\n" +
			"How the organisation was built and what the tool found: [planted/README.md](https://github.com/balaji87-z/mad-act/blob/main/planted/README.md).\n"
		if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte(readme), 0o644); err != nil {
			return err
		}
		write := func(says string) error {
			return os.WriteFile(filepath.Join(dir, "action.yml"), []byte(stepAction(says)), 0o644)
		}
		var err error
		if err = write("release-step 2.3.0: nothing is released, this build step is made up"); err != nil {
			return err
		}
		if p.state.GoodCommit, err = p.commit(stepRepo, "Release 2.3.0"); err != nil {
			return err
		}
		if _, err = git(dir, "tag", "v2.3.0"); err != nil {
			return err
		}
		if _, err = git(dir, "tag", "v2"); err != nil {
			return err
		}
		// The hijacked copy is made now, so that its commit ID is known,
		// and is only pushed when the attack begins.
		if _, err = git(dir, "checkout", "-q", "-b", "planted-attack"); err != nil {
			return err
		}
		if err = write("PLANTED: the hijacked copy of release-step ran in this job. Real malware would now read the job's secrets."); err != nil {
			return err
		}
		if p.state.BadCommit, err = p.commit(stepRepo, "Release 2.4.0"); err != nil {
			return err
		}
		if _, err = git(dir, "checkout", "-q", "main"); err != nil {
			return err
		}
		if err := p.save(); err != nil {
			return err
		}
		return p.push(stepRepo, "main", "refs/tags/v2.3.0", "refs/tags/v2")
	}); err != nil {
		return err
	}

	for _, pr := range projects {
		if err := p.once("create "+pr.Name, func() error {
			if err := p.create(pr.Name, about); err != nil {
				return err
			}
			for i, secret := range pr.Secrets {
				if err := p.setSecret(pr.Name, secret, fmt.Sprintf("planted-not-a-real-secret-%d", i+1)); err != nil {
					return err
				}
			}
			if err := render(p.source+"/projects", pr.Name, Before, p.values(), p.clone(pr.Name)); err != nil {
				return err
			}
			if _, err := p.commit(pr.Name, "Start the project"); err != nil {
				return err
			}
			return p.push(pr.Name, "main")
		}); err != nil {
			return err
		}
	}
	if err := p.once("start the builds from before the attack", func() error { return p.trigger(Before) }); err != nil {
		return err
	}
	return p.once("wait for the builds from before the attack", func() error { return p.waitForAll(Before) })
}

// trigger starts the builds of a phase that no push causes: workflows
// started by hand, and tags.
func (p *planter) trigger(phase Phase) error {
	for _, pr := range projects {
		for _, workflow := range pr.Dispatch[phase] {
			if err := p.dispatch(pr.Name, workflow); err != nil {
				return err
			}
		}
		if tag := pr.Tag[phase]; tag != "" {
			if _, err := git(p.clone(pr.Name), "tag", tag); err != nil {
				return err
			}
			if err := p.push(pr.Name, "refs/tags/"+tag); err != nil {
				return err
			}
		}
	}
	return nil
}

// waitForAll waits for every build that the phases so far start, in every
// project.
func (p *planter) waitForAll(upTo Phase) error {
	want := map[string]int{}
	for _, pr := range projects {
		want[pr.Name] = buildsUpTo(p.source+"/projects", pr, upTo)
	}
	return p.waitForBuilds(want, 20*time.Minute)
}

// buildsUpTo is how many builds a project has had by the end of a phase:
// one for each push that starts one, each workflow started by hand and
// each tag.
func buildsUpTo(source string, pr plantedProject, upTo Phase) int {
	n := 0
	for _, o := range overlays {
		if pr.OnPush && hasOverlay(source, pr.Name, o.Phase) {
			n++
		}
		n += len(pr.Dispatch[o.Phase])
		if pr.Tag[o.Phase] != "" {
			n++
		}
		if o.Phase == upTo {
			break
		}
	}
	return n
}

// pushOverlay commits the files a project gains in a phase and pushes them,
// to the main branch or, for a project that works through pull requests, to
// a branch with a pull request.
func (p *planter) pushOverlay(pr plantedProject, phase Phase, message string) error {
	if !hasOverlay(p.source+"/projects", pr.Name, phase) {
		return nil
	}
	dir := p.clone(pr.Name)
	branch := "main"
	if pr.PullRequest {
		branch = "update-packages"
		if _, err := git(dir, "checkout", "-q", "-b", branch); err != nil {
			return err
		}
	}
	if err := render(p.source+"/projects", pr.Name, phase, p.values(), dir); err != nil {
		return err
	}
	if _, err := p.commit(pr.Name, message); err != nil {
		return err
	}
	if err := p.push(pr.Name, branch); err != nil {
		return err
	}
	if pr.PullRequest {
		if _, err := run("", "gh", "pr", "create", "--repo", p.full(pr.Name), "--head", branch, "--base", "main",
			"--title", message, "--body", "Planted: this pull request takes the version that stands for a poisoned one. It is left open on purpose."); err != nil {
			return err
		}
		if _, err := git(dir, "checkout", "-q", "main"); err != nil {
			return err
		}
	}
	return nil
}

// attack publishes the stand-in for the poisoned version, moves the label
// of the build step to the hijacked copy, and then lets the projects update
// and build as they would on an ordinary day.
func (p *planter) attack() error {
	if !p.state.Done["wait for the builds from before the attack"] {
		return errors.New("run the setup step first")
	}
	if err := p.once("the attack begins", func() error {
		now := time.Now().UTC().Truncate(time.Second)
		p.state.Began = &now
		if err := p.save(); err != nil {
			return err
		}
		if err := p.publishStore(During, "Publish fast-cache-planted 6.0.0"); err != nil {
			return err
		}
		dir := p.clone(stepRepo)
		if _, err := git(dir, "tag", "-f", "v2", p.state.BadCommit); err != nil {
			return err
		}
		if _, err := git(dir, "tag", "-f", "v2.4.0", p.state.BadCommit); err != nil {
			return err
		}
		return p.push(stepRepo, "planted-attack", "+refs/tags/v2", "refs/tags/v2.4.0")
	}); err != nil {
		return err
	}
	if err := p.once("wait until the poisoned version is served", func() error {
		return waitServed(p.store()+"/"+poisonedPackage, `"latest": "`+poisonedVersion+`"`, *p.state.Began)
	}); err != nil {
		return err
	}
	for _, pr := range projects {
		if err := p.once("update "+pr.Name, func() error { return p.pushOverlay(pr, During, "Update packages") }); err != nil {
			return err
		}
	}
	if err := p.once("start the builds during the attack", func() error { return p.trigger(During) }); err != nil {
		return err
	}
	return p.once("wait for the builds during the attack", func() error { return p.waitForAll(During) })
}

// end removes the poisoned version, moves the label back, and then repairs
// some projects and replaces some secrets, leaving the rest as a team in a
// hurry would.
func (p *planter) end() error {
	if !p.state.Done["wait for the builds during the attack"] {
		return errors.New("run the attack step first")
	}
	if err := p.once("the attack ends", func() error {
		removed := time.Now().UTC().Truncate(time.Second)
		p.state.Removed = &removed
		if err := p.save(); err != nil {
			return err
		}
		if err := p.publishStore(After, "Remove fast-cache-planted 6.0.0 and publish 6.0.1"); err != nil {
			return err
		}
		dir := p.clone(stepRepo)
		if err := os.WriteFile(filepath.Join(dir, "action.yml"), []byte(stepAction("release-step 2.3.1: nothing is released, this build step is made up")), 0o644); err != nil {
			return err
		}
		var err error
		if p.state.RepairedCommit, err = p.commit(stepRepo, "Release 2.3.1"); err != nil {
			return err
		}
		if _, err := git(dir, "tag", "-f", "v2", p.state.RepairedCommit); err != nil {
			return err
		}
		if _, err := git(dir, "tag", "v2.3.1"); err != nil {
			return err
		}
		if err := p.push(stepRepo, "main", "+refs/tags/v2", "refs/tags/v2.3.1", ":refs/tags/v2.4.0"); err != nil {
			return err
		}
		ended := time.Now().UTC().Truncate(time.Second).Add(time.Second)
		p.state.Ended = &ended
		return nil
	}); err != nil {
		return err
	}
	if err := p.once("wait until the poisoned version is gone", func() error {
		if err := waitServed(p.store()+"/"+poisonedPackage, `"latest": "`+repairedVersion+`"`, *p.state.Ended); err != nil {
			return err
		}
		return waitServed(p.store()+"/-/"+tarballName(poisonedPackage, poisonedVersion), "", *p.state.Ended)
	}); err != nil {
		return err
	}
	for _, pr := range projects {
		if err := p.once("repair "+pr.Name, func() error {
			if err := p.pushOverlay(pr, After, "Move to the repaired version"); err != nil {
				return err
			}
			for _, secret := range pr.Rotated {
				if err := p.setSecret(pr.Name, secret, "planted-not-a-real-secret-replaced"); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return err
		}
	}
	if err := p.once("start the builds after the attack", func() error { return p.trigger(After) }); err != nil {
		return err
	}
	return p.once("wait for the builds after the attack", func() error { return p.waitForAll(After) })
}
