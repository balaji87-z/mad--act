package trap

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/balaji87-z/mad-act/internal/project"
)

// Workflow is one workflow file of a project, with what its jobs show
// about a trap key.
type Workflow struct {
	Path string `json:"workflow"`
	Jobs []Job  `json:"jobs"`
}

// Job is one build job, seen for a trap key.
type Job struct {
	Job string `json:"job"`
	// Installs is set when the job runs a command that installs packages:
	// the jobs in which a poisoned package would run.
	Installs bool `json:"installs_packages,omitempty"`
	// Handed is set when the job is handed the trap key: it names the
	// secret, or it is handed every secret.
	Handed bool `json:"handed_the_trap_key,omitempty"`
	// Names is set when the job names the secret itself.
	Names bool `json:"-"`
	// HandsOver is the workflow the job hands over to, when it has no
	// steps of its own. What is set for the whole file does not reach it.
	HandsOver string `json:"hands_over_to,omitempty"`
	// Secrets are the other secrets the job is handed, and AllSecrets is
	// set when it is handed every secret of the repository.
	Secrets    []string `json:"other_secrets,omitempty"`
	AllSecrets bool     `json:"all_secrets,omitempty"`
}

// Survey lists the workflow files of a project with their jobs, and says
// which jobs are handed the secret of the given name.
func Survey(p *project.Project, name string) []Workflow {
	name = strings.ToUpper(name)
	var out []Workflow
	for _, wf := range p.Workflows {
		w := Workflow{Path: wf.Path}
		for _, job := range wf.Jobs {
			j := Job{Job: job.Label(), Installs: job.InstallsPackages(), HandsOver: job.Reusable, AllSecrets: job.AllSecrets, Handed: job.AllSecrets}
			for _, secret := range job.Secrets {
				if secret == name {
					j.Handed, j.Names = true, true
					continue
				}
				j.Secrets = append(j.Secrets, secret)
			}
			w.Jobs = append(w.Jobs, j)
		}
		out = append(out, w)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// Stored is where GitHub holds a secret of the trap key's name.
type Stored struct {
	// Where is "repository", "organisation" or "environment <name>".
	Where   string    `json:"where"`
	Changed time.Time `json:"last_changed"`
}

// Site is what one project shows about a trap key: its workflow files as
// the main branch has them now, and what GitHub says about the secret.
type Site struct {
	Project   string     `json:"project"`
	Workflows []Workflow `json:"workflows,omitempty"`
	// Stored is where GitHub holds a secret of that name, StoredRead is
	// set when GitHub was asked and answered, and StoredUnread says why it
	// did not.
	Stored       []Stored `json:"stored,omitempty"`
	StoredRead   bool     `json:"stored_read,omitempty"`
	StoredUnread string   `json:"stored_unread,omitempty"`
	// Unread says why the project could not be read at all.
	Unread string `json:"not_read,omitempty"`
}

// Names reports whether a job names the secret itself. A job that is only
// handed every secret does not.
func (s Site) Names() bool {
	for _, wf := range s.Workflows {
		for _, job := range wf.Jobs {
			if job.Names {
				return true
			}
		}
	}
	return false
}

// Builds reports whether the project has a job with steps of its own: a
// build to put a trap key in.
func (s Site) Builds() bool {
	for _, wf := range s.Workflows {
		for _, job := range wf.Jobs {
			if job.HandsOver == "" {
				return true
			}
		}
	}
	return false
}

// State is how a trap key stands. Lower needs attention sooner.
type State int

const (
	// Used: a request that carried the key reached the listener.
	Used State = iota
	// NotArmed: no build holds the key, so it cannot be stolen and tells
	// nothing.
	NotArmed
	// Unknown: the files hand the key to a build, and GitHub was not
	// asked, or did not say, whether the secret is stored.
	Unknown
	// Armed: the secret is stored and a build job is handed it.
	Armed
)

func (s State) String() string {
	return [...]string{"USED", "NOT ARMED", "UNKNOWN", "ARMED"}[s]
}

func (s State) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// Finding is how one trap key stands.
type Finding struct {
	Project string     `json:"project"`
	Name    string     `json:"secret"`
	Made    time.Time  `json:"made"`
	Retired *time.Time `json:"retired,omitempty"`
	State   State      `json:"state"`
	// Hits are the requests that carried the key, oldest first, as many
	// as the listener keeps for one key.
	Hits []Hit `json:"requests_with_the_key,omitempty"`
	// Why says what keeps the key from being armed, or from being known
	// to be.
	Why []string `json:"why,omitempty"`
	// Gaps are the jobs that install packages and are not handed the key.
	Gaps []string `json:"jobs_that_install_packages_without_it,omitempty"`
	// Holders are the jobs that are handed the key, and Beside the other
	// secrets those jobs hold: what a thief of the key took with it.
	Holders    []string `json:"jobs_handed_it,omitempty"`
	Beside     []string `json:"other_secrets_of_those_jobs,omitempty"`
	AllSecrets bool     `json:"those_jobs_are_handed_every_secret,omitempty"`
	Stored     []Stored `json:"stored,omitempty"`
}

// Judge says how a key stands, from what its project shows and from the
// requests that carried it. site may be nil. A retired key is not looked
// for in the builds, where a newer key has taken its place; the jobs and
// secrets listed for it are the ones of today.
func Judge(key Key, site *Site, hits []Hit) Finding {
	f := Finding{Project: key.Project, Name: key.Name, Made: key.Made, Retired: key.Retired, Hits: hits}
	if site != nil {
		f.Stored = site.Stored
		seen := map[string]bool{}
		for _, wf := range site.Workflows {
			file := strings.TrimPrefix(wf.Path, ".github/workflows/")
			for _, job := range wf.Jobs {
				name := fmt.Sprintf("%s, job %s", file, job.Job)
				switch {
				case job.Handed:
					f.Holders = append(f.Holders, name)
					f.AllSecrets = f.AllSecrets || job.AllSecrets
					for _, secret := range job.Secrets {
						if !seen[secret] {
							seen[secret] = true
							f.Beside = append(f.Beside, secret)
						}
					}
				case job.Installs:
					f.Gaps = append(f.Gaps, name)
				}
			}
		}
	}

	switch {
	case len(hits) > 0:
		f.State = Used
	case key.Retired != nil:
		f.State = NotArmed
		f.Why = append(f.Why, "a newer key took its place on "+key.Retired.Format("2006-01-02"))
	case site == nil:
		f.State = Unknown
		f.Why = append(f.Why, "the project was not read")
	case site.Unread != "":
		f.State = Unknown
		f.Why = append(f.Why, "the project could not be read: "+site.Unread)
	default:
		f.State = Armed
		if len(f.Holders) == 0 {
			f.State = NotArmed
			f.Why = append(f.Why, fmt.Sprintf("no build job is handed it: no workflow file on the main branch names secrets.%s", key.Name))
		}
		switch {
		case !site.StoredRead:
			if f.State == Armed {
				f.State = Unknown
			}
			f.Why = append(f.Why, "whether GitHub holds the secret is not known: "+site.StoredUnread)
		case len(site.Stored) == 0:
			f.State = NotArmed
			f.Why = append(f.Why, fmt.Sprintf("GitHub holds no secret named %s for the project, so the builds get an empty value", key.Name))
		}
	}
	return f
}
