// Package trap makes trap keys and tells when one was used. A trap key is
// a made-up address with a made-up password, stored as a secret of a
// project and handed to its builds. It opens nothing: the address is a
// listener the team runs itself, which answers every request the same way
// and writes it down. No build has a reason to use the key, so a request
// that carries it means that something read the secrets of a build.
//
// A trap key is never a credential of a cloud or of any other service, and
// it is not shaped like one.
package trap

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// DefaultName is the name a trap key is stored under unless another is
// asked for. It reads like the address of something worth getting into,
// and no build tool looks for it by itself. The commands that list the
// secrets of a job do not know a trap key from a real one; under this name
// they put it with the least powerful ones, behind every real secret.
const DefaultName = "DEPLOY_WEBHOOK_URL"

// user is the user name in the address of every trap key.
const user = "ci"

// Key is one trap key.
type Key struct {
	// Project is the project on GitHub the key is for, as owner/name.
	Project string `json:"project"`
	// Name is the name of the secret the key is stored under.
	Name string `json:"secret"`
	// Token is the made-up password: 32 letters and digits from random
	// bytes. It is the only part of the key that tells it from another.
	Token string `json:"key"`
	// Address is the listener the key points at.
	Address string    `json:"listener"`
	Made    time.Time `json:"made"`
	// Retired is set when a newer key took this one's place. A request
	// with a retired key still counts.
	Retired *time.Time `json:"retired,omitempty"`
}

// Value is what is stored as the secret: the listener's address with the
// user name and the made-up password in it.
func (k Key) Value() string {
	u, err := url.Parse(k.Address)
	if err != nil {
		return ""
	}
	u.User = url.UserPassword(user, k.Token)
	return u.String()
}

// Mark is what a listener writes down in place of the password of a
// request, so that its record holds no key anyone could use: the SHA-256
// of the password.
func (k Key) Mark() string { return MarkOf(k.Token) }

// MarkOf is the mark of a password.
func MarkOf(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

var tokenShape = regexp.MustCompile(`^[0-9a-f]{32}$`)

// IsToken reports whether a password has the shape of the password of a
// trap key.
func IsToken(password string) bool { return tokenShape.MatchString(password) }

// secretName is what GitHub accepts as the name of a secret.
var secretName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// readByTools are names, and beginnings of names, that build tools look
// for by themselves. A trap key under one of them would be used by an
// honest build, and every build would look robbed.
var readByTools = []string{
	"GITHUB_", "ACTIONS_", "RUNNER_", "NPM_", "NODE_", "YARN_", "PNPM_", "BUN_", "PIP_", "TWINE_", "DOCKER_", "AWS_",
	"GOOGLE_", "GCP_", "AZURE_", "ARM_", "CI", "HOME", "PATH", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
	"DATABASE_URL", "REDIS_URL", "MONGODB_URI", "MONGO_URL", "SENTRY_DSN", "GH_TOKEN", "GH_HOST", "GH_ENTERPRISE_TOKEN",
}

// CheckName reports why a name cannot be the name of a trap key, or nil.
func CheckName(name string) error {
	upper := strings.ToUpper(name)
	switch {
	case !secretName.MatchString(name):
		return fmt.Errorf("%q is not a name a secret can have: letters, digits and underscores, not starting with a digit", name)
	case len(name) > 100:
		return fmt.Errorf("%q is too long for the name of a secret", name)
	}
	for _, taken := range readByTools {
		if upper == taken || (strings.HasSuffix(taken, "_") && strings.HasPrefix(upper, taken)) {
			return fmt.Errorf("%s is a name that build tools read by themselves, so an honest build could use the trap key; choose a name that nothing looks for, such as %s", upper, DefaultName)
		}
	}
	return nil
}

// defaultPath is the path of a listener's address when none is given. An
// address with a password in it and nothing after the host reads oddly.
const defaultPath = "/hooks/deploy"

// CheckListener reports why an address cannot be the address trap keys
// point at, and otherwise returns it in the form the keys carry.
func CheckListener(address string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(address))
	switch {
	case err != nil || u.Host == "" || u.Hostname() == "":
		return "", fmt.Errorf("%q is not an address, such as https://traps.example.com", address)
	case u.User != nil:
		return "", errors.New("the listener's address must not hold a user name or a password: the tool adds the made-up ones")
	case u.RawQuery != "" || u.Fragment != "":
		return "", errors.New("the listener's address must end with its path, without a query or a fragment")
	case u.Scheme == "https":
	case u.Scheme == "http" && isLoopback(u.Hostname()):
		// For trying it out on one computer.
	case u.Scheme == "http":
		return "", errors.New("the listener's address must start with https://: over plain http anyone on the way could read a key and use it, and the builds would look robbed (http:// is allowed for 127.0.0.1 and localhost, for trying it out)")
	default:
		return "", fmt.Errorf("%q is not an address that starts with https://", address)
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = defaultPath
	}
	return u.String(), nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Store is the trap keys of one team, as kept in a folder on the computer
// of whoever looks after them.
type Store struct {
	// Listener is the address new keys point at.
	Listener string `json:"listener,omitempty"`
	Keys     []Key  `json:"keys"`

	dir string
}

const storeFile = "traps.json"

// Open reads the store kept in a folder, or starts an empty one when the
// folder holds none.
func Open(dir string) (*Store, error) {
	s := &Store{dir: dir}
	data, err := os.ReadFile(filepath.Join(dir, storeFile))
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, s); err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Join(dir, storeFile), err)
	}
	return s, nil
}

// File is where the store is kept.
func (s *Store) File() string { return filepath.Join(s.dir, storeFile) }

// Save writes the store, readable by its owner only: whoever reads a key
// can use it, and a used key looks like a robbed build.
func (s *Store) Save() error {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.File() + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.File())
}

// Current returns the key of a project that is in use now, or nil.
func (s *Store) Current(project string) *Key {
	for i := range s.Keys {
		if k := &s.Keys[i]; k.Retired == nil && strings.EqualFold(k.Project, project) {
			return k
		}
	}
	return nil
}

// Make adds a key for a project, from 16 random bytes, and retires the one
// the project had. The store is not saved.
func (s *Store) Make(project, name string, now time.Time, random io.Reader) (Key, error) {
	if s.Listener == "" {
		return Key{}, errors.New("no listener to point the key at")
	}
	raw := make([]byte, 16)
	if _, err := io.ReadFull(random, raw); err != nil {
		return Key{}, fmt.Errorf("no random bytes to make a key from: %w", err)
	}
	if old := s.Current(project); old != nil {
		at := now.UTC()
		old.Retired = &at
	}
	key := Key{Project: project, Name: strings.ToUpper(name), Token: hex.EncodeToString(raw), Address: s.Listener, Made: now.UTC()}
	s.Keys = append(s.Keys, key)
	return key, nil
}

// Outcome is what came of asking for a trap key for one project.
type Outcome int

const (
	// Made: the project has a new key, its first.
	Made Outcome = iota
	// Replaced: the project has a new key, and the one it had is retired.
	Replaced
	// HasOne: the project has a key already, and no other was asked for.
	HasOne
	// Taken: the name is in use in the project for something else.
	Taken
	// NoBuild: the project has no build to put a key in.
	NoBuild
)

func (o Outcome) String() string {
	return [...]string{"MADE", "REPLACED", "HAS ONE", "TAKEN", "NO BUILD"}[o]
}

func (o Outcome) MarshalText() ([]byte, error) { return []byte(o.String()), nil }

// Planned is what came of asking for a trap key for one project, and what
// is left for a person to do. It never holds the key.
type Planned struct {
	Project string    `json:"project"`
	Outcome Outcome   `json:"outcome"`
	Name    string    `json:"secret,omitempty"`
	Made    time.Time `json:"made,omitzero"`
	// Why says why no key was made.
	Why string `json:"why,omitempty"`
	// Workflows are the workflow files with a job of their own: the files
	// in which the key is handed to the builds.
	Workflows []Workflow `json:"workflows,omitempty"`
	// Unchecked says why GitHub could not be asked whether a secret of
	// that name is stored already.
	Unchecked string `json:"name_not_checked,omitempty"`
}

// Plan makes a trap key for the project of a site, unless the project has
// one, has no build, or uses the name for something else. replace makes a
// new key where the project has one. The site must have been surveyed for
// the name given. The store is not saved.
func (s *Store) Plan(site Site, name string, replace bool, now time.Time, random io.Reader) (Planned, error) {
	name = strings.ToUpper(name)
	plan := Planned{Project: site.Project, Name: name}
	for _, wf := range site.Workflows {
		for _, job := range wf.Jobs {
			if job.HandsOver == "" {
				plan.Workflows = append(plan.Workflows, wf)
				break
			}
		}
	}

	old := s.Current(site.Project)
	if old != nil && !replace {
		plan.Outcome, plan.Name, plan.Made = HasOne, old.Name, old.Made
		return plan, nil
	}
	if !site.Builds() {
		plan.Outcome, plan.Why = NoBuild, "no GitHub Actions workflow with a job of its own"
		return plan, nil
	}
	// A key that is replaced under its own name takes the place of the
	// secret that is stored. Any other name must be free.
	if old == nil || old.Name != name {
		switch {
		case site.Names():
			plan.Outcome, plan.Why = Taken, fmt.Sprintf("a workflow file already names secrets.%s", name)
			return plan, nil
		case len(site.Stored) > 0:
			plan.Outcome = Taken
			plan.Why = fmt.Sprintf("GitHub already holds a secret named %s (%s, last changed on %s), and storing the trap key would overwrite it",
				name, site.Stored[0].Where, site.Stored[0].Changed.UTC().Format("2006-01-02"))
			return plan, nil
		}
	}
	if !site.StoredRead {
		plan.Unchecked = site.StoredUnread
	}

	key, err := s.Make(site.Project, name, now, random)
	if err != nil {
		return Planned{}, err
	}
	plan.Outcome, plan.Made = Made, key.Made
	if old != nil {
		plan.Outcome = Replaced
	}
	return plan, nil
}
