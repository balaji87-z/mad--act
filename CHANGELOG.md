# Changes

## 0.1.0 (2026-11-28)

The first release. mad-act tells a team whether a poisoned npm package or GitHub Actions build step reached their projects, which projects were hit, and which secrets to replace.

What it can do:

- `mad-act check` checks projects on disk: npm, Yarn and pnpm lockfiles as they are now and in every earlier commit, `package.json` where there is no lockfile, and GitHub Actions workflow files. It does not use the network.
- `mad-act scan` checks a whole GitHub organisation or user, and reads the build records too: which builds ran during the attack, whether their install step finished, what their logs say, and when each stored secret was last changed. It only needs read access and never sees secret values.
- `mad-act tasks` writes a task with a checklist for every project that was reached, and opens them as issues if asked. `mad-act report` writes a report on the incident.
- `mad-act feed` picks up new incidents from the public [OSV](https://osv.dev) list by itself.
- `mad-act versions` labels every version in use as poisoned, too fresh or fine.
- `mad-act new` starts the file for a new attack from the public record. `mad-act incidents` lists the 11 past attacks that are built in.

How far it has been tested: the scan was run on GitHub against [a planted organisation](https://github.com/balaji87-z/mad-act/blob/main/planted/README.md) of 19 public projects in which a made-up attack was played out. It missed none of the 38 planted cases and wrongly flagged none. It has not yet been pointed at an organisation that a real attack reached.

What it does not cover: package stores other than npm, build systems other than GitHub Actions, and developer laptops. The [README](https://github.com/balaji87-z/mad-act#what-it-does-not-check) has the full list.

To install it, download the file for your system below and unpack it. `checksums.txt` lists the SHA-256 of each download. On a Mac, download with `curl`, or run `xattr -d com.apple.quarantine mad-act` once after a download with a browser.
