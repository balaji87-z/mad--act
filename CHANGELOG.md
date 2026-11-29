# Changes

## Unreleased

Fixes for what the test on a real attack showed: the scan was run on 90 public projects around the keyv and cacheable attack of August 2026, and every finding was checked by hand. The full account is in [real-test/README.md](real-test/README.md), and a shorter one in [IDEA.md](IDEA.md) under "The test on a real attack".

- pnpm from version 10 does not run the install script of a package the project has not allowed. A build that installed a poisoned version that way is still CONFIRMED, and its job is now listed with "install scripts: not run".
- A `package.json` that asks for a version its lockfile does not hold is noticed, in a project whose builds install with `npm install`, `bun install` or `pnpm install --no-frozen-lockfile`. Those commands choose a version afresh where `npm ci` stops.
- The scan of a busy project finishes. After the attack it asks GitHub only for the builds of the commits whose lockfile names the poisoned version, reads the jobs of eight builds at once, and stops asking for logs once GitHub has said eight times that it holds none.
- An answer from GitHub that is cut off while being read is asked for again.
- A lockfile or `package.json` kept as a test file, in a folder such as `tests/fixtures`, is named in a note and not counted. A test file that cannot be read no longer makes the project UNKNOWN.
- Bun's text lockfile, `bun.lock`, is read.
- The report says what other build systems, such as CircleCI, reported on the commits whose lockfile names a poisoned version.
- The first and the last build of a finding are in the order of the times printed for them.
- The keyv incident records when the attack ended.
- A build that could not be checked is counted once, not once for each of its jobs.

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
