# Changes

## Unreleased

New: `mad-act drill`, a fire drill.

- `mad-act drill PACKAGE OWNER ...` pretends an npm package is poisoned today and shows what it would reach in a GitHub organisation: the projects that install it and how it comes in, the build jobs that would run it with the secrets each holds, how many builds of the last 14 days really ran an install of it, and the secrets in reach, most powerful first, with where each is stored. Nothing in it is about a real attack.
- With only a name, every version counts, the one a project has now and the next one it takes, and the report says for how many projects a release that came out today would be installed at the next build and for how many it would wait for a lockfile to be updated. `PACKAGE@1.2.3` pretends only that version is poisoned.
- It only reads. Every request to GitHub is a read, no build log is read, and no issue, file or setting is changed. `--folder PATH` drills projects on disk without any network.
- `--days N` sets how many days of builds are read (0 for none), `--json` prints the result as JSON, and `--all` names the clear projects. The exit status is 0 whenever the drill ran.
- `mad-act drill --rank OWNER ...` names no package. It runs the drill for every npm package the files of the projects name, one package at a time, and puts the packages in order of what each would expose: more secrets of the most powerful kind first, then more of each kind below it, then more projects with a build job that would install the package, then more build jobs. Packages that the same build jobs would install share a place. Each place names its packages, projects and secrets, says whether a release that came out today would be installed at the next build, and gives the command that drills one of its packages in full.
- The ranking reads the files and where the secrets are stored, and no builds, so it costs two or three requests for a project and none for a project where no job installs packages. `--top N` sets how many places are printed (10 unless told otherwise, 0 for all), and `--json` holds every place. `--folder PATH` ranks projects on disk without any network.

New: `mad-act trap`, trap keys.

- A trap key is a made-up address with a made-up password, stored as a secret of a project and handed to its builds beside the real secrets. Nothing in a build has a reason to use it, so a request that carries it means that something read the secrets of a build, also when nobody has reported the attack. The tool makes the key from random bytes. It creates no account and no key at a cloud or at any other service, and the key is not shaped like one of theirs.
- `mad-act trap new --listener URL OWNER ...` makes a key for every project with a build and prints the two steps that put it there: the command that stores it as a secret, and the two lines for each workflow file. It stores and changes nothing on GitHub, and makes no key where a secret of that name exists already. `--name` chooses the name of the secret, and `--replace` gives a project a new key.
- `mad-act trap value OWNER/PROJECT` prints the key of one project, for the command that stores it. No other command and no report shows a key.
- `mad-act trap listen` runs the listener the keys point at. It answers every request with "401 Unauthorized" and writes down the time, address, path and user agent of each request that carries a password shaped like a key's, with the SHA-256 of the password in place of the password.
- `mad-act trap check` says for each key whether it is ARMED (stored, and handed to a build job), NOT ARMED or USED, and for a used key lists the requests, the jobs that hold it and the other secrets of those jobs. It exits with 1 when a key was used and with 2 when the listener's record or a project could not be read.
- Every request to GitHub is a read. `scan` and `drill` are unchanged; they list a trap key like any other secret of its jobs.

Groundwork, with no command yet: one record for what audit logs say was done.

- The checks that are to come (was an exposed key used, are there signs that the attack spread) read the audit logs of GitHub and of the clouds. `internal/activity` holds one form for all of them: when, from which log, what was done, by which account, from which IP address and to what, with the name of the key when the log gives one and whether the action was refused. A record is a text file with one event a line.
- It reads logs exported to a file from GitHub (audit log), AWS (CloudTrail), Google Cloud (audit logs) and Azure (activity log), and the record of a trap-key listener. It asks no service for anything.
- It never keeps a secret or an access token. A reader takes only the fields a log uses for names, times and addresses, so what an entry holds besides (a session token in an answer, the address of a webhook) is left behind; what it takes is cleaned of anything shaped like a secret; a key is known by its ID or by the SHA-256 of a token; and the record is not written when an event holds something shaped like a secret.
- On top of that record, `internal/keyuse` holds the key-use check: given the record, the time an incident began and the exposed keys as the logs name them, it compares what each key did after that time with what it did before. A key that was used from an address or by an account it was never used from is UNFAMILIAR when something it did there went through, and TRIED when every such action was refused; the other answers are UNKNOWN, FAMILIAR and NOT USED. FAMILIAR and NOT USED are said only when the logs that were read cover all of the time from the start of the incident to its end and hold no unread entry that may fall in it; a partial log, a gap between two logs or such an entry gives UNKNOWN, with the parts of the time that are not covered. UNKNOWN is also the answer when there is nothing earlier to compare with. An address that used a trap key is never familiar. It has no command yet either.
- `internal/timeline` lists what stands out in such a record in the order it happened: after the incident began, the actions by an account or from an address that the log does not show before, everything from an address that used a trap key, and the actions that give no address and are unlike what their account did before, with why each is listed and whether it was refused. It goes only by what the log says about the action (when, what, which account, which address, to what) and takes nothing from which key it was done with. A record that holds something shaped like a secret or an access token, in any field of any event, gives no timeline, and the message does not repeat it. Of what a record does keep, the timeline leaves out the name of a key or a secret and whatever a word such as `password` says is one, in the action, the account and the resource, so a timeline can be shown without giving the names of the team's secrets away. For each source it answers SUSPICIOUS, UNKNOWN or AS BEFORE, and AS BEFORE only when the logs cover all of the time. `internal/report` prints it for people, with repeated actions folded into one entry. It has no command yet either.
- Each action the timeline lists is sorted by the name of its operation: a new key, a new member, a code push and a package release are marked as the kinds that spread an attack (`could_spread` as JSON, "MAY HAVE SPREAD" as printed), with a list of such operations for GitHub, AWS, Google Cloud and Azure. A refused one is marked as tried. Which actions are listed, and why, is as before.
- `internal/report` puts the key-use findings and the timeline in one report on a record (`NewKeyUse`, printed by `KeyUseText`, as JSON by `KeyUseJSON`): what was found about the keys and in the logs first, then each exposed key, then the timeline with the exposed key under each action, or "none of the exposed keys". A key says how many of its uses are in the timeline and whether they may have spread the attack. The report is held to what the timeline is held to: it names a key as the team named it and holds no ID of a key, no program and no name of a secret, and a record that holds something shaped like a secret gives no report. What the key-use check and the timeline answer is unchanged. It has no command yet either.
- No existing command is changed.

New: `mad-act keyuse`, the key-use report as a command.

- `mad-act keyuse --since TIME --until TIME [options] [record ...]` reads what audit logs say was done after an incident and prints the key-use report: for each exposed key whether it is UNFAMILIAR, TRIED, UNKNOWN, FAMILIAR or NOT USED, and the timeline of the actions that stand out, each with the exposed key it was done with, whether it was refused and whether it may have spread the attack. `--json` prints it as JSON.
- It reads files and asks no service for anything: audit logs exported from GitHub, AWS, Google Cloud and Azure (`--log SOURCE=FILE`), activity records, and a list of the exposed keys as JSON (`--keys FILE`), in which a key is given by its name, its source and the ID or the account the log names it by.
- `--covers SOURCE=FROM/TO` says what the logs of a source cover. A key is NOT USED or FAMILIAR only when the logs cover all of the time from `--since` to `--until`; otherwise it is UNKNOWN, and the report names what is missing. `--own` names the team's own addresses.
- A list of keys or a record that holds something shaped like a secret, a token or a password where a name belongs is refused, and so is a list with a field that a key does not have. No message repeats what was refused, or what was typed where a time, a source or an address belongs.
- It exits with 1 when a key is UNFAMILIAR or TRIED or the timeline is SUSPICIOUS, with 2 when nothing was found and something is UNKNOWN or the report could not be made, and with 0 otherwise.
- What the key-use check, the timeline and the report say is unchanged.

New: what a new key or a new member did afterwards.

- A new key and a new member were marked where they were made, in the timeline or apart from it, and nothing said what was then done with them. For each account that such an action since the incident began added or made a key for, the timeline now lists what the record shows that account doing from then on: `new_keys_and_members` as JSON, and "What a new key or a new member did afterwards" as the last part of the printed timeline and of the report of `mad-act keyuse`. Each entry names the account, the actions that made it, how many actions the record shows by it before, and each action from then on with whether it is in the timeline and, in the key-use report, the exposed key it was done with.
- The account is read from what the making action was done to: the person GitHub names when someone is added to an organisation, the user or the role AWS names, by a word or by an ARN, and the service account Google Cloud names by its address. A user and a role of one name, and users of one name in two AWS accounts, are told apart; a role is followed under any session, and capitals do not count.
- The account is followed, and not the key: no log says which key was made in a form the record keeps. For an account that was there before, what follows is everything it did from then on, and the entry says so. In the key-use report an action with "none of the exposed keys" was done with a key that is not on the list, as the new one is.
- A try that was refused made nothing and is not followed. An action that names no account that can be followed is counted in the first lines and stays where it was listed.
- It decides nothing else. Which actions are lines, what is kept apart, what is said of each source, the answers for the keys and the exit status of `mad-act keyuse` are as they were. The account is printed as a line keeps one, and no ID of a key is in it.
- What it does not tell: which of the actions were done with the new key; a member that GitHub added to a project or a team, since the record keeps the project or the team and not the person; a service account that Google's log names by its number; anything of Azure, whose log names what was made by a path and who acts by an ID; and what an account did after it took on a role or at another service. It has been tried on made-up logs only.
- The made-up record of `testdata/timeline` gained three events, in which the member that the thief added clones two projects and pushes to one. Its timeline has 20 lines where it had 17, and the four expected files changed with it.

Fixed: an operation that Azure refused was also read as one that went through.

- Azure writes an operation that changes something in two entries or more: one when it is begun, and one that says how it ended. Each was read as an event of its own, and the entry of the start says nothing of the outcome. So a try that Azure refused was there twice, once as refused and once as if it had gone through.
- With that, `mad-act keyuse` called a key of Azure UNFAMILIAR when every try with it was refused (it is TRIED), marked a refused new member as "MAY HAVE SPREAD", counted each such action twice, and took an address that was only ever turned away before the incident as a usual one afterwards.
- Now the entries of the start give no event where the same file holds the outcome of the operation. The entries of one operation are told by their `operationId`, or else by their `correlationId` with the same operation, resource and caller. Both forms of the log are read this way, the one from the command line and the API and the one Azure writes to storage. The IDs are not kept.
- A start whose outcome is not in the same file stays an event, because something was begun, and still reads as an action that went through. Export the whole time in one file.
- The logs of GitHub, AWS and Google Cloud write an action once and are read as before.

Changed: an activity record keeps less that could be a secret.

- A record of activity is a file a team keeps and passes on. It already refused a token, a private key, a password in a web address and `name=value` where the name says the value is a secret. It still kept a value behind a colon, the key of a storage account, a long number in hexadecimal and a key with little variety in it. Each is now taken out of a log when it is read (`[removed]` stands in its place), and a record that holds one is refused by `mad-act keyuse`, which says the line and the text and repeats nothing of it.
- A value goes when its name says it is a secret and a sign gives it to the name: `password: ...`, `"password":"..."`, `password:...`, `--password ...`, and with an equals sign under more names than before (`AccountKey=...`, `pwd=...`, `pass=...`, `keyMaterial=...`). A name with only a space after it stays, because that is how the record names a secret (`secret prod/payments-db`); the timeline leaves such a name out.
- A number of 32 characters or more in hexadecimal goes, because many keys and the password of a trap key are written so. It stays behind `sha256:` and the like, and as the name of an entry. A commit and a hash in the name of a file go with it.
- A key that changes between capitals, small letters and digits less often than a random one is taken out too (the secret key in AWS's documentation was kept), and so is a key of 32 characters or more written in small letters and digits alone, or in capitals and digits alone.
- The same holds for the list of exposed keys: an account written with one of these is refused.
- The made-up logs give the record they gave, and the expected files of the timeline and of the key-use report are unchanged. Two entries of a log whose names something was removed from are no longer taken for one entry.
- Not covered: a password that only a space parts from its name (`password hunter2`), one under a name that has none of the words, and a secret of no known shape that is shorter than a key: under 40 characters with capitals, small letters and digits in it, under 32 otherwise.

Fixed: two ways a value could get past what the timeline leaves out.

- The timeline and the report of `mad-act keyuse` leave out what follows a word that says a secret comes next (`password: ...`, `clientSecret ...`). A field that programs write in one word with more after that word did not count. What followed `secretBinary`, `clientSecretBase64`, `apiTokenV2` or `accessTokenExpiresAt` in an action, an account or a resource was printed, unless it was shaped like a known key. Such a name counts now: a word that begins with a small letter is taken apart where a capital begins its next word.
- A value joined to its name by an `@` was printed too (`apiToken@...`), because an address is one name. An `@` now ends a name like any other sign, unless the name of a host follows it. `deploy-key@acme-prod.iam.gserviceaccount.com` is kept whole as before.
- A name that begins with a capital is the name of a product or a role and is not taken apart. `Microsoft.KeyVault/vaults/...` and the session of the role `AWSReservedSSO_SecretsReader_...` stay whole, and so does the key ring in `keyRings/...`.
- Only what is printed of a text changes. Which actions are listed, the answers for the keys, the exit status and the expected files of the made-up record are as they were. In the timeline, two accounts that differ only in what is now removed are compared as one, as with `password: ...` before.
- Not covered: the same field with a capital first or all in capitals or small letters (`SecretBinary`, `SECRETBINARY`), which reads like the name of a role, and a value behind an `@` that reads like the name of a host. More is cut than before in one way: a name such as `tokenRefresher` or `ciTokenBroker` now says that a secret comes next, so a project of that name loses its name and a role of that name its session.

New: whether an action that is kept apart is one its account did before.

- "As before" is said of the account and the address. A build that pushes code every day and makes a key for the first time after the incident began was kept apart as "as before" like its pushes. Each action that is kept apart now says whether the log shows the same operation by the same account before the incident: `operation_before_the_incident` as JSON, with "done before", "not done before" or "nothing earlier to compare with".
- Printed, an operation its account never did is marked "FIRST TIME" under the action, and the first lines of the report say how many there are. The others say that the log shows the operation before the incident too.
- The account is compared without regard to capitals and to the session of a role, the operation by its whole name, from any address. Only what went through before the incident counts: a refused try does not, and neither does what an address did after it used a trap key.
- It decides nothing else. Which actions are lines, what is said of each source, the answers for the keys and the exit status of `mad-act keyuse` are as they were, and the action is still not called suspicious. It is one of three fixed texts and holds nothing from a log.
- What it does not tell: a log that begins shortly before the incident does not show what a build does once a month, so "FIRST TIME" is a reason to look and no finding; and what an operation was done to is not compared.

Changed: the printed reports say which actions are from outside the time given.

- The first lines of the timeline and of the key-use report say "since" the time given for the incident and "checked to" the end of the time to check, and count every action that is listed. Some of those are from outside that time: an address that used a trap key is judged from that moment on, also before the time given, and an action in the record from after the end is judged like the others.
- When actions that stand out are from before the time given, the first lines now say how many, and that the theft began earlier. An exposed key says "Used 2 times since the incident began, and 1 time before the time given for it, from an address that had used a trap key" where it said "Used 3 times since the incident began", and names its uses before the incident as its other uses.
- When actions in the report, lines or kept apart, are from after the end of the time to check, the first lines say how many, and that nothing shows that nothing else was done then.
- Only the printed words change, and only for a record that holds such actions. What is judged, what is listed, every answer, the JSON and the exit status are as they were.

New: the kinds that spread an attack, among the actions that do not stand out.

- The timeline listed a new key, a new member, a code push and a package release only when the action stood out. An action of such a kind that was done after the incident began by an account and from an address the log shows before, or that could not be compared for want of anything earlier, was counted as before and shown nowhere. It is now kept apart from the timeline: `could_spread_not_listed` as JSON, and "Of a kind that spreads an attack, and not in the timeline" at the end of the printed timeline and of the report of `mad-act keyuse`, each action with its kind, why it is no line, and in the key-use report the exposed key it was done with.
- It is a finding of its own. Which actions are lines of the timeline, what is said of each source, the state of the report, the answers of the key-use check and the exit status of `mad-act keyuse` are as they were, and such an action is not called suspicious: a build pushes code every day, and so does malware on a build machine.
- An action is kept apart for the whole name of one of the 66 operations on the list, in its own log. A name that only reads like one (`iam:CreateAccessKeys`, `iam:DeleteAccessKey`, `git.push` in the log of AWS) is of no kind. A refused action is kept apart as "tried, and refused", and a refusal before the incident makes no address and no account familiar. `mad-act keyuse` counts an entry once however often its log is given.
- What it does not tell: whether such an action was the build's or a thief's; an operation that is not on the list, or that a log writes under another name; and a release on npm or PyPI, which no log holds. An action in the logs from after `--until` is kept apart too. It has been tried on made-up logs only.
- Tests added for it: actions left out for every reason there is, refused operations, names that only read like an operation, and events that are there twice. The expected files of the timeline and of the key-use report are unchanged.

Fixed in `mad-act serve`:

- Its first line names an address that opens the page. With `--addr 0.0.0.0:8321`, which the container uses, it said `http://[::]:8321/`; it now gives `http://127.0.0.1:8321/` for the computer it runs on and says that the port is open at every address of that computer.
- A page that breaks off is answered with "The page could not be written", and the log says what broke without the address the request came from. Before, the line came from the web server underneath, which names that address, against what the first page promises.

## 0.2.0 (2026-11-29)

The second release. It adds three commands for what comes after a scan has found something: how to replace the secrets that were in reach, a page that shows how far the response has got, and a web page on which anyone can check a public project. It also fixes the mistakes that the first run on a real attack showed.

New: `mad-act guide`, how to replace a secret.

- `mad-act guide NAME ...` says how to replace a secret, going by its name, in four steps: cancel the old value where it was issued, make a new one, store it in GitHub, and look for use of the old one. There are 23 guides, among them AWS, Google Cloud, Azure, Cloudflare, npm, PyPI, Docker Hub, GitHub, Stripe, Slack and HashiCorp Vault, and a general one for each other kind of secret. A guide for one provider names that provider's own page as its source.
- Every task of `mad-act tasks` holds the guides for the secrets of its project, with the command that stores each new value. Issues opened by an earlier version are brought up to date by the next `tasks --open`.
- `--guides` adds the guides to the end of the report of `check`, `feed` and `scan`. Without it the report names the `mad-act guide` command to run.
- In `--json`, each secret to replace has its guide under `how_to_replace`.

New: `mad-act dashboard`, where the response stands.

- `mad-act dashboard owner ...` scans and writes one page of HTML: the open incidents, the projects each one reached with what was found and what is done, the secrets in reach with whether each is replaced, and how to replace them. The page is one file that loads nothing from the network and runs no script. `--out file` writes it to a file.

New: `mad-act serve`, the public checker.

- `mad-act serve` runs a web page on your own computer on which a public project on GitHub is named and checked against every incident the tool knows. It reads only what anyone can read: a project that is not public is answered like one that does not exist, and the names and dates of stored secrets are never asked for. Each check has limits on time, size and how many run at once, and its copy of the project is deleted when it ends.
- `--per-visitor 5` lets one visitor start five checks an hour and answers the next with how long to wait. Behind a proxy, `--visitor-header NAME` names the request header in which the proxy gives the visitor's address. The address is kept in memory for an hour and is never written to the log.
- The log gives the counts once a minute and when the checker stops: checks started, answered and not, and how often a visitor was turned away.
- The repository holds what it takes to host the page: a [Dockerfile](https://github.com/balaji87-z/mad-act/blob/main/Dockerfile) that builds the checker with git into a container that runs as a user of its own, with limits set for strangers and a small machine, and [render.yaml](https://github.com/balaji87-z/mad-act/blob/main/render.yaml), which hosts that container on Render's free plan. The checker is not online yet, and no container is published: [the README](https://github.com/balaji87-z/mad-act#hosting-the-checker) says how to build and host it.

Fixed, after the test on a real attack: the scan was run on 90 public projects around the keyv and cacheable attack of August 2026, and every finding was checked by hand. Of the ten findings of the first run, five were right, three were false alarms, one overstated what had happened and one exposure was missed. The full account is in [real-test/README.md](https://github.com/balaji87-z/mad-act/blob/main/real-test/README.md).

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

How far it has been tested: besides the planted organisation of 0.1.0, the scan has now been run on projects that a real attack reached, as described above. The checker was tried on public projects of several sizes, on this computer and in a container held to the size of a small free host, where a check takes one to five minutes. It has not been hosted, and the tool has not yet been run by an organisation on its own projects during an attack.

To install it, download the file for your system below and unpack it. `checksums.txt` lists the SHA-256 of each download. On a Mac, download with `curl`, or run `xattr -d com.apple.quarantine mad-act` once after a download with a browser.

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
