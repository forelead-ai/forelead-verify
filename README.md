# forelead-verify

forelead-verify checks a file that a Forelead server handed out, on your own
computer. It re-computes every hash and every passkey signature in the file
and compares them with what the file's owner gave you. Then it says, one line
per check, what it proved and what it could not.

It reads three kinds of file:

- **An audit export**: the events a workspace recorded, in order, with the
  records people signed and their passkey signatures.
- **A signed audit export**: an audit export inside the signature of the
  server that made it.
- **A change bundle**: what was recorded about one change to the code before
  it was merged, signed by the server that recorded it.

It never changes a file. It comes as a command for Linux, macOS and Windows,
and as one web page that does the same checks on one file in your browser.

The verifier makes no network connections. Its own code uses no network
package. The network code that its passkey library brings in is never called:
a test checks this, with a call-graph analysis of each build, that nothing
reaches a function that sends a request, looks up a name, listens, or starts
a program. Run `go test ./...` to see it. The web page also tells the browser
to refuse every request it might make.

If you want to see that for yourself, turn your network off before you run it.

## What you need from the owner

The file alone cannot prove much: whoever could change the file could also
change anything that travels with it. So you need three things from the
owner, over a channel you already trust and never with the file (a signed
message, their published security page, read out on a call):

1. **The address their people sign in at.** Passkeys are made for one site,
   and a signature only counts for that site. You give it twice: the host
   name (the "relying party ID", for example `forelead.example`) and the full
   address (the "origin", for example `https://forelead.example`).
2. **The signer list.** A JSON file that lists the passkeys the owner trusts
   and whose they are. For a change bundle or a signed audit export it must
   also name the public half of the server's own key (the "instance key").
   The server signs with the private half. Lists come in three formats:
   `forelead-signers-v1`; `forelead-signers-v2`, which can name instance keys;
   and `forelead-signers-v3`, which also names the workspace and when each
   passkey was enrolled and revoked.
3. **The saved heads** (audit exports only). Each event's hash covers the
   event before it, so the newest event's number and hash, written
   `SEQUENCE:HASH`, pin the whole trail up to that point. This is the "head".
   The owner keeps heads over time somewhere the server cannot change them.
   Give the newest one with `-head` (`SEQUENCE:HASH`, or the hash alone), or
   the whole list with `-heads FILE` (one `SEQUENCE:HASH` per line). Text
   after a space on the same line is a note, such as the date the head was
   saved. A note may not hold a hash or anything that looks like another head:
   the tool then refuses the file with exit code 2, so that a second head on a
   line is never skipped.

Without the list and the heads, the tool can only say the file agrees with
itself. Its result then says NOT ANCHORED, and a forger who rewrote the whole
file would get the same lines.

## What it checks

For an audit export:

- every event is unchanged since it was recorded, and each links to the one
  before it;
- the trail starts at the workspace's first event, and ends at the head you
  gave, so nothing was cut off the end;
- every record's content is the content that was signed;
- every signature was made with a passkey from your signer list, for that site,
  over that record and its meaning (for example "merge:approved");
- every signature the trail records is in the file;
- with a `forelead-signers-v3` list: the list is for this workspace, each
  signature was made while its passkey was in force, and the list agrees with
  the trail about each passkey;
- for a signed audit export: the server's signature over the export, checked
  with the instance key from your signer list, so an export changed after
  signing fails. An export that is not in a signed envelope gets a NOT CHECKED
  line that says so, and so does an export in parts when none of its parts is
  signed. When some parts are signed and others are not, each unsigned part is
  a FAIL, with or without `-strict`.

For a change bundle:

- the server's signature over the whole bundle, with the instance key from
  your signer list, so a bundle changed after signing fails;
- the same event, record and passkey checks as for an export, for what the
  bundle holds;
- that the bundle agrees with itself about the change: the commit that merged
  is the commit that was checked, the approval to merge is a passkey signature
  on the version of the task that was checked, the results of the automatic
  checks match their digest, and every record the change rests on is there.

## What it does not check

- **Whether the server's operator recorded the truth.** The server's signature
  shows which key made the bundle or signed export and that nobody changed it
  since. It does not show that what was recorded happened.
- **Anything the file does not hold.** The code itself, and what only the
  code host knows: who made each commit, the reviews and comments, which
  commit landed on the main branch.
- **Whether your signer list and heads are the owner's.** That rests on the
  channel you got them from.
- **Events after the newest head you gave.** Nothing outside the file vouches
  for them; the tool says NOT ANCHORED.
- **When something really happened.** A signature's time is the server's
  clock when it recorded the signature.
- **That nothing about the change was left out.** A change bundle holds a pick
  of the events about the change, and of its decision boards. Only the
  server's signature vouches that none was left out.
- **That the approver was allowed to approve.** The server applies that rule,
  and the bundle cannot show it.
- **Whether a signer worked on the change.** An export can hold a signed
  setting that whoever worked on a change can't sign its merge. The tool checks
  the setting and where it stands in the trail. Whether a signer had worked on
  the change is the server's word.
- **That the checked commit is the one the approver looked at.** The passkey
  signs a version of the task. The link from that version to a commit is the
  server's record.
- **The signatures of the machine that ran the automatic checks.** The bundle
  carries them, on the check results and on the records of each run. This tool
  does not check them.
- **Whether a passkey was revoked when it signed**, unless your signer list
  has dates (`forelead-signers-v3`). With a list without dates, this tool does
  not check it.
- **What kind of authenticator made a passkey.** The tool checks the
  signature, not the device that made it or how that device is protected.

A change bundle ends with NOT CHECKED lines that list these and other gaps for
that file, so that a pass is not read as more than it is.

## How to read the result

Each line is one check, under a heading such as `-- signatures --`, and starts
with one of five words:

| Word | What it means |
| --- | --- |
| PASS | Re-computed from the file and it matches, and it matches your signer list or head where the line says so. |
| FAIL | The file does not match what was recorded, or does not match your signer list or head. The line says what. |
| NOT PROVED | The data needed is missing from the file, so the check could not be made. The line proves nothing. |
| NOT ANCHORED | Nothing outside the file was there to compare with. The file may agree with itself, but a forger who rewrote the whole file would get the same line. |
| NOT CHECKED | Something no check here covers, said so that a pass is not read as more than it is. It is never a failure, and it is not counted. |

Some PASS lines report what the server recorded, not something the tool can
re-compute. In a change bundle, the review verdict and the acceptance check
are a model's judgement, and the commit that merged is the server's record;
those lines say so. A PASS there means the record is in the file and
unchanged, not that the judgement was right.

The last line counts the first four kinds and gives the verdict:

```
RESULT: 8 PASS, 0 FAIL, 0 NOT PROVED, 0 NOT ANCHORED: nothing failed, and nothing was left unproved or unanchored; the NOT CHECKED lines say what no check here covers
```

The verdict is one of these:

| Verdict | What it means |
| --- | --- |
| `nothing failed, and nothing was left unproved or unanchored` | The clean result. |
| `nothing failed; read the NOT PROVED and NOT ANCHORED lines for what this does not show` | Not a pass. Some checks could not be made, or had nothing to compare with. |
| `FAILED: this export does not match what Forelead recorded` (or `this bundle`) | At least one line is a FAIL. |
| `FAILED under -strict: some checks are not proved or not anchored` | No line is a FAIL, but you asked for a strict check and something was left open. |

When the report has NOT CHECKED lines and the exit code is 0, the verdict ends
with `; the NOT CHECKED lines say what no check here covers`, as above.

The exit code is 0 when nothing failed, 1 when something failed, and 2 when
the command was used wrongly or a file could not be used (it is missing, too
large, or not a valid signer list or list of heads), or when the files given
cannot be the parts of one export. It is also 2, with "no result for or against
the file", when a complete file says it has a Forelead format with a higher
number than this version knows. Check it with the newest version then: 2 is
never a pass. With `-print-signers`, a file whose signers cannot be taken out
ends with 1. NOT PROVED and NOT ANCHORED never count as
a pass, but on their own they exit 0. **Use `-strict`**: then they exit 1 too.
Use it for an export of the whole trail and for a change bundle. An export of
only some of the trail (a date range that does not start at the first event,
or that ends before the head) cannot pass it; there, read each line that is
not a PASS.

A line says "signed by NAME (signer list)" only when the passkey checked out
with that person's key in your list. Any other name on a line is the file's
word ("the export calls the signer ...") or the name your list gives for a
key, and proves nothing about who signed. Names and other text from the file
are printed with control characters escaped, so a hostile file cannot drive
your terminal.

## Running it

From the `examples` directory (see the worked example below):

```
forelead-verify -rp-id forelead.example -origin https://forelead.example \
  -signers example-signers.json -head "$(cat example-head.txt)" -strict example-export.json
```

- `-rp-id ID` and `-origin URL`: the address the owner's people sign in at.
  Both are required.
- `-signers FILE`: the owner's signer list.
- `-head SEQUENCE:HASH` (or the hash alone), or `-heads FILE`: the head, or
  the saved heads. For audit exports only: a change bundle holds a pick of
  events, not a whole trail.
- `-strict`: also fail on NOT PROVED and NOT ANCHORED.
- `forelead-verify -print-signers FILE` prints the signers a file names, in the
  signer list format, marked unverified. It is for an owner who is making a
  list. A list copied from the file you are checking proves nothing. For a
  change bundle the list includes the instance key the bundle carries. For a
  signed audit export it names passkeys only (`forelead-signers-v1`): to check
  that export, the owner adds the instance's public key, confirmed some other
  way, in a `forelead-signers-v2` or `forelead-signers-v3` list.

An audit export too large for one file comes in parts, named
`...-part-1-of-3.json` and so on. Give all the parts in one run, in any
order, with the same options. The tool first prints a line such as
`JOINED: N files checked as one export of events A to B`, then checks them as
one export. It also holds each part to what that part says of itself, so some
FAIL lines name a file. Files that cannot be the parts of one export are
refused with exit code 2 and a line that says why.

The tool does not check how many parts there should be, from the file names
or from anything in the files. Without a head, a missing last part looks like
a range that ends early: the events after the last part you gave are NOT
PROVED, so `-strict` fails. Against the head you give, the trail ends before
that head, which is a FAIL.

The web page, `forelead-verify-VERSION.html`, does the same checks on one
file. Open it in a browser, choose the file, fill in the address, and give the
signer list and the head or the saved heads. An export in parts is checked
with the command.

## The worked example

The `examples` directory holds a made-up workspace (`ws-example`, signer
"Example Approver", keys made for the example only), its signer lists and
heads, a signed audit export, a change bundle, and copies of each that were
tampered with. Run these from that directory.

### An audit export

```
forelead-verify -rp-id forelead.example -origin https://forelead.example \
  -signers example-signers.json -head "$(cat example-head.txt)" -strict example-export.json
```

This exits 0, and its last line begins `RESULT: 8 PASS, 0 FAIL, 0 NOT
PROVED, 0 NOT ANCHORED`. It has two NOT CHECKED lines: the file is not in a
signed envelope, and this list format has no dates. Run the same command on
each tampered copy:

| File | What was done | What the tool says |
| --- | --- | --- |
| `broken-record-changed.json` | The signed record was edited. | FAIL: its content does not match its content hash, and the signature signs other content. |
| `broken-other-key.json` | The approval was made again with another passkey. | FAIL: signed with a different key from the one the signer list gives for Example Approver. |
| `broken-approval-missing.json` | The approval was taken out. | FAIL: the trail records that signature, but the export leaves it out. |
| `broken-trail-cut.json` | The last event was cut off, and the file's own head changed to match. | FAIL: the trail ends at event 4, but the head you gave is event 5. |

Now leave out the signer list and the head:

```
forelead-verify -rp-id forelead.example -origin https://forelead.example broken-other-key.json
```

The forged key now passes, beside two NOT ANCHORED lines: the keys and names
came from the file, and the end of the trail was not compared with anything.
It exits 0 with `nothing failed; read the NOT PROVED and NOT ANCHORED lines`.
With `-strict` it exits 1. This is why you need the list and the head.

### An audit export with a dated signer list

```
forelead-verify -rp-id forelead.example -origin https://forelead.example \
  -signers example-signers-v3.json -head "$(cat example-head-dated.txt)" -strict example-export-dated.json
```

This exits 0, and its last line begins `RESULT: 12 PASS, 0 FAIL, 0 NOT PROVED,
0 NOT ANCHORED`. Its lines say the list is for this workspace, the signature
was made while the passkey was in force, and the trail records the download of
this list. Two tampered lists fail it:

| List | What was done | What the tool says |
| --- | --- | --- |
| `broken-signers-v3-revoked.json` | The passkey is listed as revoked before the signature was made. | FAIL: made at or after the passkey was revoked. NOT PROVED: nothing in the file says when it was revoked. |
| `broken-signers-v3-other-workspace.json` | The list names another workspace. | FAIL: a list vouches only for the passkeys of its own workspace. |

### An audit export in parts

`example-export-part-1-of-3.json`, `example-export-part-2-of-3.json` and
`example-export-part-3-of-3.json` are one export in three parts, and
`example-head-parts.txt` is the head when the last part was made.

```
forelead-verify -rp-id forelead.example -origin https://forelead.example \
  -signers example-signers-v3.json -head "$(cat example-head-parts.txt)" -strict \
  example-export-part-3-of-3.json example-export-part-1-of-3.json example-export-part-2-of-3.json
```

This starts `JOINED: 3 files checked as one export of events 1 to 9` and exits
0, and its last line begins `RESULT: 12 PASS, 0 FAIL, 0 NOT PROVED, 0 NOT
ANCHORED`, whatever the order of the files. Two sets of files are refused,
with exit code 2:

| Files | What was done | What the tool says |
| --- | --- | --- |
| Parts 1 and 3 | Part 2 was left out. | Events 4 to 6 are in none of the files: a part is missing, or the events were left out. |
| Parts 1 and 3 with `broken-part-2-of-3-other-workspace.json` | Part 2 was taken from another workspace's trail. | The parts of one export are all of one workspace. |

### A signed audit export

`example-signed-export.json` is `example-export.json` inside the server's
signature. `example-signers.json` names no instance key and
`example-signers-v3.json` names none either, so use `example-signers-v2.json`:

```
forelead-verify -rp-id forelead.example -origin https://forelead.example \
  -signers example-signers-v2.json -head "$(cat example-head.txt)" -strict example-signed-export.json
```

This exits 0, and its last line begins `RESULT: 9 PASS, 0 FAIL, 0 NOT PROVED,
0 NOT ANCHORED`. The extra PASS is the server's signature, checked with the
instance's public key in the list. Run the same command on each tampered copy;
each exits 1:

| File | What was done | What the tool says |
| --- | --- | --- |
| `broken-signed-export-changed.json` | The signed record was edited after the export was signed. | FAIL: the export is not what the instance key signed, the record's content does not match its content hash, and the signature signs other content. |
| `broken-signed-export-other-key.json` | The export was signed again with another instance key. | FAIL: signed with an instance key that is not in the signer list. |
| `broken-signed-export-no-signature.json` | The server's signature was taken out of the envelope. | FAIL: the export has no instance signature. |

`example-signed-export-part-1-of-3.json` to `-part-3-of-3.json` are the
three parts above, each part signed. With `example-signers-v2.json`,
`-head "$(cat example-head-parts.txt)"` and `-strict`, the three parts exit
0, and the last line begins `RESULT: 11 PASS, 0 FAIL, 0 NOT PROVED, 0 NOT
ANCHORED`. There is one PASS line for the signature on each part.

### A change bundle

```
forelead-verify -rp-id forelead.example -origin https://forelead.example \
  -signers example-signers-v2.json -strict example-change-bundle.json
```

This exits 0, and its last line begins `RESULT: 19 PASS, 0 FAIL, 0 NOT PROVED,
0 NOT ANCHORED`, after the NOT CHECKED lines that say what the bundle cannot
show. Each tampered copy also fails the first check, the server's signature,
because the bundle is no longer what the instance key signed:

| File | What was done | What the tool says |
| --- | --- | --- |
| `broken-change-record-changed.json` | The task record was edited. | FAIL: its content does not match its content hash. NOT PROVED: the checks tied to that task version were not made. |
| `broken-change-approval-missing.json` | The approval to merge was taken out. | FAIL: no "merge:approved" signature on the checked task version. |
| `broken-change-other-commit-merged.json` | Another commit is named as merged. | FAIL: the commit that merged is not the commit that was checked. |
| `broken-change-check-result-changed.json` | A passed check was changed to skipped. | FAIL: the results of the automatic checks do not match their digest. |
| `broken-change-verdict-changed.json` | The recorded review verdict was edited. | FAIL: the event was changed after it was recorded. |

The tests make the same runs on a freshly generated example and check the
lines these tables sum up.

## Getting the tool

Each release has these files, and a `SHA256SUMS` file with the checksum of
each:

- `forelead-verify-VERSION-linux-amd64`, `-linux-arm64`, `-darwin-amd64`,
  `-darwin-arm64`, `-windows-amd64.exe` and `-windows-arm64.exe`: the
  command. Rename it to `forelead-verify` (or `forelead-verify.exe`) if you
  like.
- `forelead-verify-VERSION.html`: the web page.
- `LICENSE`, `NOTICE` and `THIRD_PARTY_NOTICES`: the licence of forelead-verify,
  its copyright, and the licences of the code the command and the page include.

Check a download against its line in `SHA256SUMS`:

```
sha256sum -c --ignore-missing SHA256SUMS                             # Linux
shasum -a 256 forelead-verify-VERSION-darwin-arm64                   # macOS
certutil -hashfile forelead-verify-VERSION-windows-amd64.exe SHA256  # Windows
```

On macOS and Windows, compare the printed checksum with the file's line in
`SHA256SUMS`. A checksum from the same page as the download shows the download
is whole, not who made it, and the files are not signed. To be sure of what
you run, rebuild the release yourself and compare (below), or build from the
source.

macOS may refuse to open a downloaded program that Apple has not seen. You can
allow it in System Settings, or build it yourself.

To build the command from the source with Go installed:

```
CGO_ENABLED=0 go install github.com/forelead-ai/forelead-verify/cmd/forelead-verify@VERSION
```

## Rebuilding a release to the same bytes

A release is made so that a rebuild gives the same files, byte for byte. These
are the steps. You need `git`, a shell, an official build of the Go release
named on the `toolchain` line of `go.mod` (a build patched by a system's
package manager may give other bytes), and the modules `go.sum` names: in your
module cache, or fetched over the network. If your Go is another release, the
Go command fetches that one. The script ignores your `go env -w` settings and
sets `GOTOOLCHAIN` itself, so a proxy setting must be in the environment, for
example `GOPROXY=... sh release.sh VERSION`.

Check the files out unchanged. The tree's `.gitattributes` tells git not to
change line ends, so `git clone` keeps them. If you copy the files some other
way, keep their line ends as they are: the scripts do not run with Windows
line ends, and the examples would not compare.

```
git clone https://github.com/forelead-ai/forelead-verify
cd forelead-verify
git checkout VERSION
sh release.sh VERSION
```

In a git checkout, `release.sh` refuses a tree whose files are not exactly
those of the commit tagged VERSION: a changed, added or ignored file stops it.
It also runs `go mod verify`, so modules in your cache that differ from
`go.sum` stop it. It builds the six commands and the web page into
`../forelead-verify-VERSION`, beside the source, copies `LICENSE`, `NOTICE`
and `THIRD_PARTY_NOTICES` there, and writes `SHA256SUMS` over all of them.
Compare it with the release's own:

```
diff ../forelead-verify-VERSION/SHA256SUMS SHA256SUMS-from-the-release
```

No difference means you have the same files. The script fixes everything that
decides the bytes: the exact Go release; no C compiler (`CGO_ENABLED=0`); no
file paths of the building machine (`-trimpath`); no build ID, symbol table
or debug information (`-ldflags='-s -w -buildid='`); no build setting from
your environment or from `go env -w`; the module path; and the version, which
names the files and is shown at the foot of the web page. It builds
everything twice, each time from an empty build cache, and stops if the two
builds differ. It also stops if the `examples` directory is not what the code
makes.

The files are plain, not packed in archives, because archives record times.

## Testing it

```
go test ./...
```

This runs every check above on the worked example, and the tests that keep
the tool to itself: it imports nothing outside these packages but the passkey
library and the modules that library needs, no network entry point is
reachable in any build, and the web page made no request in the runs the test
drives. The web page test needs Node.js; without it, that test is skipped.

## Licence

Apache License 2.0: see `LICENSE` and `NOTICE`. `THIRD_PARTY_NOTICES` holds
the licences of the Go runtime and of the modules the command and the web page
include; the web page carries the same text.
