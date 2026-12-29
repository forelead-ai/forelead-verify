package auditexport

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	chTask = "task-1"
	chRepo = "example/repo"
	chPR   = 7
)

var (
	chCommit = strings.Repeat("c", 40)
	chOlder  = strings.Repeat("b", 40)
)

// changeFixture builds a change bundle's payload on a real audit chain. Its
// keys are made when the test runs; nothing here is stored.
type changeFixture struct {
	t        testing.TB
	p        ChangePayload
	prev     *Event
	passkey  *ecdsa.PrivateKey // the one passkey that signs every record
	instance ed25519.PrivateKey
	// Sequence numbers of the events finish writes, for tests that edit them.
	riskAt, acceptedAt, verdictAt, mergeAt, movedAt, checksAt uint64
	mergeExtra                                                map[string]any
	signerExtra, signedExtra                                  map[string]any
}

func newChange(t testing.TB) *changeFixture {
	t.Helper()
	passkey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, instance, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &changeFixture{t: t, passkey: passkey, instance: instance, p: ChangePayload{Format: ChangeFormat, WorkspaceID: "ws-1", Origin: origin, ExportedAt: "2026-11-30T12:00:00Z",
		Events: []Event{}, Records: []Record{}, SupportingRecords: []Record{}, Signatures: []Signature{}, RunManifests: []RunManifest{},
		Change: Change{TaskID: chTask, Repository: chRepo, PRNumber: chPR, Links: []string{}, Boards: []ChangeBoard{}}}}
}

// event appends one event to the chain and to the bundle. skip appends one the
// bundle leaves out, as a real pick does.
func (f *changeFixture) event(kind string, payload any) uint64 {
	f.t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		f.t.Fatal(err)
	}
	n := 1
	if f.prev != nil {
		n = int(f.prev.Sequence) + 1
	}
	e := nextEvent(f.t, f.prev, f.p.WorkspaceID, kind, string(raw), time.Date(2026, 11, 1, 0, n, 0, 0, time.UTC))
	f.prev, f.p.ChainHead = &e, Head{Sequence: e.Sequence, Hash: e.Hash}
	f.p.Events = append(f.p.Events, e)
	return e.Sequence
}

func (f *changeFixture) skip() {
	f.event("record.viewed", map[string]any{"recordId": "someone-elses"})
	f.p.Events = f.p.Events[:len(f.p.Events)-1]
}

func hashOf(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

// record adds a record version with the event that recorded it. With a
// meaning it is signed by the passkey and goes in records; without one it
// goes in supportingRecords.
func (f *changeFixture) record(id string, version int, content, meaning string) Record {
	f.t.Helper()
	rec := Record{RecordID: id, Version: version, ContentHash: hashOf(content), Canonical: content}
	switch {
	case id == chTask && version == 1:
		f.event("task.created", map[string]any{"taskId": id, "version": version, "contentHash": rec.ContentHash})
	case id == chTask:
		f.event("task.refresh.started", map[string]any{"taskId": id, "version": version, "contentHash": rec.ContentHash})
	default:
		f.event("record.created", map[string]any{"recordId": id, "version": version, "contentHash": rec.ContentHash})
	}
	if meaning == "" {
		f.p.SupportingRecords = append(f.p.SupportingRecords, rec)
		return rec
	}
	sig := fmt.Sprintf("sig-%s-%d", id, version)
	f.p.Records = append(f.p.Records, rec)
	f.p.Signatures = append(f.p.Signatures, Signature{SignatureID: sig, RecordID: id, Version: version, ContentHash: rec.ContentHash, SignerID: "u1", PrintedName: "Ada", Meaning: meaning,
		SignedAt: "2026-11-01T00:00:00Z", Assertion: assertionBy(f.t, f.passkey, id, version, rec.ContentHash, meaning)})
	signed := map[string]any{"recordId": id, "version": version, "contentHash": rec.ContentHash, "signatureId": sig}
	if id == chTask {
		maps.Copy(signed, f.signedExtra)
	}
	f.event("record.signed", signed)
	f.p.Signatures[len(f.p.Signatures)-1].SignedAt = f.p.Events[len(f.p.Events)-1].OccurredAt // one clock reading, as the product writes them
	return rec
}

func taskContent(sources string, extra string) string {
	return `{"baseCommit":"` + strings.Repeat("a", 40) + `","brief":"Add the thing","contract":{"acceptance":["it works"]},"derivedFrom":[` + sources + `]` + extra + `}`
}

func source(kind string, rec Record, role string) string {
	return fmt.Sprintf(`{"contentHash":%q,"id":%q,"kind":%q,"role":%q,"version":%d}`, rec.ContentHash, rec.RecordID, kind, role, rec.Version)
}

// verdict appends one review verdict statement for a commit of the task.
func (f *changeFixture) verdict(commit, said string) uint64 {
	return f.event(ReviewVerdictKind, map[string]any{"taskId": chTask, "commit": commit, "verdict": said})
}

// finish writes the statements, the merge and the stored evidence for the
// checked version, and names them in the change. accepted is the version the
// acceptance check ran on. Before the merge it stores one clean review verdict
// for the checked commit; reviewed, when given, runs there instead and says
// itself what the bundle names as the verdict.
func (f *changeFixture) finish(checked Record, commit string, accepted CheckedVersion, reviewed ...func(f *changeFixture)) {
	f.t.Helper()
	c := &f.p.Change
	c.Checked = CheckedVersion{Version: checked.Version, TaskHash: checked.ContentHash, Commit: commit}
	bind := func(v CheckedVersion, more map[string]any) map[string]any {
		more["taskId"], more["version"], more["taskHash"], more["commit"] = chTask, v.Version, v.TaskHash, v.Commit
		return more
	}
	f.skip()
	f.riskAt = f.event("task.risk_classes.recorded", bind(c.Checked, map[string]any{"riskClasses": []map[string]any{{"class": "migrations", "files": []string{"migrations/1.sql"}}}}))
	f.acceptedAt = f.event("task.acceptance_check.reported", bind(accepted, map[string]any{"status": "checked", "items": []map[string]any{{"number": 1, "item": "it works", "result": "met", "reason": "a test shows it"}}}))
	c.ReviewVerdict = ChangeVerdict{Statement: VerdictNotStored}
	if len(reviewed) > 0 {
		reviewed[0](f)
	} else {
		f.verdictAt = f.event(ReviewVerdictKind, bind(c.Checked, map[string]any{"verdict": "no blocking issues", "basis": "derived"}))
		c.ReviewVerdict = ChangeVerdict{Stored: true, Verdict: "no blocking issues", EventSequence: f.verdictAt, Events: []uint64{f.verdictAt}}
	}
	merge := map[string]any{"taskId": chTask, "version": checked.Version, "commit": commit, "action": "merge", "result": "merged", "repository": chRepo, "prNumber": chPR}
	for k, v := range f.mergeExtra {
		merge[k] = v
	}
	maps.Copy(merge, f.signerExtra)
	f.mergeAt = f.event("task.merge.attempted", merge)
	f.movedAt = f.event("task.transitioned", map[string]any{"taskId": chTask, "sequence": 9, "from": "in_review", "to": "merged"})
	f.skip()
	f.checksAt = f.event("task.checks.recorded", map[string]any{"taskId": chTask, "repository": chRepo, "prNumber": chPR, "outcome": "merged", "head": commit,
		"commits": []map[string]any{{"commit": commit, "history": "read", "failed": []map[string]any{{"check": "lint", "result": "passed on the same commit"}}}}})
	c.Merged = MergedCommit{Commit: commit, Source: MergedByEvent, EventSequence: f.mergeAt}
	c.Statements = ChangeStatements{Risk: f.riskAt, Acceptance: f.acceptedAt, CheckHistory: f.checksAt}
	evidence := fmt.Sprintf(`{"commit":%q,"results":[{"name":"test","scope":"unit","status":"passed"}],"runnerId":"runner-1","taskHash":%q,"taskVersion":%d}`, commit, checked.ContentHash, checked.Version)
	f.p.GateResults = &GateResults{DeliveryRunnerID: "runner-1", DeclarationSHA256: hashOf("declaration"), Evidence: evidence, EvidenceSHA256: hashOf(evidence)}
	manifest := `{"jobId":"job-1","taskId":"` + chTask + `"}`
	f.p.RunManifests = []RunManifest{{ContentHash: hashOf(manifest), Canonical: manifest, Signature: strings.Repeat("ab", 64), SignedByRunner: "runner-1", Commits: []string{commit}}}
}

// completeChange is a merged task with every kind of evidence: a
// requirement, a decision behind it, a board with a signed answer, the merge
// approval, every statement, a stored clean verdict, gate results and a run
// manifest.
func completeChange(t testing.TB) *changeFixture { return completeChangeOf(t, newChange(t)) }

// completeChangeOf is completeChange built on f, which may already hold events.
func completeChangeOf(t testing.TB, f *changeFixture) *changeFixture {
	t.Helper()
	board := f.record("board-1", 1, `{"derivedFrom":[],"kind":"decision-board","taskId":"`+chTask+`","title":"Which store"}`, "")
	answer := f.record("answer-1", 1, `{"boardHash":"`+board.ContentHash+`","boardRecordId":"board-1","boardVersion":1,"derivedFrom":[`+source("decision-board", board, "answer")+`],"kind":"decision-answer"}`, "decision:answered")
	prd := f.record("prd-1", 1, `{"derivedFrom":[`+source("decision-answer", answer, "decision")+`],"kind":"prd","requirements":[{"id":"R-001"}]}`, "plan:approved")
	task := f.record(chTask, 1, taskContent(source("prd-requirement", prd, "requirement:R-001"), ""), "merge:approved")
	f.p.Change.Approval = ChangeApproval{SignatureID: "sig-" + chTask + "-1", Version: 1}
	f.p.Change.Boards = []ChangeBoard{{RecordID: "board-1", Answers: []string{"answer-1"}}}
	f.p.Change.Decisions = DecisionsRecorded
	f.finish(task, chCommit, CheckedVersion{Version: 1, TaskHash: task.ContentHash, Commit: chCommit})
	return f
}

// plainChange is a merged task with no source and no board.
func plainChange(t testing.TB) *changeFixture { return plain(t, taskContent("", "")) }

// plain is plainChange with the task's content given, and with what is
// stored as the review verdict before the merge when reviewed is given.
func plain(t testing.TB, content string, reviewed ...func(f *changeFixture)) *changeFixture {
	t.Helper()
	f := newChange(t)
	task := f.record(chTask, 1, content, "merge:approved")
	f.p.Change.Approval = ChangeApproval{SignatureID: "sig-" + chTask + "-1", Version: 1}
	f.p.Change.Decisions = DecisionsNone
	f.finish(task, chCommit, CheckedVersion{Version: 1, TaskHash: task.ContentHash, Commit: chCommit}, reviewed...)
	return f
}

// carriedChange is a task whose approval is on version 1 and whose version 2
// only merged a newer base: the approval and the acceptance result are carried.
func carriedChange(t testing.TB) *changeFixture {
	return carried(t, taskContent("", `,"refresh":{"sourceVersion":1}`))
}

// carried is carriedChange with the content of version 2 given, and with what
// is stored as the review verdict before the merge when reviewed is given.
func carried(t testing.TB, second string, reviewed ...func(f *changeFixture)) *changeFixture {
	t.Helper()
	f := newChange(t)
	one := f.record(chTask, 1, taskContent("", ""), "merge:approved")
	two := f.record(chTask, 2, second, "")
	f.record("link-1", 1, fmt.Sprintf(`{"derivedFrom":[],"kind":"task-refresh-link","newBase":%q,"newCommit":%q,"newHash":%q,"newVersion":2,"oldCommit":%q,"oldHash":%q,"oldVersion":1,"taskId":%q}`,
		strings.Repeat("d", 40), chCommit, two.ContentHash, chOlder, one.ContentHash, chTask), "")
	f.p.Change.Approval = ChangeApproval{SignatureID: "sig-" + chTask + "-1", Version: 1}
	f.p.Change.Links = []string{"link-1"}
	f.p.Change.Decisions = DecisionsNone
	f.finish(two, chCommit, CheckedVersion{Version: 1, TaskHash: one.ContentHash, Commit: chOlder}, reviewed...)
	f.p.RunManifests[0].Commits = []string{chOlder}
	return f
}

// seal signs the payload with the fixture's instance key.
func (f *changeFixture) seal() []byte {
	f.t.Helper()
	payload, err := json.Marshal(f.p)
	if err != nil {
		f.t.Fatal(err)
	}
	format := f.p.Format
	if !changeFormat(format) {
		format = ChangeFormat
	}
	env, err := sign(format, string(payload), f.instance)
	if err != nil {
		f.t.Fatal(err)
	}
	raw, _ := json.Marshal(env)
	return raw
}

// edited is the payload as it is now under the signature of signed: a file
// changed after the instance signed it.
func (f *changeFixture) edited(signed []byte) []byte {
	f.t.Helper()
	var env ChangeEnvelope
	if err := json.Unmarshal(signed, &env); err != nil {
		f.t.Fatal(err)
	}
	payload, _ := json.Marshal(f.p)
	env.Payload = string(payload)
	raw, _ := json.Marshal(env)
	return raw
}

func (f *changeFixture) instanceKey() InstanceKey {
	return InstanceKey{Role: InstanceRole, Origin: origin, PublicKey: hex.EncodeToString(f.instance.Public().(ed25519.PublicKey))}
}

// options is the owner's published list: the passkey and the instance key.
func (f *changeFixture) options() Options {
	a := f.p.Signatures[0].Assertion
	return Options{RPID: rp, Origin: origin, Signers: []Signer{{Name: "Example Approver", CredentialID: a.CredentialID, PublicKey: a.PublicKey}}, InstanceKeys: []InstanceKey{f.instanceKey()}}
}

func (f *changeFixture) listFile() []byte {
	o := f.options()
	raw, _ := json.Marshal(SignerList{Format: SignersFormatV2, Signers: o.Signers, InstanceKeys: o.InstanceKeys})
	return raw
}

func (f *changeFixture) eventAt(sequence uint64) *Event {
	for i := range f.p.Events {
		if f.p.Events[i].Sequence == sequence {
			return &f.p.Events[i]
		}
	}
	f.t.Fatalf("no event %d in the fixture", sequence)
	return nil
}

// said is the report as "STATUS text" lines.
func said(r Report) string {
	var b strings.Builder
	for _, l := range r.Lines {
		b.WriteString(l.Status + " " + l.Text + "\n")
	}
	return b.String()
}

// moment is how a result line names the merge of this fixture. In these
// fixtures the merge event comes before the task's move to merged, so it is
// the earliest record of the merge; a change merged on the code host has only
// the move.
func (f *changeFixture) moment() string {
	if f.p.Change.Merged.Source == MergedByChecks {
		return fmt.Sprintf("the task moved to merged (event %d)", f.movedAt)
	}
	return fmt.Sprintf("the instance recorded the merge (event %d)", f.mergeAt)
}

// at writes the fixture's merge moment into expected lines.
func (f *changeFixture) at(want ...string) []string {
	out := make([]string, len(want))
	for i, w := range want {
		out[i] = strings.ReplaceAll(w, "before the merge", "before "+f.moment())
	}
	return out
}

func wantLines(t *testing.T, got string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(got, w) {
			t.Fatalf("want %q in:\n%s", w, got)
		}
	}
}

// fixedNotChecked are the lines every bundle that parses gets, pass or fail.
var fixedNotChecked = []string{
	"NOT CHECKED who made each commit:", "NOT CHECKED anything only the code host holds:", "NOT CHECKED which commit landed on the base branch:",
	"NOT CHECKED the operator's honesty: the instance signature proves this bundle came from the holder of the instance key and was not changed since; it proves nothing about whether an operator of that instance recorded the truth",
	"NOT CHECKED that these events are in the workspace's audit trail", "NOT CHECKED that no decision board was left out:",
	"NOT CHECKED that the checked commit is the one the approver looked at:", "NOT CHECKED that the signer was allowed to approve the merge:",
	"NOT CHECKED the runner's signatures on the gate results and the run manifests:",
	"NOT CHECKED a build or a release: this is a merge record, and nothing links it to a build or a release yet",
}

func TestChangeBundlePassesStrict(t *testing.T) {
	for name, build := range map[string]func(testing.TB) *changeFixture{"with a requirement, a decision and a board": completeChange, "with nothing behind it": plainChange, "with a carried approval": carriedChange} {
		t.Run(name, func(t *testing.T) {
			f := build(t)
			raw := f.seal()
			var env any
			_ = json.Unmarshal(raw, &env)
			indented, _ := json.MarshalIndent(env, "", "    ")
			for _, file := range [][]byte{raw, indented} { // re-indenting the file changes nothing
				out, err := Verify(file, Input{RPID: rp, Origin: origin, Signers: f.listFile(), Strict: true})
				got := said(Report{Lines: out.Lines})
				if err != nil || out.Code != 0 || out.Fail != 0 || out.NotProved != 0 || out.NotAnchored != 0 || !out.ChangeBundle ||
					out.Verdict != "nothing failed, and nothing was left unproved or unanchored; the NOT CHECKED lines say what no check here covers" {
					t.Fatalf("%v %+v\n%s", err, out.Summary(), got)
				}
				wantLines(t, got, fixedNotChecked...)
				wantLines(t, got, "PASS signed by instance key "+f.instanceKey().PublicKey+" (signer list, role: instance at "+origin+")",
					`PASS merge approval: signature sig-task-1-1 is on task`, "PASS the commit that merged is the commit that was checked ("+chCommit+"), by merge event",
					`PASS review verdict: "no blocking issues", stored as event`, "PASS check results: the gate results of runner runner-1", "PASS 1 run manifests: content hash re-computed; 1 carry a runner signature")
				if strings.Contains(got, "not anchored") || strings.Contains(got, "are not in this export") {
					t.Fatalf("a pick of events must say nothing about gaps or the ends of the trail:\n%s", got)
				}
			}
		})
	}
	f := completeChange(t)
	wantLines(t, said(CheckWith(f.seal(), f.options())),
		`PASS decision board board-1: answered, "decision:answered" signature sig-answer-1-1`,
		"PASS 3 records stand behind this change (1 requirements, 1 decision answers named as sources): each is in the bundle with the content hash its user names",
		"PASS 4 record versions: the trail records each with the content hash in this file")
}

// Every tamper case, in one table. "edited" is the file
// changed after signing, which also fails the instance signature. "re-signed"
// is the same change signed again with the listed instance key: the plain
// reason must not lean on the signature. Cases marked onlyEdited cannot be
// re-signed (the change is to the envelope, outside the signed text).
func TestChangeBundleTamperingFailsWithPlainReason(t *testing.T) {
	notSigned := "FAIL the bundle is not what the instance key signed"
	for name, c := range map[string]struct {
		build      func(testing.TB) *changeFixture
		mutate     func(f *changeFixture)
		envelope   func(env map[string]any)
		want       []string
		onlyEdited bool
		never      []string // reasons that would be false for this case
	}{
		"a changed record": {mutate: func(f *changeFixture) {
			r := &f.p.Records[len(f.p.Records)-1]
			r.Canonical = strings.Replace(r.Canonical, "Add the thing", "Add another thing", 1)
		}, want: []string{"FAIL record task-1 version 1: its content does not match its content hash", "so the signed content is not the content in this file",
			"FAIL task version: the bundle does not hold version 1 of task task-1 with content that matches content hash",
			"NOT PROVED the merge approval, the statements, the gate results, the run manifests, the review verdict and the records behind the change were not checked: each is tied to the checked task version"},
			never: []string{"is not in the file", "linked to no commit", "merge approval: no"}},
		"a removed signature": {mutate: func(f *changeFixture) { f.p.Signatures = f.p.Signatures[:len(f.p.Signatures)-1] },
			want: []string{"FAIL the audit trail records signature sig-task-1-1 on record task-1 version 1, but the export leaves that signature out", `FAIL merge approval: no "merge:approved" signature on task task-1 version 1 is in the bundle`}},
		"a changed check result (check history)": {mutate: func(f *changeFixture) {
			e := f.eventAt(f.checksAt)
			e.Payload = strings.Replace(e.Payload, `"failed":[{"check":"lint","result":"passed on the same commit"}]`, `"failed":[]`, 1)
		}, want: []string{"(task.checks.recorded): its contents do not match its hash, so it was changed after it was recorded", "FAIL check results: event "}},
		"a changed check result (gate results)": {mutate: func(f *changeFixture) {
			f.p.GateResults.Evidence = strings.Replace(f.p.GateResults.Evidence, `"status":"passed"`, `"status":"failed"`, 1)
		}, want: []string{"FAIL check results: the gate results do not match their digest, so they were changed"}},
		"a changed review verdict (stored)": {mutate: func(f *changeFixture) {
			e := f.eventAt(f.verdictAt)
			e.Payload = strings.Replace(e.Payload, `"basis":"derived"`, `"basis":"reported"`, 1)
		}, want: []string{"(task.review_verdict.recorded): its contents do not match its hash", "FAIL review verdict: event "}},
		"a changed review verdict (stored, the bundle's own word for it)": {mutate: func(f *changeFixture) { f.p.Change.ReviewVerdict.Verdict = "could not verify" },
			want: []string{`FAIL review verdict: the bundle says the verdict stored before the merge is "could not verify" by event`}},
		"a changed review verdict (not stored)": {build: notStoredChange, mutate: func(f *changeFixture) { f.p.Change.ReviewVerdict.Statement = "no blocking issues" },
			want: []string{`FAIL review verdict: the line was changed; a bundle with no stored verdict says exactly "verdict read from the code host, not stored"`}},
		"a merged commit that differs from the checked commit": {mutate: func(f *changeFixture) { f.p.Change.Merged.Commit = chOlder },
			want: []string{"FAIL the commit that merged (" + chOlder + ") is not the commit that was checked (" + chCommit + "): the checks and the approval in this bundle are about a different commit",
				"NOT PROVED the check history and the review verdict were not checked: each is tied to the merge, and what this file says about the merge failed the check above"},
			never: []string{"is not in the file", "do not say that", "FAIL review verdict", "FAIL check results"}},
		"an event added": {mutate: func(f *changeFixture) {
			last := f.p.Events[len(f.p.Events)-1]
			f.p.Events = append(f.p.Events, Event{Sequence: last.Sequence + 1, OccurredAt: last.OccurredAt, Kind: "task.transitioned", Payload: `{"taskId":"task-1","to":"done"}`, PrevHash: last.Hash, Hash: strings.Repeat("0", 64)})
		}, want: []string{"(task.transitioned): its contents do not match its hash", "does not fit the end of the trail the bundle reports"}},
		"an event's neighbour replaced": {mutate: func(f *changeFixture) { f.eventAt(f.mergeAt + 1).PrevHash = strings.Repeat("0", 64) },
			want: []string{"does not link to event"}},
		"the instance signature removed": {envelope: func(env map[string]any) { env["instanceSignature"] = map[string]any{} }, onlyEdited: true,
			want: []string{"FAIL the instance signature is malformed, or its algorithm"}},
		"a field the format does not have": {envelope: func(env map[string]any) { env["note"] = "x" }, onlyEdited: true,
			want: []string{"FAIL the file is not a valid change bundle:"}},
		"the file relabelled inside": {mutate: func(f *changeFixture) { f.p.Format = Format },
			want: []string{`FAIL the file says it is forelead-change-bundle-v1 and its signed content says "forelead-audit-export-v1"`}},
	} {
		for _, resign := range []bool{false, true} {
			if resign && c.onlyEdited {
				continue
			}
			t.Run(fmt.Sprintf("%s, re-signed %v", name, resign), func(t *testing.T) {
				build := c.build
				if build == nil {
					build = completeChange
				}
				f := build(t)
				signed := f.seal()
				if c.mutate != nil {
					c.mutate(f)
				}
				raw := f.edited(signed)
				if resign {
					raw = f.seal()
				}
				if c.envelope != nil {
					var env map[string]any
					_ = json.Unmarshal(raw, &env)
					c.envelope(env)
					raw, _ = json.Marshal(env)
				}
				r := CheckWith(raw, f.options())
				got := said(r)
				for _, w := range f.at(c.want...) {
					if strings.HasPrefix(w, "NOT PROVED ") && !strings.Contains(got, w) || !strings.HasPrefix(w, "NOT PROVED ") && !strings.Contains(strings.Join(r.Failures, "\n"), strings.TrimPrefix(w, "FAIL ")) {
						t.Fatalf("want a line with %q in:\n%s", w, got)
					}
				}
				for _, w := range c.never {
					if strings.Contains(got, w) {
						t.Fatalf("%q is not the reason, and the result says it:\n%s", w, got)
					}
				}
				if signedLine := strings.Contains(got, notSigned); c.mutate != nil && signedLine == resign && name != "the file relabelled inside" {
					t.Fatalf("re-signed %v, instance signature line present %v:\n%s", resign, signedLine, got)
				}
				if out, err := Verify(raw, Input{RPID: rp, Origin: origin, Signers: f.listFile()}); err != nil || out.Code != 1 {
					t.Fatalf("a tampered bundle must fail without -strict too: %v %+v", err, out.Summary())
				}
			})
		}
	}
}

// notStoredChange is a complete bundle for a task with no stored review verdict.
func notStoredChange(t testing.TB) *changeFixture {
	return plain(t, taskContent("", ""), func(*changeFixture) {})
}

// reviewedAs is a merged task with these verdicts stored for the merged commit
// before the merge, oldest first, and the bundle naming all of them.
func reviewedAs(t testing.TB, shown string, decides int, said ...string) *changeFixture {
	return plain(t, taskContent("", ""), func(f *changeFixture) {
		v := ChangeVerdict{Stored: true, Verdict: shown}
		for _, word := range said {
			v.Events = append(v.Events, f.verdict(chCommit, word))
		}
		v.EventSequence = v.Events[decides]
		f.p.Change.ReviewVerdict = v
	})
}

// support is the supporting record with this id, for tests that edit it.
func (f *changeFixture) support(id string) *Record {
	for i := range f.p.SupportingRecords {
		if f.p.SupportingRecords[i].RecordID == id {
			return &f.p.SupportingRecords[i]
		}
	}
	f.t.Fatalf("no supporting record %s in the fixture", id)
	return nil
}

// rewrite changes a record's content and gives it the content hash of the new content.
func rewrite(r *Record, old, new string) {
	r.Canonical = strings.Replace(r.Canonical, old, new, 1)
	r.ContentHash = hashOf(r.Canonical)
}

// dropEvent takes one event out of the bundle (the chain keeps it).
func (f *changeFixture) dropEvent(sequence uint64) {
	for i, e := range f.p.Events {
		if e.Sequence == sequence {
			f.p.Events = append(f.p.Events[:i:i], f.p.Events[i+1:]...)
		}
	}
}

func TestChangeBundleInstanceKeyComesFromTheList(t *testing.T) {
	f := completeChange(t)
	raw := f.seal()
	o := f.options()
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	otherKey := InstanceKey{Role: InstanceRole, Origin: origin, PublicKey: hex.EncodeToString(other.Public().(ed25519.PublicKey))}
	elsewhere := f.instanceKey()
	elsewhere.Origin = "https://copy.example"
	key := f.instanceKey().PublicKey
	moved := completeChange(t) // a bundle from a copy of the instance, whose own key is also listed
	moved.p.Origin = "https://copy.example"
	for name, c := range map[string]struct {
		raw    []byte
		o      Options
		want   string
		strict int
	}{
		"no list":                       {raw, Options{RPID: rp, Origin: origin}, "NOT ANCHORED the instance signature matches the key in the file, and a forged file can carry its own key; give -signers with a forelead-signers-v2 list that names the instance key", 1},
		"a v1 list":                     {raw, Options{RPID: rp, Origin: origin, Signers: o.Signers}, "FAIL signed with instance key " + key + ", which is not in the signer list", 1},
		"a v2 list with another key":    {raw, Options{RPID: rp, Origin: origin, Signers: o.Signers, InstanceKeys: []InstanceKey{otherKey}}, "FAIL signed with instance key " + key + ", which is not in the signer list", 1},
		"the key listed for elsewhere":  {raw, Options{RPID: rp, Origin: origin, Signers: o.Signers, InstanceKeys: []InstanceKey{elsewhere}}, "FAIL the signer list gives instance key " + key + " for the instance at https://copy.example, and you are checking for " + origin, 1},
		"a bundle from another origin":  {moved.seal(), Options{RPID: rp, Origin: origin, Signers: moved.options().Signers, InstanceKeys: moved.options().InstanceKeys}, "FAIL the bundle says it came from the instance at https://copy.example, and you are checking for " + origin, 1},
		"the list the owner published":  {raw, o, "PASS signed by instance key " + key, 0},
		"listed beside a second key":    {raw, Options{RPID: rp, Origin: origin, Signers: o.Signers, InstanceKeys: []InstanceKey{otherKey, f.instanceKey()}}, "PASS signed by instance key " + key, 0},
		"a malformed key in the list":   {raw, Options{RPID: rp, Origin: origin, Signers: o.Signers, InstanceKeys: []InstanceKey{{Role: InstanceRole, Origin: origin, PublicKey: "0a"}}}, "FAIL signer list: instance key 1: publicKey must be 64 lowercase hex characters", 1},
		"a person's role in the list":   {raw, Options{RPID: rp, Origin: origin, Signers: o.Signers, InstanceKeys: []InstanceKey{{Role: "Ada", Origin: origin, PublicKey: key}}}, `FAIL signer list: instance key 1 has role "Ada", and the only role is "instance"`, 1},
		"a key listed with no origin":   {raw, Options{RPID: rp, Origin: origin, Signers: o.Signers, InstanceKeys: []InstanceKey{{Role: InstanceRole, PublicKey: key}}}, "FAIL signer list: instance key 1 has no origin", 1},
		"the same key listed two times": {raw, Options{RPID: rp, Origin: origin, Signers: o.Signers, InstanceKeys: []InstanceKey{f.instanceKey(), f.instanceKey()}}, "FAIL signer list: instance key " + key + " is listed twice", 1},
	} {
		r := CheckWith(c.raw, c.o)
		got := said(r)
		open := len(r.Failures) + len(r.NotProved)
		if !strings.Contains(got, c.want) || (open > 0) != (c.strict == 1) {
			t.Errorf("%s: want %q and strict failing %v in:\n%s", name, c.want, c.strict == 1, got)
		}
		if strings.Contains(got, "PASS signed by instance key") != strings.HasPrefix(c.want, "PASS") {
			t.Errorf("%s: the instance key line passed when it should not:\n%s", name, got)
		}
	}
	// The same through Verify: without the owner's list a complete bundle fails strict and only strict.
	for strict, code := range map[bool]int{false: 0, true: 1} {
		if out, err := Verify(raw, Input{RPID: rp, Origin: origin, Strict: strict}); err != nil || out.Code != code || out.Fail != 0 || out.NotAnchored != 2 {
			t.Fatalf("strict %v: %v %s", strict, err, out.Summary())
		}
	}
}

func TestChangeBundleCarriedApproval(t *testing.T) {
	f := carriedChange(t)
	wantLines(t, said(CheckWith(f.seal(), f.options())),
		"PASS 1 link records lead from task version 2, the one checked, back to version 1",
		"PASS merge approval: signature sig-task-1-1 is on task version 1; version 2, the one checked, has the same card and the same sources",
		"NOT CHECKED that task version 2 has the same edits as version 1, the oldest version its links lead back to",
		"PASS acceptance check: event ", "for task version 1: checked, 1 of 1 items met")

	// Version 2 with another card: the passkey on version 1 does not cover it.
	f = carried(t, strings.Replace(taskContent("", `,"refresh":{"sourceVersion":1}`), "it works", "it mostly works", 1))
	wantLines(t, said(CheckWith(f.seal(), f.options())), "NOT PROVED task version 2 differs from version 1, which the approval signs, in its card or sources, and no passkey covers the difference")

	for name, c := range map[string]struct {
		mutate func(f *changeFixture)
		want   string
	}{
		"the link names another commit": {func(f *changeFixture) {
			l := &f.p.SupportingRecords[1]
			l.Canonical = strings.Replace(l.Canonical, chCommit, strings.Repeat("e", 40), 1)
			l.ContentHash = hashOf(l.Canonical)
		}, "FAIL the links in the bundle do not lead from task version 2 back to version 1"},
		"the link is left out": {func(f *changeFixture) { f.p.Change.Links = []string{} },
			`FAIL merge approval: no "merge:approved" signature on task task-1 version 1 is in the bundle, or the bundle's links do not lead back to that version`},
		"the approval is said to be on the checked version": {func(f *changeFixture) { f.p.Change.Approval.Version = 2 },
			`FAIL merge approval: no "merge:approved" signature on task task-1 version 2 is in the bundle`},
		"a newer version has its own acceptance result": {func(f *changeFixture) {
			f.event("task.acceptance_check.reported", map[string]any{"taskId": chTask, "version": 2, "taskHash": f.p.Change.Checked.TaskHash, "commit": chCommit, "status": "did not run", "reason": "the runner stopped"})
		}, "FAIL acceptance check: the bundle shows the result of task version 1, but version 2 has its own"},
	} {
		f := carriedChange(t)
		c.mutate(f)
		if got := said(CheckWith(f.seal(), f.options())); !strings.Contains(got, c.want) {
			t.Errorf("%s: want %q in:\n%s", name, c.want, got)
		}
	}
	// A newer version skipped only because it merged a newer base does not hide the earlier result.
	f = carriedChange(t)
	f.event("task.acceptance_check.reported", map[string]any{"taskId": chTask, "version": 2, "taskHash": f.p.Change.Checked.TaskHash, "commit": chCommit, "status": "skipped", "reason": AcceptanceRefreshReason})
	if r := CheckWith(f.seal(), f.options()); len(r.Failures)+len(r.NotProved) != 0 {
		t.Fatalf("a refresh skip on the newer version:\n%s", said(r))
	}
}

func TestChangeBundleNoDecisionRecorded(t *testing.T) {
	f := plainChange(t)
	out, err := Verify(f.seal(), Input{RPID: rp, Origin: origin, Signers: f.listFile(), Strict: true})
	got := said(Report{Lines: out.Lines})
	if err != nil || out.Code != 0 {
		t.Fatalf("%v %s\n%s", err, out.Summary(), got)
	}
	wantLines(t, got, "PASS no decision recorded for this change: no record behind the checked task version names a decision, and the bundle lists no decision board for the task")
	for _, l := range out.Lines {
		if l.Status != "PASS" && strings.Contains(l.Text, "decision recorded") {
			t.Fatalf("no decision must not read as missing or failed: %s %s", l.Status, l.Text)
		}
	}

	for name, c := range map[string]struct {
		build  func(testing.TB) *changeFixture
		mutate func(f *changeFixture)
		want   string
	}{
		"says none, but a decision stands behind the requirements": {completeChange, func(f *changeFixture) { f.p.Change.Decisions, f.p.Change.Boards = DecisionsNone, []ChangeBoard{} },
			`FAIL the bundle says "no decision recorded for this change" about decisions behind this change, but its records say "recorded"`},
		"says recorded, but nothing names one": {plainChange, func(f *changeFixture) { f.p.Change.Decisions = DecisionsRecorded },
			`FAIL the bundle says "recorded" about decisions behind this change, but its records say "no decision recorded for this change"`},
		"a board that was never answered is not a decision": {unansweredChange, func(f *changeFixture) { f.p.Change.Decisions = DecisionsRecorded },
			`FAIL the bundle says "recorded" about decisions behind this change, but its records say "asked, not answered"`},
		"a board for another task": {unansweredChange, func(f *changeFixture) {
			b := &f.p.SupportingRecords[0]
			b.Canonical = strings.Replace(b.Canonical, `"taskId":"task-1"`, `"taskId":"task-2"`, 1)
			b.ContentHash = hashOf(b.Canonical)
			f.eventAt(1).Payload = "{}"
		}, "FAIL decision board board-1 is not in the bundle or is not a board for task task-1"},
	} {
		f := c.build(t)
		c.mutate(f)
		if got := said(CheckWith(f.seal(), f.options())); !strings.Contains(got, c.want) {
			t.Errorf("%s: want %q in:\n%s", name, c.want, got)
		}
	}
	// The third state: asked, not answered. It passes strict and says so.
	f = unansweredChange(t)
	r := CheckWith(f.seal(), f.options())
	if got := said(r); len(r.Failures)+len(r.NotProved) != 0 || !strings.Contains(got, "PASS decision board board-1 was raised for this task; the bundle lists no answer for it, and no record in the file answers it") || strings.Contains(got, "PASS no decision recorded") {
		t.Fatalf("asked, not answered:\n%s", got)
	}
}

// unansweredChange has a board raised for the task and no answer.
func unansweredChange(t testing.TB) *changeFixture {
	f := newChange(t)
	f.record("board-1", 1, `{"derivedFrom":[],"kind":"decision-board","taskId":"`+chTask+`"}`, "")
	task := f.record(chTask, 1, taskContent("", ""), "merge:approved")
	f.p.Change.Approval = ChangeApproval{SignatureID: "sig-" + chTask + "-1", Version: 1}
	f.p.Change.Boards = []ChangeBoard{{RecordID: "board-1", Answers: []string{}}}
	f.p.Change.Decisions = DecisionsUnanswered
	f.finish(task, chCommit, CheckedVersion{Version: 1, TaskHash: task.ContentHash, Commit: chCommit})
	return f
}

func TestChangeBundleSourceLeftOutFails(t *testing.T) {
	f := completeChange(t)
	// The requirements record names the answer; take the answer, its signature and its events out, and sign again.
	f.p.Records = f.p.Records[1:]
	f.p.Signatures = f.p.Signatures[1:]
	f.dropEvent(2)
	f.dropEvent(3)
	f.p.Change.Boards = []ChangeBoard{}
	wantLines(t, said(CheckWith(f.seal(), f.options())), "FAIL record prd-1 version 1 names decision-answer answer-1 version 1 as its source, and the bundle leaves it out")

	// The same record under another content hash is not "left out": the line says what the file holds.
	f = completeChange(t)
	named := f.p.Records[0].ContentHash
	f.p.Records[0].Canonical = strings.Replace(f.p.Records[0].Canonical, `"kind":"decision-answer"`, `"kind":"decision-answer","note":"x"`, 1)
	f.p.Records[0].ContentHash = hashOf(f.p.Records[0].Canonical)
	got := said(CheckWith(f.seal(), f.options()))
	wantLines(t, got, "FAIL record prd-1 version 1 names decision-answer answer-1 version 1 with content hash "+named+" as its source, and the bundle holds that version with another content hash")
	if strings.Contains(got, "and the bundle leaves it out") {
		t.Fatalf("a record the file holds was called left out:\n%s", got)
	}
}

// Each kind of evidence an older task can lack: the line it gets, a pass
// without -strict and, where that evidence is expected, a failure with it.
func TestChangeBundleOlderTask(t *testing.T) {
	for name, c := range map[string]struct {
		build  func(testing.TB) *changeFixture
		mutate func(f *changeFixture)
		want   []string
		strict int
	}{
		"no gate results": {plainChange, func(f *changeFixture) { f.p.GateResults = nil }, []string{"NOT PROVED no gate results are stored for task version 1"}, 1},
		"no check history": {plainChange, func(f *changeFixture) { f.dropEvent(f.checksAt); f.p.Change.Statements.CheckHistory = 0 },
			[]string{"NOT PROVED check history not recorded for this task; that is not the same as no failures"}, 1},
		"no acceptance check": {plainChange, func(f *changeFixture) { f.dropEvent(f.acceptedAt); f.p.Change.Statements.Acceptance = 0 },
			[]string{"NOT PROVED acceptance check not recorded; that is not the same as all met"}, 1},
		"no risk statement": {plainChange, func(f *changeFixture) { f.dropEvent(f.riskAt); f.p.Change.Statements.Risk = 0 },
			[]string{"NOT PROVED risk classes not recorded for task version 1; that is not the same as no classes"}, 1},
		"no run manifest": {plainChange, func(f *changeFixture) { f.p.RunManifests = []RunManifest{} },
			[]string{"NOT PROVED no run manifest is stored for the checked commit or the commits it refreshes"}, 1},
		"run manifests that name their sessions": {plainChange, func(f *changeFixture) {
			for _, kind := range []string{"start", "repair"} {
				content := `{"apiVersion":"v2","jobId":"job-1","session":{"given":[{"kind":"repository-map","sha256":"` + hashOf("map") + `"}],"id":"` + kind + `","kind":"` + kind + `"},"taskId":"` + chTask + `"}`
				f.p.RunManifests = append(f.p.RunManifests, RunManifest{ContentHash: hashOf(content), Canonical: content, Signature: strings.Repeat("ab", 64), SignedByRunner: "runner-1", Commits: f.p.RunManifests[0].Commits})
			}
		}, []string{"PASS 3 run manifests: content hash re-computed; 3 carry a runner signature"}, 0},
		"a run manifest from before runs were signed": {plainChange, func(f *changeFixture) { f.p.RunManifests[0].Signature, f.p.RunManifests[0].SignedByRunner = "", "" },
			[]string{"PASS 1 run manifests: content hash re-computed; 0 carry a runner signature; 1 were stored before runs were signed"}, 0},
		"a statement filled in later": {plainChange, func(f *changeFixture) {
			f.dropEvent(f.riskAt)
			f.p.Change.Statements.Risk = f.event("task.risk_classes.backfilled", map[string]any{"taskId": chTask, "version": 1, "taskHash": f.p.Change.Checked.TaskHash, "commit": chCommit, "riskClasses": []any{}})
		}, []string{"(task.risk_classes.backfilled, filled in later) for task version 1"}, 0},
		"no stored review verdict": {notStoredChange, func(f *changeFixture) {},
			[]string{`NOT PROVED review verdict: none was stored before the merge for the commit that merged or a commit it refreshes; the bundle says "verdict read from the code host, not stored"`, "NOT CHECKED the review verdict: verdict read from the code host, not stored"}, 1},
		"a stored verdict that is not clean": {func(t testing.TB) *changeFixture { return reviewedAs(t, "could not verify", 0, "could not verify") }, func(f *changeFixture) {},
			[]string{`NOT PROVED review verdict: the verdict stored before the merge for commit ` + chCommit + ` is "could not verify" (event `}, 1},
		"a stored blocking verdict on a task that merged": {func(t testing.TB) *changeFixture {
			return reviewedAs(t, "blocking", 1, "no blocking issues", "blocking")
		}, func(f *changeFixture) {},
			[]string{`NOT PROVED review verdict: the verdict stored before the merge for commit ` + chCommit + ` is "blocking" (event `}, 1},
		"gate results that do not all say passed": {plainChange, func(f *changeFixture) {
			f.p.GateResults.Evidence = strings.Replace(f.p.GateResults.Evidence, `"status":"passed"`, `"status":"failed"`, 1)
			f.p.GateResults.EvidenceSHA256 = hashOf(f.p.GateResults.Evidence)
		}, []string{"NOT PROVED check results: the gate results of runner runner-1 for task version 1 at the checked commit match their digest, and they do not say what a merge needs (each gate passed, or skipped with its reason, and at least one passed): test failed"}, 1},
		"an acceptance check that says an item was not met": {plainChange, func(f *changeFixture) {
			f.dropEvent(f.acceptedAt)
			f.p.Change.Statements.Acceptance = f.event("task.acceptance_check.reported", map[string]any{"taskId": chTask, "version": 1, "taskHash": f.p.Change.Checked.TaskHash, "commit": chCommit, "status": "checked",
				"items": []map[string]any{{"number": 1, "item": "it works", "result": "not met"}, {"number": 2, "item": "it is fast", "result": "met"}}})
		}, []string{"for task version 1: checked, 1 of 2 items met; it is a model's judgement"}, 0},
		"a check history with a commit that was not read": {plainChange, func(f *changeFixture) {
			f.dropEvent(f.checksAt)
			f.p.Change.Statements.CheckHistory = f.event("task.checks.recorded", map[string]any{"taskId": chTask, "repository": chRepo, "prNumber": chPR, "outcome": "merged", "head": chCommit,
				"commits": []map[string]any{{"commit": chOlder, "history": "not known"}, {"commit": chCommit, "history": "read"}}})
		}, []string{"is the check history of pull request 7: 1 commits read, 0 checks failed at least once; 1 more commits were not read (1 not known, 0 left out), so it does not cover the whole pull request"}, 1},
		"a check history that left commits out": {plainChange, func(f *changeFixture) {
			f.dropEvent(f.checksAt)
			f.p.Change.Statements.CheckHistory = f.event("task.checks.recorded", map[string]any{"taskId": chTask, "repository": chRepo, "prNumber": chPR, "outcome": "merged", "head": chCommit, "commitsLeftOut": 25,
				"commits": []map[string]any{{"commit": chCommit, "history": "not known"}}})
		}, []string{"NOT PROVED check results: event ", "0 commits read, 0 checks failed at least once; the history of the commit that merged was not read (1 commits not known, 25 left out)"}, 1},
		"merged on the code host, no merge event": {plainChange, func(f *changeFixture) {
			f.dropEvent(f.mergeAt)
			f.p.Change.Merged = MergedCommit{Commit: chCommit, Source: MergedByChecks, EventSequence: f.checksAt}
		}, []string{"PASS the commit that merged is the commit that was checked (" + chCommit + "), by check history"}, 0},
		"an approval with no stored passkey proof": {plainChange, func(f *changeFixture) { f.p.Signatures[0].Assertion.Assertion = "" },
			[]string{"NOT PROVED merge approval: signature sig-task-1-1 has no verified passkey proof in the file, so the approval rests on the instance alone", "the passkey proof is missing from the file"}, 1},
		"a requirement with no stored signature": {completeChange, func(f *changeFixture) {
			f.p.SupportingRecords = append(f.p.SupportingRecords, f.p.Records[1])
			f.p.Records = append(f.p.Records[:1:1], f.p.Records[2:]...)
			f.p.Signatures = append(f.p.Signatures[:1:1], f.p.Signatures[2:]...)
			f.dropEvent(5)
		}, []string{`NOT PROVED prd-requirement prd-1 version 1, a source of record task-1 version 1, has no verified "plan:approved" signature in the bundle`}, 1},
		"a task written before sources were recorded": {func(t testing.TB) *changeFixture {
			return plain(t, strings.Replace(taskContent("", ""), `,"derivedFrom":[]`, "", 1))
		}, func(f *changeFixture) {}, []string{"NOT PROVED record task-1 version 1 has no list of sources (it was written before sources were recorded), so what stands behind it, a decision included, is not known"}, 1},
		"a record older than its trail event": {completeChange, func(f *changeFixture) { f.dropEvent(1) },
			[]string{"NOT PROVED record board-1 version 1: no event in the bundle records its content hash (a record older than those events has none), so that this version was recorded rests on the instance signature alone", "PASS 3 record versions: the trail records each"}, 1},
		"an old decision answer that names its board by a pin": {func(t testing.TB) *changeFixture {
			f := newChange(t)
			board := f.record("board-1", 1, `{"derivedFrom":[],"kind":"decision-board","taskId":"`+chTask+`"}`, "")
			f.record("answer-1", 1, `{"boardHash":"`+board.ContentHash+`","boardRecordId":"board-1","boardVersion":1,"kind":"decision-answer"}`, "decision:answered")
			task := f.record(chTask, 1, taskContent("", ""), "merge:approved")
			f.p.Change.Approval = ChangeApproval{SignatureID: "sig-" + chTask + "-1", Version: 1}
			f.p.Change.Boards, f.p.Change.Decisions = []ChangeBoard{{RecordID: "board-1", Answers: []string{"answer-1"}}}, DecisionsRecorded
			f.finish(task, chCommit, CheckedVersion{Version: 1, TaskHash: task.ContentHash, Commit: chCommit})
			return f
		}, func(f *changeFixture) {}, []string{`PASS decision board board-1: answered, "decision:answered" signature sig-answer-1-1`, "PASS 2 records stand behind this change"}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			f := c.build(t)
			c.mutate(f)
			raw := f.seal()
			out, err := Verify(raw, Input{RPID: rp, Origin: origin, Signers: f.listFile()})
			got := said(Report{Lines: out.Lines})
			if err != nil || out.Code != 0 || out.Fail != 0 {
				t.Fatalf("without -strict: %v %s\n%s", err, out.Summary(), got)
			}
			wantLines(t, got, f.at(c.want...)...)
			if out, _ := Verify(raw, Input{RPID: rp, Origin: origin, Signers: f.listFile(), Strict: true}); out.Code != c.strict {
				t.Fatalf("with -strict: exit %d, want %d\n%s", out.Code, c.strict, got)
			}
			// Missing evidence is never a pass: with a record whose sources nobody recorded, "no decision recorded" is not said as one.
			if strings.Contains(got, "has no list of sources") && strings.Contains(got, "PASS no decision recorded") {
				t.Fatalf("no decision recorded passed beside a record with no list of sources:\n%s", got)
			}
			if want := "nothing failed; read the NOT PROVED and NOT ANCHORED lines for what this does not show; the NOT CHECKED lines say what no check here covers"; c.strict == 1 && out.Verdict != want {
				t.Fatalf("without -strict the result must still point at the NOT CHECKED lines: %q", out.Verdict)
			}
		})
	}
}

func TestChangeBundleTrailMustAgreeWithItsRecords(t *testing.T) {
	f := completeChange(t)
	board := &f.p.SupportingRecords[0]
	board.Canonical = strings.Replace(board.Canonical, "Which store", "Which shop", 1)
	board.ContentHash = hashOf(board.Canonical)
	wantLines(t, said(CheckWith(f.seal(), f.options())), "FAIL record board-1 version 1: the trail records content hash ")
}

// A verdict is only ever an event of the one fixed kind, about the task,
// stored before the merge, for the commit that merged or one its links lead
// back to; every such statement for the commit shown has to be listed.
func TestChangeBundleStoredVerdictRules(t *testing.T) {
	names := func(f *changeFixture, seq uint64) {
		f.p.Change.ReviewVerdict = ChangeVerdict{Stored: true, Verdict: "no blocking issues", EventSequence: seq, Events: []uint64{seq}}
	}
	for name, c := range map[string]struct {
		build func(t testing.TB) *changeFixture
		want  string
	}{
		"another event about the task named as the verdict": {func(t testing.TB) *changeFixture {
			f := notStoredChange(t)
			names(f, f.riskAt)
			return f
		}, "FAIL review verdict: the bundle says the verdict stored before the merge is"},
		"a verdict for a commit that is not of this change named as the verdict": {func(t testing.TB) *changeFixture {
			return plain(t, taskContent("", ""), func(f *changeFixture) { names(f, f.verdict(chOlder, "no blocking issues")) })
		}, "FAIL review verdict: the bundle says the verdict stored before the merge is"},
		"a verdict of another task named as the verdict": {func(t testing.TB) *changeFixture {
			return plain(t, taskContent("", ""), func(f *changeFixture) {
				names(f, f.event(ReviewVerdictKind, map[string]any{"taskId": "task-2", "commit": chCommit, "verdict": "no blocking issues"}))
			})
		}, "FAIL review verdict: the bundle says the verdict stored before the merge is"},
		"a blocking verdict left off the list": {func(t testing.TB) *changeFixture {
			f := reviewedAs(t, "no blocking issues", 0, "no blocking issues", "blocking")
			f.p.Change.ReviewVerdict.Events = f.p.Change.ReviewVerdict.Events[:1]
			return f
		}, "is a review verdict stored before the merge for commit " + chCommit + ", and the bundle's list of them leaves it out"},
		"a blocking verdict listed, the clean one shown": {func(t testing.TB) *changeFixture {
			return reviewedAs(t, "no blocking issues", 0, "no blocking issues", "blocking")
		},
			`FAIL review verdict: the bundle says the verdict stored before the merge is "no blocking issues"`},
		"the right word, by a statement that does not say it": {func(t testing.TB) *changeFixture {
			return reviewedAs(t, "no blocking issues", 0, "could not verify", "no blocking issues")
		},
			`FAIL review verdict: the bundle says the verdict stored before the merge is "no blocking issues"`},
		"says none is stored while one is in the file": {func(t testing.TB) *changeFixture {
			f := plainChange(t)
			f.p.Change.ReviewVerdict = ChangeVerdict{Statement: VerdictNotStored}
			return f
		}, "FAIL review verdict: the bundle says none is stored, but event"},
		"says none is stored while an earlier commit of the change has one": {func(t testing.TB) *changeFixture {
			return carried(t, taskContent("", `,"refresh":{"sourceVersion":1}`), func(f *changeFixture) { f.verdict(chOlder, "no blocking issues") })
		}, "FAIL review verdict: the bundle says none is stored, but event"},
		// A statement written after the merge is not what the merge was decided on.
		"a clean verdict stored after the merge named as the verdict": {func(t testing.TB) *changeFixture {
			f := notStoredChange(t)
			names(f, f.verdict(chCommit, "no blocking issues"))
			return f
		}, "FAIL review verdict: the bundle says the verdict stored before the merge is"},
	} {
		f := c.build(t)
		if got := said(CheckWith(f.seal(), f.options())); !strings.Contains(got, f.at(c.want)[0]) || strings.Contains(got, "PASS review verdict") {
			t.Errorf("%s: want %q and no passing verdict line in:\n%s", name, c.want, got)
		}
	}

	// An earlier "could not verify" and a later clean one: the clean one is shown, both are carried.
	f := reviewedAs(t, "no blocking issues", 1, "could not verify", "no blocking issues")
	r := CheckWith(f.seal(), f.options())
	v := f.p.Change.ReviewVerdict
	if got := said(r); len(r.Failures)+len(r.NotProved) != 0 || !strings.Contains(got, fmt.Sprintf(`PASS review verdict: "no blocking issues", stored as event %d (task.review_verdict.recorded) before the instance recorded the merge (event %d), for the commit that merged; the bundle names 2 statements for that commit, and that none was left out rests on the instance signature; it is a model's judgement`, v.EventSequence, f.mergeAt)) {
		t.Fatalf("two statements:\n%s", got)
	}

	// A statement stored after the merge gets a line of its own. It is not
	// a pass, it does not fail strict, and it does not change what is shown.
	for name, c := range map[string]struct {
		build func(t testing.TB) *changeFixture
		late  string
		want  string
		open  int
	}{
		"blocking after a clean verdict": {plainChange, "blocking", `PASS review verdict: "no blocking issues", stored as event`, 0},
		"clean after none was stored":    {notStoredChange, "no blocking issues", `NOT PROVED review verdict: none was stored before the merge`, 1},
		"clean after a could not verify": {func(t testing.TB) *changeFixture { return reviewedAs(t, "could not verify", 0, "could not verify") }, "no blocking issues", `NOT PROVED review verdict: the verdict stored before the merge for commit ` + chCommit + ` is "could not verify"`, 1},
		"merged on the code host, then clean": {func(t testing.TB) *changeFixture {
			f := notStoredChange(t)
			f.dropEvent(f.mergeAt)
			f.p.Change.Merged = MergedCommit{Commit: chCommit, Source: MergedByChecks, EventSequence: f.checksAt}
			return f
		}, "no blocking issues", `NOT PROVED review verdict: none was stored before the merge`, 1},
	} {
		f := c.build(t)
		at := f.verdict(chCommit, c.late)
		r := CheckWith(f.seal(), f.options())
		got := said(r)
		late := fmt.Sprintf("NOT CHECKED a review verdict stored as event %d, after %s: %q for commit %s; it cannot be what the merge was decided on, so it is not counted", at, f.moment(), c.late, chCommit)
		if !strings.Contains(got, f.at(c.want)[0]) || !strings.Contains(got, late) || len(r.Failures) != 0 || len(r.NotProved) != c.open {
			t.Errorf("%s: want %q and %q, %d open lines, in:\n%s", name, c.want, late, c.open, got)
		}
	}
}

// When the commit that merged has no statement of its own, the verdict of
// the nearest earlier commit the links lead back to is the one shown, as the
// approval is carried.
func TestChangeBundleCarriedReviewVerdict(t *testing.T) {
	refresh := taskContent("", `,"refresh":{"sourceVersion":1}`)
	clean := func(f *changeFixture) {
		at := f.verdict(chOlder, "no blocking issues")
		f.p.Change.ReviewVerdict = ChangeVerdict{Stored: true, Verdict: "no blocking issues", EventSequence: at, Events: []uint64{at}}
	}
	f := carried(t, refresh, clean)
	out, err := Verify(f.seal(), Input{RPID: rp, Origin: origin, Signers: f.listFile(), Strict: true})
	got := said(Report{Lines: out.Lines})
	if err != nil || out.Code != 0 {
		t.Fatalf("a carried verdict must pass strict: %v %s\n%s", err, out.Summary(), got)
	}
	wantLines(t, got, fmt.Sprintf(`PASS review verdict: "no blocking issues", stored as event %d (task.review_verdict.recorded) before the instance recorded the merge (event %d), for commit %s of task version 1; the commit that merged has no statement of its own stored before that event, and version 2, the one that merged, is joined to that version by the bundle's link records with the same card and the same sources; the bundle names 1 statement for that commit, and that none was left out rests on the instance signature; it is a model's judgement`, f.p.Change.ReviewVerdict.EventSequence, f.mergeAt, chOlder),
		"NOT CHECKED that task version 2 has the same edits as version 1")
	if strings.Contains(got, VerdictNotStored) {
		t.Fatalf("a carried verdict was called not stored:\n%s", got)
	}
	t.Logf("result lines for a bundle whose verdict was carried across a refresh:\n%s\n%s", printed(out), out.Summary())

	for name, c := range map[string]struct {
		f    *changeFixture
		want string
	}{
		// The merged commit's own statement comes first, whatever it says: nothing is carried past it.
		"the merged commit has its own statement": {carried(t, refresh, func(f *changeFixture) {
			f.verdict(chOlder, "no blocking issues")
			at := f.verdict(chCommit, "could not verify")
			f.p.Change.ReviewVerdict = ChangeVerdict{Stored: true, Verdict: "could not verify", EventSequence: at, Events: []uint64{at}}
		}), `NOT PROVED review verdict: the verdict stored before the merge for commit ` + chCommit + ` is "could not verify"`},
		"the earlier verdict shown past the merged commit's own": {carried(t, refresh, func(f *changeFixture) {
			clean(f)
			f.verdict(chCommit, "could not verify")
		}), "FAIL review verdict: "},
		"version 2 has another card": {carried(t, strings.Replace(refresh, "it works", "it mostly works", 1), clean),
			`NOT PROVED review verdict: "no blocking issues" is stored (event `},
	} {
		if got := said(CheckWith(c.f.seal(), c.f.options())); !strings.Contains(got, c.f.at(c.want)[0]) || strings.Contains(got, "PASS review verdict") {
			t.Errorf("%s: want %q and no passing verdict line in:\n%s", name, c.want, got)
		}
	}
}

// printed is a result as the command line prints it.
func printed(out Outcome) string {
	var b strings.Builder
	group := ""
	for _, l := range out.Lines {
		if l.Group != group {
			group = l.Group
			fmt.Fprintf(&b, "-- %s --\n", group)
		}
		fmt.Fprintf(&b, "%-13s %s\n", l.Status, l.Text)
	}
	return b.String()
}

func TestChangeBundleAlwaysSaysWhatIsNotChecked(t *testing.T) {
	good, bad := completeChange(t), completeChange(t)
	signed := bad.seal()
	bad.p.Change.Merged.Commit = chOlder
	for name, raw := range map[string][]byte{"a good bundle": good.seal(), "a failing bundle": bad.edited(signed)} {
		f := good
		if name != "a good bundle" {
			f = bad
		}
		got := said(CheckWith(raw, f.options()))
		for _, w := range fixedNotChecked {
			if !strings.Contains(got, w) {
				t.Errorf("%s: want %q in:\n%s", name, w, got)
			}
		}
	}
}

func TestChangeBundleRefusesAHead(t *testing.T) {
	f := completeChange(t)
	raw := f.seal()
	if _, err := Verify(raw, Input{RPID: rp, Origin: origin, Signers: f.listFile(), Head: f.p.ChainHead.Hash}); err == nil || !strings.Contains(err.Error(), "cannot be compared with an end of the trail") {
		t.Fatalf("a head with a change bundle: %v", err)
	}
	o := f.options()
	o.Head = &f.p.ChainHead
	wantLines(t, said(CheckWith(raw, o)), "FAIL a change bundle holds a pick of events, not a whole trail")
}

func TestParseSignersV2(t *testing.T) {
	key := strings.Repeat("0a", 32)
	signers := `"signers":[{"name":"A","credentialId":"0a","publicKey":"0b"}]`
	entry := func(role, origin, key string) string {
		return fmt.Sprintf(`{"role":%q,"origin":%q,"publicKey":%q}`, role, origin, key)
	}
	good := `{"format":"forelead-signers-v2",` + signers + `,"instanceKeys":[` + entry("instance", origin, key) + `]}`
	l, err := ParseSigners([]byte(good))
	if err != nil || len(l.Signers) != 1 || len(l.InstanceKeys) != 1 || l.InstanceKeys[0] != (InstanceKey{Role: "instance", Origin: origin, PublicKey: key}) {
		t.Fatalf("good list: %+v %v", l, err)
	}
	if l, err := ParseSigners([]byte(`{"format":"forelead-signers-v2",` + signers + `}`)); err != nil || len(l.InstanceKeys) != 0 {
		t.Fatalf("a v2 list without instance keys: %+v %v", l, err)
	}
	for name, c := range map[string]struct{ in, want string }{
		"instance keys in a v1 list":   {strings.Replace(good, "v2", "v1", 1), "instanceKeys need format forelead-signers-v2"},
		"no signers":                   {`{"format":"forelead-signers-v2","signers":[],"instanceKeys":[` + entry("instance", origin, key) + `]}`, "no signers"},
		"a role that is not instance":  {strings.Replace(good, `"role":"instance"`, `"role":"owner"`, 1), `has role "owner"`},
		"no origin":                    {strings.Replace(good, origin, " ", 1), "has no origin"},
		"a short key":                  {strings.Replace(good, key, key[:62], 1), "publicKey must be 64 lowercase hex characters"},
		"a long key":                   {strings.Replace(good, key, key+"0a", 1), "publicKey must be 64 lowercase hex characters"},
		"an upper-case key":            {strings.Replace(good, key, strings.ToUpper(key), 1), "publicKey must be 64 lowercase hex characters"},
		"a key that is not hex":        {strings.Replace(good, key, strings.Repeat("zz", 32), 1), "publicKey must be 64 lowercase hex characters"},
		"a key listed twice":           {`{"format":"forelead-signers-v2",` + signers + `,"instanceKeys":[` + entry("instance", origin, key) + "," + entry("instance", "https://other.example", key) + `]}`, "is listed twice"},
		"a name on an instance key":    {strings.Replace(good, `"role":"instance"`, `"role":"instance","name":"Ada"`, 1), `unknown field "name"`},
		"an instance key as a signer":  {`{"format":"forelead-signers-v2","signers":[` + entry("instance", origin, key) + `]}`, `unknown field "role"`},
		"a format this tool never had": {strings.Replace(good, "v2", "v4", 1), `format is "forelead-signers-v4"`},
	} {
		if _, err := ParseSigners([]byte(c.in)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: want error containing %q, got %v", name, c.want, err)
		}
	}
}

func TestExportSignersListsTheInstanceKeyAsARole(t *testing.T) {
	f := completeChange(t)
	raw := f.seal()
	l, err := ExportSigners(raw)
	if err != nil || l.Format != SignersFormatV2 || l.Unverified == "" || len(l.Signers) != 1 || len(l.InstanceKeys) != 1 || l.InstanceKeys[0] != f.instanceKey() {
		t.Fatalf("%+v %v", l, err)
	}
	printed, _ := json.Marshal(l)
	if _, err := ParseSigners(printed); err == nil || !strings.Contains(err.Error(), `still marked "unverified"`) {
		t.Fatalf("a printed list was accepted as the owner's: %v", err)
	}
	// A bundle changed after signing gives no list: its key vouches for nothing in it.
	f.p.Origin = "https://copy.example"
	if _, err := ExportSigners(f.edited(raw)); err == nil || !strings.Contains(err.Error(), "not what the instance key in it signed") {
		t.Fatalf("a changed bundle gave a list: %v", err)
	}
	// An export still prints a v1 list with no instance keys.
	export, _ := json.Marshal(fixture(t))
	if l, err := ExportSigners(export); err != nil || l.Format != SignersFormat || l.InstanceKeys != nil {
		t.Fatalf("%+v %v", l, err)
	}
}

func TestSignChangeRefusesWhatIsNotAnEd25519Key(t *testing.T) {
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if _, err := SignChange("{}", other); err == nil {
		t.Fatal("a P-256 key signed a bundle")
	}
	if _, err := SignChange("{}", nil); err == nil {
		t.Fatal("no key signed a bundle")
	}
	// The signed message is the label and the hash, nothing else.
	if m := signedMessage(ChangeFormat, "{}"); len(m) != 58 || !strings.HasPrefix(string(m), "forelead.change-bundle/v1\x00") {
		t.Fatalf("signed message is %d bytes: %q", len(m), m)
	}
	if m := signedMessage(SignedFormat, "{}"); len(m) != 57 || !strings.HasPrefix(string(m), "forelead.audit-export/v1\x00") {
		t.Fatalf("signed message of an export is %d bytes: %q", len(m), m)
	}
	if m := signedMessage(Format, "{}"); m != nil {
		t.Fatalf("an unsigned format has a signed message: %q", m)
	}
}

// replace takes one event out of the bundle and appends another, sound one.
func (f *changeFixture) replace(sequence uint64, kind string, payload map[string]any) uint64 {
	f.dropEvent(sequence)
	return f.event(kind, payload)
}

// payloadOf is an event's payload as a map, for tests that write a variant of it.
func (f *changeFixture) payloadOf(sequence uint64) map[string]any {
	var p map[string]any
	if err := json.Unmarshal([]byte(f.eventAt(sequence).Payload), &p); err != nil {
		f.t.Fatal(err)
	}
	return p
}

// Every check that ties a piece of evidence to this task, this version and
// this commit, one row each. The file is signed again with the listed
// instance key after the change, so the instance signature passes and only
// the check itself can catch it: what a dishonest instance, or a builder with
// a fault, could write.
func TestChangeBundleBindingChecks(t *testing.T) {
	refresh := taskContent("", `,"refresh":{"sourceVersion":1}`)
	evidence := func(f *changeFixture, old, new string) {
		g := f.p.GateResults
		g.Evidence = strings.Replace(g.Evidence, old, new, 1)
		g.EvidenceSHA256 = hashOf(g.Evidence)
	}
	manifest := func(f *changeFixture, content string, commits ...string) {
		f.p.RunManifests = []RunManifest{{ContentHash: hashOf(content), Canonical: content, Commits: commits}}
	}
	noApproval := `FAIL merge approval: no "merge:approved" signature on task task-1 version 1 is in the bundle`
	noLinks := "FAIL the links in the bundle do not lead from task version"
	for name, c := range map[string]struct {
		build  func(t testing.TB) *changeFixture
		mutate func(f *changeFixture)
		want   string
	}{
		"an approval with another meaning": {func(t testing.TB) *changeFixture {
			f := newChange(t)
			task := f.record(chTask, 1, taskContent("", ""), "tasks:approved")
			f.p.Change.Approval, f.p.Change.Decisions = ChangeApproval{SignatureID: "sig-" + chTask + "-1", Version: 1}, DecisionsNone
			f.finish(task, chCommit, CheckedVersion{Version: 1, TaskHash: task.ContentHash, Commit: chCommit})
			return f
		}, nil, noApproval},
		"an approval on other content of the same version": {plainChange, func(f *changeFixture) { f.p.Signatures[0].ContentHash = hashOf("another card") }, noApproval},
		"a carried approval, and version 2 names another source": {func(t testing.TB) *changeFixture {
			f := newChange(t)
			idea := f.record("idea-1", 1, `{"derivedFrom":[],"kind":"brief"}`, "")
			one := f.record(chTask, 1, taskContent("", ""), "merge:approved")
			two := f.record(chTask, 2, taskContent(source("plan", idea, "idea"), `,"refresh":{"sourceVersion":1}`), "")
			f.record("link-1", 1, fmt.Sprintf(`{"derivedFrom":[],"kind":"task-refresh-link","newCommit":%q,"newHash":%q,"newVersion":2,"oldCommit":%q,"oldHash":%q,"oldVersion":1,"taskId":%q}`,
				chCommit, two.ContentHash, chOlder, one.ContentHash, chTask), "")
			f.p.Change.Approval, f.p.Change.Links, f.p.Change.Decisions = ChangeApproval{SignatureID: "sig-" + chTask + "-1", Version: 1}, []string{"link-1"}, DecisionsNone
			f.finish(two, chCommit, CheckedVersion{Version: 1, TaskHash: one.ContentHash, Commit: chOlder})
			f.p.RunManifests[0].Commits = []string{chOlder}
			return f
		}, nil, "NOT PROVED task version 2 differs from version 1, which the approval signs, in its card or sources"},
		// These two change the link together with the event that recorded it, so the links line is the only failure.
		"a link record of another kind": {carriedChange, func(f *changeFixture) {
			rewrite(f.support("link-1"), `"kind":"task-refresh-link"`, `"kind":"task-note"`)
			f.rerecord(f.support("link-1"))
		}, noLinks},
		"a link whose old hash names other content": {carriedChange, func(f *changeFixture) {
			rewrite(f.support("link-1"), `"oldHash":"`+f.p.Records[0].ContentHash, `"oldHash":"`+hashOf("another card"))
			f.rerecord(f.support("link-1"))
		}, noLinks},
		"a link that skips a version": {func(t testing.TB) *changeFixture {
			f := newChange(t)
			one := f.record(chTask, 1, taskContent("", ""), "merge:approved")
			f.record(chTask, 2, taskContent("", `,"note":"between"`), "")
			three := f.record(chTask, 3, refresh, "")
			f.record("link-1", 1, fmt.Sprintf(`{"derivedFrom":[],"kind":"task-refresh-link","newCommit":%q,"newHash":%q,"newVersion":3,"oldCommit":%q,"oldHash":%q,"oldVersion":1,"taskId":%q}`,
				chCommit, three.ContentHash, chOlder, one.ContentHash, chTask), "")
			f.p.Change.Approval, f.p.Change.Links, f.p.Change.Decisions = ChangeApproval{SignatureID: "sig-" + chTask + "-1", Version: 1}, []string{"link-1"}, DecisionsNone
			f.finish(three, chCommit, CheckedVersion{Version: 3, TaskHash: three.ContentHash, Commit: chCommit})
			return f
		}, nil, noLinks},
		"the merge event of another task": {plainChange, func(f *changeFixture) {
			p := f.payloadOf(f.mergeAt)
			p["taskId"] = "task-2"
			f.p.Change.Merged.EventSequence = f.event("task.merge.attempted", p)
		}, "FAIL merged commit: event 11 is not in the file or does not say that commit " + chCommit + " of task task-1 merged"},
		"a merge event for another version of the task": {plainChange, func(f *changeFixture) {
			p := f.payloadOf(f.mergeAt)
			p["version"] = 2
			f.p.Change.Merged.EventSequence = f.replace(f.mergeAt, "task.merge.attempted", p)
		}, "FAIL merged commit: event 11 says task version 2 merged, and the version this bundle checks is 1"},
		"a merge attempt that did not merge named as the merge": {plainChange, func(f *changeFixture) {
			p := f.payloadOf(f.mergeAt)
			p["result"] = "error"
			f.p.Change.Merged.EventSequence = f.replace(f.mergeAt, "task.merge.attempted", p)
		}, "FAIL merged commit: event 11 is not in the file or does not say"},
		// The merge event names its pull request, and it has to be this one.
		"the merge event of another pull request": {plainChange, func(f *changeFixture) {
			p := f.payloadOf(f.mergeAt)
			p["prNumber"] = 8
			f.p.Change.Merged.EventSequence = f.replace(f.mergeAt, "task.merge.attempted", p)
		}, "FAIL merged commit: event 11 is the merge of pull request 8 of example/repo, and this bundle is about pull request 7 of example/repo"},
		"the merge event of another repository": {plainChange, func(f *changeFixture) {
			p := f.payloadOf(f.mergeAt)
			p["repository"] = "example/other"
			f.p.Change.Merged.EventSequence = f.replace(f.mergeAt, "task.merge.attempted", p)
		}, "NOT PROVED merged commit: event 11 names the repository example/other, and this bundle is about example/repo; a repository renamed between publication and the merge reads like this"},
		"the move to merged of another task": {plainChange, func(f *changeFixture) {
			f.replace(f.movedAt, "task.transitioned", map[string]any{"taskId": "task-2", "from": "in_review", "to": "merged"})
		}, "FAIL merged commit: no event in the bundle records that task task-1 moved to merged"},
		"no move to merged at all": {plainChange, func(f *changeFixture) { f.dropEvent(f.movedAt) },
			"FAIL merged commit: no event in the bundle records that task task-1 moved to merged"},
		"a risk statement for an older commit": {plainChange, func(f *changeFixture) {
			p := f.payloadOf(f.riskAt)
			p["commit"] = chOlder
			f.p.Change.Statements.Risk = f.replace(f.riskAt, "task.risk_classes.recorded", p)
		}, "FAIL risk classes: event 11 is not in the file or is not the risk class statement of task version 1 at commit " + chCommit},
		"a risk statement for another version": {plainChange, func(f *changeFixture) {
			p := f.payloadOf(f.riskAt)
			p["version"] = 2
			f.p.Change.Statements.Risk = f.replace(f.riskAt, "task.risk_classes.recorded", p)
		}, "FAIL risk classes: event 11 is not in the file or is not the risk class statement"},
		"a newer version skipped for a reason that is not a refresh": {carriedChange, func(f *changeFixture) {
			f.event("task.acceptance_check.reported", map[string]any{"taskId": chTask, "version": 2, "taskHash": f.p.Change.Checked.TaskHash, "commit": chCommit, "status": "skipped", "reason": "the card has no acceptance items"})
		}, "FAIL acceptance check: the bundle shows the result of task version 1, but version 2 has its own"},
		"an acceptance statement of a version this bundle is not about": {plainChange, func(f *changeFixture) {
			p := f.payloadOf(f.acceptedAt)
			p["commit"] = chOlder
			f.p.Change.Statements.Acceptance = f.replace(f.acceptedAt, "task.acceptance_check.reported", p)
		}, "FAIL acceptance check: event 11 is not in the file or is not the acceptance check statement of a task version this bundle is about"},
		"the check history of another pull request": {plainChange, func(f *changeFixture) {
			p := f.payloadOf(f.checksAt)
			p["prNumber"] = 8
			f.p.Change.Statements.CheckHistory = f.replace(f.checksAt, "task.checks.recorded", p)
		}, "FAIL check results: event 11 is not in the file or is not the check history of pull request 7 of example/repo ending merged at commit " + chCommit},
		"a check history that ends at another head": {plainChange, func(f *changeFixture) {
			p := f.payloadOf(f.checksAt)
			p["head"] = chOlder
			f.p.Change.Statements.CheckHistory = f.replace(f.checksAt, "task.checks.recorded", p)
		}, "FAIL check results: event 11 is not in the file or is not the check history of pull request 7"},
		"gate results for another task hash": {plainChange, func(f *changeFixture) { evidence(f, f.p.Change.Checked.TaskHash, hashOf("another card")) },
			"FAIL check results: the gate results are runner runner-1's for task version 1 at commit " + chCommit + ", not the version checked"},
		"gate results for another version": {plainChange, func(f *changeFixture) { evidence(f, `"taskVersion":1`, `"taskVersion":2`) },
			"FAIL check results: the gate results are runner runner-1's for task version 2"},
		// The commit is the one in the runner's own evidence.
		"gate results whose evidence names an older commit": {plainChange, func(f *changeFixture) { evidence(f, chCommit, chOlder) },
			"FAIL check results: the gate results are runner runner-1's for task version 1 at commit " + chOlder + ", not the version checked"},
		"gate results of a runner the bundle does not name": {plainChange, func(f *changeFixture) { f.p.GateResults.DeliveryRunnerID = "runner-2" },
			"FAIL check results: the gate results are runner runner-1's"},
		"the run manifest of another task": {plainChange, func(f *changeFixture) { manifest(f, `{"jobId":"job-1","taskId":"task-2"}`, chCommit) },
			"it is the manifest of task task-2, not of this change"},
		"a run manifest linked to no commit of the change": {plainChange, func(f *changeFixture) { manifest(f, `{"jobId":"job-1","taskId":"task-1"}`, chOlder) },
			"it is linked to no commit of this change"},
		"an answer to another board": {completeChange, func(f *changeFixture) {
			f.p.SupportingRecords = append(f.p.SupportingRecords, Record{RecordID: "board-2", Version: 1, ContentHash: hashOf(`{"derivedFrom":[],"kind":"decision-board","taskId":"task-1"}`), Canonical: `{"derivedFrom":[],"kind":"decision-board","taskId":"task-1"}`})
			f.p.Change.Boards = []ChangeBoard{{RecordID: "board-2", Answers: []string{"answer-1"}}}
		}, "FAIL decision answer answer-1 is not in the bundle or does not answer board board-2"},
		"the end of the trail under another hash": {plainChange, func(f *changeFixture) { f.p.ChainHead.Hash = hashOf("another end") },
			"does not fit the end of the trail the bundle reports"},
		// An event that was changed cannot vouch for a record: the record has no trail event left.
		"a record changed together with the event that recorded it": {completeChange, func(f *changeFixture) {
			board := f.support("board-1")
			old := board.ContentHash
			rewrite(board, "Which store", "Which shop")
			e := f.eventAt(1)
			e.Payload = strings.Replace(e.Payload, old, board.ContentHash, 1)
		}, "NOT PROVED record board-1 version 1: no event in the bundle records its content hash"},
		// The bundle names the newest statement of its kind for the version.
		"an older risk statement named while a newer one is in the file": {plainChange, func(f *changeFixture) { f.event("task.risk_classes.backfilled", f.payloadOf(f.riskAt)) },
			"FAIL risk classes: the bundle names event 4, and event 11 in the file is a newer statement of the same kind"},
		"an older acceptance statement named while a newer one is in the file": {plainChange, func(f *changeFixture) { f.event("task.acceptance_check.backfilled", f.payloadOf(f.acceptedAt)) },
			"FAIL acceptance check: the bundle names event 5, and event 11 in the file is a newer statement of the same kind"},
		"an older check history named while a newer one is in the file": {plainChange, func(f *changeFixture) { f.event("task.checks.backfilled", f.payloadOf(f.checksAt)) },
			"FAIL check results: the bundle names event 10, and event 11 in the file is a newer statement of the same kind"},
		// A decision the task's own content names.
		"a scope grant whose board the bundle does not list": {func(t testing.TB) *changeFixture { return scopeChange(t, true) }, func(f *changeFixture) { f.p.Change.Boards = []ChangeBoard{} },
			"FAIL task version 1 names answer answer-1 on decision board board-1 version 1 as the decision that widened its scope"},
		"a scope grant whose answer is stored under another hash": {func(t testing.TB) *changeFixture { return scopeChange(t, false) }, nil,
			"FAIL task version 1 names answer answer-1 on decision board board-1 version 1 as the decision that widened its scope"},
	} {
		t.Run(name, func(t *testing.T) {
			f := c.build(t)
			if c.mutate != nil {
				c.mutate(f)
			}
			r := CheckWith(f.seal(), f.options())
			got := said(r)
			if !strings.Contains(got, c.want) || !strings.Contains(got, "PASS signed by instance key") {
				t.Fatalf("want %q beside a passing instance signature in:\n%s", c.want, got)
			}
			if len(r.Failures)+len(r.NotProved) == 0 {
				t.Fatalf("the bundle passed strict:\n%s", got)
			}
			if strings.HasPrefix(name, "a link record of another kind") || strings.HasPrefix(name, "a link whose old hash") {
				if len(r.Failures) != 1 {
					t.Fatalf("the row is not isolated: %d failures:\n%s", len(r.Failures), got)
				}
			}
		})
	}
}

// rerecord replaces the event that recorded a supporting record with a sound
// one for its present content, as a dishonest instance could.
func (f *changeFixture) rerecord(rec *Record) {
	f.t.Helper()
	for _, e := range f.p.Events {
		if e.Kind == "record.created" && strings.Contains(e.Payload, `"recordId":"`+rec.RecordID+`"`) {
			f.replace(e.Sequence, "record.created", map[string]any{"recordId": rec.RecordID, "version": rec.Version, "contentHash": rec.ContentHash})
			return
		}
	}
	f.t.Fatalf("no event recorded %s", rec.RecordID)
}

// The moment a verdict must come before is the earliest record of the
// merge in the file, whichever event the bundle names for the commit. Each of
// these was a clean verdict "stored before the merge" that was stored after
// it; none may give a passing verdict line.
func TestChangeBundleMergeMomentIsTheEarliestRecord(t *testing.T) {
	clean := func(f *changeFixture) uint64 {
		at := f.verdict(chCommit, "no blocking issues")
		f.p.Change.ReviewVerdict = ChangeVerdict{Stored: true, Verdict: "no blocking issues", EventSequence: at, Events: []uint64{at}}
		return at
	}
	merge := func(f *changeFixture, result string) uint64 {
		return f.event("task.merge.attempted", map[string]any{"taskId": chTask, "version": 1, "commit": chCommit, "action": "merge", "result": result, "repository": chRepo, "prNumber": chPR})
	}
	for _, c := range []struct {
		name  string
		build func(f *changeFixture) []string
	}{
		{"A: the move to merged, then a clean verdict, then the queue's merge row the bundle names", func(f *changeFixture) []string {
			f.dropEvent(f.mergeAt)
			at := clean(f)
			f.p.Change.Merged.EventSequence = merge(f, "queue_merged")
			return []string{
				fmt.Sprintf(`NOT CHECKED a review verdict stored as event %d, after the instance recorded the merge (event %d): "no blocking issues" for commit %s; it cannot be what the merge was decided on, so it is not counted`, at, f.movedAt, chCommit),
				fmt.Sprintf(`FAIL review verdict: the bundle says the verdict stored before the instance recorded the merge (event %d) is "no blocking issues" by event %d, and the review verdict statements in the file do not say that`, f.movedAt, at)}
		}},
		{"B: a merge event, then a clean verdict, then the move to merged, and the bundle says the commit is known from the check history", func(f *changeFixture) []string {
			f.dropEvent(f.movedAt)
			clean(f)
			f.movedAt = f.event("task.transitioned", map[string]any{"taskId": chTask, "from": "in_review", "to": "merged"})
			f.p.Change.Merged = MergedCommit{Commit: chCommit, Source: MergedByChecks, EventSequence: f.checksAt}
			return []string{
				fmt.Sprintf("FAIL merged commit: the bundle takes the commit from the check history, and event %d in the file is a merge event of this task; a bundle names the merge event when there is one", f.mergeAt),
				"NOT PROVED the check history and the review verdict were not checked: each is tied to the merge, and what this file says about the merge failed the check above"}
		}},
		{"C: two merge events with a clean verdict between them, and the bundle names the second", func(f *changeFixture) []string {
			at := clean(f)
			f.p.Change.Merged.EventSequence = merge(f, "merged")
			return []string{
				fmt.Sprintf(`NOT CHECKED a review verdict stored as event %d, after the instance recorded the merge (event %d): "no blocking issues" for commit %s; it cannot be what the merge was decided on, so it is not counted`, at, f.mergeAt, chCommit),
				fmt.Sprintf(`FAIL review verdict: the bundle says the verdict stored before the instance recorded the merge (event %d) is "no blocking issues" by event %d, and the review verdict statements in the file do not say that`, f.mergeAt, at)}
		}},
	} {
		f := notStoredChange(t)
		want := c.build(f)
		r := CheckWith(f.seal(), f.options())
		got := said(r)
		if strings.Contains(got, "PASS review verdict") || len(r.Failures) == 0 || !strings.Contains(got, "PASS signed by instance key") {
			t.Fatalf("%s: a verdict stored after the merge passed as stored before it:\n%s", c.name, got)
		}
		wantLines(t, got, want...)
		var lines []string
		for _, l := range strings.Split(got, "\n") {
			if strings.Contains(l, "review verdict") || strings.Contains(l, "merged commit") || strings.Contains(l, "the commit that merged") {
				lines = append(lines, l)
			}
		}
		t.Logf("fixture %s:\n%s", c.name, strings.Join(lines, "\n"))
	}

	// A bundle that honestly records a verdict stored after the queue merged
	// says none was stored, and that is all it gets: no pass, no failure.
	f := notStoredChange(t)
	f.dropEvent(f.mergeAt)
	late := f.verdict(chCommit, "no blocking issues")
	f.p.Change.Merged.EventSequence = merge(f, "queue_merged")
	r := CheckWith(f.seal(), f.options())
	if got := said(r); len(r.Failures) != 0 || len(r.NotProved) != 1 || strings.Contains(got, "PASS review verdict") ||
		!strings.Contains(got, fmt.Sprintf("NOT PROVED review verdict: none was stored before the instance recorded the merge (event %d)", f.movedAt)) ||
		!strings.Contains(got, fmt.Sprintf("NOT CHECKED a review verdict stored as event %d, after the instance recorded the merge (event %d)", late, f.movedAt)) {
		t.Fatalf("the honest bundle of a queue merge whose row came late:\n%s", got)
	}
	// A pull request merged on the code host: the words say what the moment is.
	f = plainChange(t)
	f.dropEvent(f.mergeAt)
	f.p.Change.Merged = MergedCommit{Commit: chCommit, Source: MergedByChecks, EventSequence: f.checksAt}
	r = CheckWith(f.seal(), f.options())
	if got := said(r); len(r.Failures)+len(r.NotProved) != 0 || !strings.Contains(got, fmt.Sprintf("before the task moved to merged (event %d), for the commit that merged; the bundle names 1 statement for that commit", f.movedAt)) {
		t.Fatalf("merged on the code host:\n%s", got)
	}
}

// A merge event that names the pull request in other letter case, or
// does not name it (an older event), is still this pull request's.
func TestChangeBundleMergeEventNamesThePullRequest(t *testing.T) {
	for name, edit := range map[string]func(p map[string]any){
		"other letter case": func(p map[string]any) { p["repository"] = strings.ToUpper(chRepo) },
		"no pull request":   func(p map[string]any) { delete(p, "repository"); delete(p, "prNumber") },
	} {
		f := notStoredChange(t)
		p := f.payloadOf(f.mergeAt)
		edit(p)
		f.p.Change.Merged.EventSequence = f.replace(f.mergeAt, "task.merge.attempted", p)
		r := CheckWith(f.seal(), f.options())
		if got := said(r); len(r.Failures) != 0 || strings.Contains(got, "merged commit: ") || !strings.Contains(got, "PASS the commit that merged is the commit that was checked") {
			t.Errorf("%s:\n%s", name, got)
		}
	}
}

// When the links do not lead back, what may sit on an earlier version is
// not checked, and one line says so; no line gives a reason that is not true.
func TestChangeBundleBrokenLinksSkipCarriedChecks(t *testing.T) {
	f := carriedChange(t)
	signed := f.seal()
	rewrite(f.support("link-1"), `"oldVersion":1`, `"oldVersion":0`)
	for name, raw := range map[string][]byte{"edited": f.edited(signed), "signed again": f.seal()} {
		r := CheckWith(raw, f.options())
		got := said(r)
		wantLines(t, got, "FAIL the links in the bundle do not lead from task version 2 back to version 1",
			"NOT PROVED the merge approval, the acceptance check, the run manifests and the review verdict were not checked: each can sit on an earlier task version, and the links in this file do not lead back to one",
			"PASS risk classes: event ", "PASS check results: the gate results of runner runner-1")
		for _, never := range []string{"acceptance check: event", "run manifest ", "merge approval: ", "review verdict: "} {
			if strings.Contains(got, never) {
				t.Errorf("%s: %q is printed though the links failed:\n%s", name, never, got)
			}
		}
	}
}

// The gate line passes for what the merge step accepts and no more.
func TestChangeBundleGateResultsAreWhatAMergeNeeds(t *testing.T) {
	skip := `,"skip":{"base":"` + strings.Repeat("a", 40) + `","changedHash":"` + hashOf("files") + `","patterns":["docs/**","*.md"]}`
	lint := func(status, more string) string {
		return `{"name":"lint","scope":"unit","status":"` + status + `"` + more + `}`
	}
	const passedTest = `{"name":"test","scope":"unit","status":"passed"}`
	needs := "NOT PROVED check results: the gate results of runner runner-1 for task version 1 at the checked commit match their digest, and they do not say what a merge needs (each gate passed, or skipped with its reason, and at least one passed): "
	for name, c := range map[string]struct {
		results string
		runner  string
		want    string
		open    int
	}{
		"one passed, one skipped with its reason": {passedTest + "," + lint("skipped", skip), "runner-1",
			"PASS check results: the gate results of runner runner-1 for task version 1 at the checked commit match their digest: test passed, lint skipped (no changed file matches docs/**, *.md)", 0},
		"every gate skipped":                       {lint("skipped", skip), "runner-1", needs + "lint skipped (no changed file matches docs/**, *.md)", 1},
		"skipped with no reason":                   {passedTest + "," + lint("skipped", ""), "runner-1", needs + "test passed, lint skipped (with no reason)", 1},
		"skipped with a reason that names nothing": {passedTest + "," + lint("skipped", `,"skip":{"patterns":[]}`), "runner-1", needs + "test passed, lint skipped (with no reason)", 1},
		"passed, and it carries a skip":            {passedTest + "," + lint("passed", skip), "runner-1", needs + "test passed, lint passed (and it carries a reason for a skip)", 1},
		"a gate that failed":                       {passedTest + "," + lint("failed", ""), "runner-1", needs + "test passed, lint failed", 1},
		"no results at all":                        {"", "runner-1", strings.TrimSpace(needs), 1},
		// Results stored before the delivering runner was recorded beside them.
		"the bundle names no runner": {passedTest, "",
			"NOT PROVED check results: the gate results for task version 1 at the checked commit match their digest (test passed), and the bundle does not name the runner that delivered them, so that they are runner runner-1's rests on the results' own word", 1},
	} {
		f := plainChange(t)
		g := f.p.GateResults
		g.Evidence = strings.Replace(g.Evidence, passedTest, c.results, 1)
		g.EvidenceSHA256, g.DeliveryRunnerID = hashOf(g.Evidence), c.runner
		r := CheckWith(f.seal(), f.options())
		if got := said(r); !strings.Contains(got, c.want) || len(r.Failures) != 0 || len(r.NotProved) != c.open {
			t.Errorf("%s: want %q, no failure and %d open lines in:\n%s", name, c.want, c.open, got)
		}
	}
}

// A key given twice inside a text the bundle carries is refused like one
// in the bundle itself: two readers could take two values from one signed file.
func TestChangeBundleRefusesRepeatedKeysInCarriedTexts(t *testing.T) {
	for name, c := range map[string]struct {
		mutate func(f *changeFixture)
		want   string
	}{
		"an event's payload": {func(f *changeFixture) {
			at := f.event(ReviewVerdictKind, json.RawMessage(`{"commit":"`+chCommit+`","taskId":"`+chTask+`","verdict":"blocking","verdict":"no blocking issues"}`))
			f.p.Change.ReviewVerdict.Events = append(f.p.Change.ReviewVerdict.Events, at)
		}, `in event 11, the key "verdict" is given twice in one object`},
		"a key deep inside an event's payload": {func(f *changeFixture) {
			f.event("task.checks.backfilled", json.RawMessage(`{"commits":[{"commit":"c","history":"read","history":"not known"}],"taskId":"`+chTask+`"}`))
		}, `in event 11, the key "history" is given twice in one object`},
		"a record's content": {func(f *changeFixture) {
			rec := &f.p.Records[0]
			rewrite(rec, `"contract":{"acceptance":["it works"]}`, `"contract":{"acceptance":["it works"]},"contract":{"acceptance":[]}`)
		}, `in record task-1 version 1, the key "contract" is given twice in one object`},
		"the gate results, in other letter case": {func(f *changeFixture) {
			g := f.p.GateResults
			g.Evidence = strings.Replace(g.Evidence, `"status":"passed"`, `"status":"failed","STATUS":"passed"`, 1)
			g.EvidenceSHA256 = hashOf(g.Evidence)
		}, `in the gate results, the key "STATUS" is given twice in one object`},
		"a run manifest": {func(f *changeFixture) {
			m := &f.p.RunManifests[0]
			m.Canonical = `{"jobId":"job-1","taskId":"task-2","taskId":"` + chTask + `"}`
			m.ContentHash = hashOf(m.Canonical)
		}, `the key "taskId" is given twice in one object`},
		// encoding/json reads a manifest's task and the gate results into structs, where letter case
		// does not count and the long s reads as s.
		"a run manifest, in other letter case": {func(f *changeFixture) {
			m := &f.p.RunManifests[0]
			m.Canonical = `{"jobId":"job-1","taskId":"task-2","TASKID":"` + chTask + `"}`
			m.ContentHash = hashOf(m.Canonical)
		}, `the key "TASKID" is given twice in one object`},
		"the gate results, with a long s": {func(f *changeFixture) {
			g := f.p.GateResults
			g.Evidence = strings.Replace(g.Evidence, `"status":"passed"`, `"status":"failed","\u017ftatus":"passed"`, 1)
			g.EvidenceSHA256 = hashOf(g.Evidence)
		}, `tatus" is given twice in one object`},
	} {
		f := plainChange(t)
		c.mutate(f)
		r := CheckWith(f.seal(), f.options())
		if got := said(r); len(r.Lines) != 1 || !strings.HasPrefix(got, "FAIL the signed content of the bundle cannot be read: ") || !strings.Contains(got, c.want) {
			t.Errorf("%s: want one refusal with %q, got:\n%s", name, c.want, got)
		}
	}
	// Keys that differ in letter case are two keys everywhere but in the gate results, which this package reads into a struct.
	f := plainChange(t)
	rewrite(&f.p.Records[0], `"brief":"Add the thing"`, `"Brief":"x","brief":"Add the thing"`)
	f.p.Signatures[0].ContentHash = f.p.Records[0].ContentHash
	if got := said(CheckWith(f.seal(), f.options())); strings.Contains(got, "is given twice") {
		t.Fatalf("two keys of a record that differ in case were refused:\n%s", got)
	}
}

// "No answer" is a statement about the file, so a record in the file that
// answers the board and is left off the bundle's list fails.
func TestChangeBundleUnlistedAnswerFails(t *testing.T) {
	f := completeChange(t)
	f.p.Change.Boards[0].Answers = []string{}
	r := CheckWith(f.seal(), f.options())
	got := said(r)
	wantLines(t, got, "FAIL decision board board-1: record answer-1 in the file answers it, and the bundle's list of the board's answers leaves that record out")
	if strings.Contains(got, "lists no answer for it") {
		t.Fatalf("a board with an answer in the file was said to have none:\n%s", got)
	}
}

// The trail line counts only records whose content is what its hash says.
func TestChangeBundleTrailLineCountsSoundRecords(t *testing.T) {
	f := completeChange(t)
	board := f.support("board-1")
	board.Canonical = strings.Replace(board.Canonical, "Which store", "Which shop", 1)
	got := said(CheckWith(f.seal(), f.options()))
	wantLines(t, got, "FAIL record board-1 version 1: its content does not match its content hash", "PASS 3 record versions: the trail records each with the content hash in this file")
	if strings.Contains(got, "4 record versions: the trail") {
		t.Fatalf("a record whose content failed its hash is counted as recorded by the trail:\n%s", got)
	}
}

// scopeChange is a merged task whose scope was widened by a signed answer:
// its own content names the board and the answer. honest false gives a task
// that names the answer under a content hash the bundle does not hold.
func scopeChange(t testing.TB, honest bool) *changeFixture {
	f := newChange(t)
	board := f.record("board-1", 1, `{"derivedFrom":[],"kind":"decision-board","taskId":"`+chTask+`"}`, "")
	answer := f.record("answer-1", 1, `{"boardHash":"`+board.ContentHash+`","boardRecordId":"board-1","boardVersion":1,"derivedFrom":[`+source("decision-board", board, "answer")+`],"kind":"decision-answer"}`, "decision:answered")
	named := answer.ContentHash
	if !honest {
		named = hashOf("another answer")
	}
	task := f.record(chTask, 1, taskContent("", fmt.Sprintf(`,"scopeGrants":[{"answerHash":%q,"answerRecordId":"answer-1","boardHash":%q,"boardRecordId":"board-1","boardVersion":1,"path":"docs","signerId":"u1"}]`, named, board.ContentHash)), "merge:approved")
	f.p.Change.Approval = ChangeApproval{SignatureID: "sig-" + chTask + "-1", Version: 1}
	f.p.Change.Boards, f.p.Change.Decisions = []ChangeBoard{{RecordID: "board-1", Answers: []string{"answer-1"}}}, DecisionsRecorded
	f.finish(task, chCommit, CheckedVersion{Version: 1, TaskHash: task.ContentHash, Commit: chCommit})
	return f
}

// A task whose content names the decision that widened its scope passes
// with that decision listed, and can never say "no decision recorded".
func TestChangeBundleScopeGrantIsADecision(t *testing.T) {
	f := scopeChange(t, true)
	r := CheckWith(f.seal(), f.options())
	if got := said(r); len(r.Failures)+len(r.NotProved) != 0 || !strings.Contains(got, `PASS decision board board-1: answered, "decision:answered" signature sig-answer-1-1`) || strings.Contains(got, "PASS no decision recorded") {
		t.Fatalf("a task with a scope grant:\n%s", got)
	}
	f = scopeChange(t, true)
	f.p.Change.Boards, f.p.Change.Decisions = []ChangeBoard{}, DecisionsNone
	if got := said(CheckWith(f.seal(), f.options())); strings.Contains(got, "PASS no decision recorded") || !strings.Contains(got, "FAIL task version 1 names answer answer-1") {
		t.Fatalf("no decision recorded passed for a task whose content names one:\n%s", got)
	}
}

type confirmed struct {
	board, title, before, asks, answerers, expires, response, first, firstBy string
	early                                                                    bool
}

func confirmedChange(t testing.TB, edits ...func(*confirmed)) *changeFixture {
	const title, body = "Add a filter", "## Done when\n\n- it works"
	c := confirmed{board: "Issue text fingerprint (SHA-256): " + IssueSHA256(title, body), title: title, asks: `{"id":"intake-confirm"}`, answerers: `"u1"`, expires: "2026-12-01T00:00:00Z", response: `{"action":"accept","decisionId":"intake-confirm","optionId":"start"}`}
	for _, edit := range edits {
		edit(&c)
	}
	f := newChange(t)
	ask := func(version int, text string) Record {
		return f.record("board-1", version, `{"answerers":[`+c.answerers+`],"decisions":[`+c.asks+`],"derivedFrom":[],"expiresAt":"`+c.expires+`","kind":"decision-board","summary":"`+text+`","taskId":"holder-1"}`, "")
	}
	replied := func(board Record, response string) string {
		return fmt.Sprintf(`{"boardHash":%q,"boardRecordId":"board-1","boardVersion":%d,"derivedFrom":[%s],"kind":"decision-answer","responses":[%s]}`, board.ContentHash, board.Version, source("decision-board", board, "answer"), response)
	}
	answers := []string{"answer-1"}
	board := Record{}
	if c.before != "" {
		board = ask(1, c.before)
	}
	answered := board
	if board = ask(board.Version+1, c.board); c.before == "" {
		answered = board
	}
	if c.first != "" {
		f.record("answer-0", 1, replied(answered, c.first), "decision:answered")
		answered = board
		answers = append(answers, "answer-0")
		if c.firstBy != "" {
			f.p.Signatures[0].SignerID = c.firstBy
		}
	}
	answer := replied(answered, c.response)
	intake := fmt.Sprintf(`{"board":{"answerHash":%q,"answerRecordId":"answer-1","hash":%q,"recordId":"board-1","signerId":"u1","version":%d},"issueSHA256":%q,"readerTaskId":"holder-1","source":"confirmed"}`, hashOf(answer), board.ContentHash, board.Version, IssueSHA256(title, body))
	issue, err := json.Marshal(map[string]any{"issue": map[string]string{"title": c.title, "body": body}})
	if err != nil {
		t.Fatal(err)
	}
	if !c.early {
		f.record("answer-1", 1, answer, "decision:answered")
	}
	task := f.record(chTask, 1, strings.Replace(taskContent("", ""), `"contract":{`, `"contract":{"inputs":`+string(issue)+`,"intake":`+intake+`,`, 1), "merge:approved")
	if c.early {
		f.record("answer-1", 1, answer, "decision:answered")
	}
	f.p.Change.Approval = ChangeApproval{SignatureID: "sig-" + chTask + "-1", Version: 1}
	f.p.Change.StartedFrom, f.p.Change.Decisions = &ChangeBoard{RecordID: "board-1", Answers: answers}, DecisionsRecorded
	f.finish(task, chCommit, CheckedVersion{Version: 1, TaskHash: task.ContentHash, Commit: chCommit})
	return f
}

func TestChangeBundleConfirmationIsADecision(t *testing.T) {
	f := confirmedChange(t)
	r := CheckWith(f.seal(), f.options())
	got := said(r)
	if len(r.Failures)+len(r.NotProved) != 0 || !strings.Contains(got, `PASS decision board board-1: answered, "decision:answered" signature sig-answer-1-1`) ||
		!strings.Contains(got, "PASS the summary of the card was confirmed: task version 1 names decision board board-1, and signer u1 accepted it with signature sig-answer-1-1") || strings.Contains(got, "PASS no decision recorded") {
		t.Fatalf("a task that started from a confirmation:\n%s", got)
	}
	rerecord := func(f *changeFixture, id, old, new string) {
		rec := &f.p.Records[0]
		if rec.RecordID != id {
			rec = f.support(id)
		}
		was := rec.ContentHash
		rewrite(rec, old, new)
		for i := range f.p.Events {
			f.p.Events[i].Payload = strings.ReplaceAll(f.p.Events[i].Payload, was, rec.ContentHash)
		}
	}
	const disagree = "FAIL the bundle and task version 1 do not agree on whether a confirmation started the work"
	const unlisted = "FAIL task version 1 names answer answer-1 on decision board board-1 version 1 as the confirmation it started from"
	for name, c := range map[string]struct {
		change func(*changeFixture)
		want   string
	}{
		"left out, as an older instance writes it": {func(f *changeFixture) { f.p.Change.StartedFrom, f.p.Change.Decisions = nil, DecisionsNone }, disagree},
		"left out, the rest recorded":              {func(f *changeFixture) { f.p.Change.StartedFrom = nil }, disagree},
		"listed as a board of the task": {func(f *changeFixture) {
			f.p.Change.Boards, f.p.Change.StartedFrom = []ChangeBoard{*f.p.Change.StartedFrom}, nil
		}, "FAIL decision board board-1 is not in the bundle or is not a board for task " + chTask},
		"its answer not listed":     {func(f *changeFixture) { f.p.Change.StartedFrom.Answers = []string{} }, unlisted},
		"its answer not in file":    {func(f *changeFixture) { f.p.Records, f.p.Signatures = f.p.Records[1:], f.p.Signatures[1:] }, unlisted},
		"its board not in file":     {func(f *changeFixture) { f.p.SupportingRecords = f.p.SupportingRecords[1:] }, unlisted},
		"another holder's board":    {func(f *changeFixture) { rerecord(f, "board-1", "holder-1", "holder-2") }, "FAIL decision board board-1 is not in the bundle or is not a board for task holder-1"},
		"another board text":        {func(f *changeFixture) { rerecord(f, "board-1", "fingerprint", "Fingerprint") }, unlisted},
		"another answer text":       {func(f *changeFixture) { rerecord(f, "answer-1", `"action"`, `"note":"x","action"`) }, unlisted},
		"another signer":            {func(f *changeFixture) { f.p.Signatures[0].SignerID = "u2" }, "FAIL task version 1 names signer u1 for the confirmation it started from"},
		"its signature is not real": {func(f *changeFixture) { f.p.Signatures[0].Assertion = f.p.Signatures[1].Assertion }, `NOT PROVED decision board board-1: its answer has no verified "decision:answered" signature`},
		"its signature is missing":  {func(f *changeFixture) { f.p.Signatures = f.p.Signatures[1:] }, `NOT PROVED decision board board-1: its answer has no verified "decision:answered" signature`},
	} {
		t.Run(name, func(t *testing.T) {
			f := confirmedChange(t)
			c.change(f)
			got := said(CheckWith(f.seal(), f.options()))
			if !strings.Contains(got, c.want) || strings.Contains(got, "PASS no decision recorded") || strings.Contains(got, "PASS the summary of the card was confirmed") {
				t.Fatalf("want %q and no claim about the decision in:\n%s", c.want, got)
			}
		})
	}
}

func TestConfirmationSaysWhenTheStartOfTheTaskIsMissing(t *testing.T) {
	const line = "NOT CHECKED that no work started before the confirmation"
	f := confirmedChange(t)
	if got := said(CheckWith(f.seal(), f.options())); strings.Contains(got, line) {
		t.Fatalf("the file holds the task's first version:\n%s", got)
	}
	f.p.Events = slices.DeleteFunc(f.p.Events, func(e Event) bool { return e.Kind == "task.created" })
	if got := said(CheckWith(f.seal(), f.options())); !strings.Contains(got, line) {
		t.Fatalf("want %q in:\n%s", line, got)
	}
}

func TestChangeBundleConfirmationMustAcceptThatIssue(t *testing.T) {
	const accept, reject = `{"action":"accept","decisionId":"intake-confirm","optionId":"start"}`, `{"action":"reject","decisionId":"intake-confirm"}`
	const notAccepted = "FAIL answer answer-1 does not plainly accept decision board board-1 version "
	const notAsked = "FAIL decision board board-1 version 1 does not ask to confirm the issue text"
	const notCounted = "FAIL the confirmation task version 1 started from does not count"
	const earlier = "FAIL task version 1 names answer answer-1 as the confirmation it started from, and answer answer-0 to the same board was signed no later"
	for name, c := range map[string]struct {
		edit func(*confirmed)
		want string
	}{
		"plain":                                 {func(*confirmed) {}, ""},
		"an earlier answer by nobody asked":     {func(c *confirmed) { c.first, c.firstBy = reject, "u2" }, ""},
		"an earlier answer to an older version": {func(c *confirmed) { c.before, c.first = "another issue", reject }, ""},
		"the task holds another issue":          {func(c *confirmed) { c.title = "Drop the table" }, "FAIL task version 1 holds another issue text than the one it says was confirmed"},
		"an earlier board version was accepted": {func(c *confirmed) { c.before = "another issue" }, notAccepted + "2"},
		"the board asks something else":         {func(c *confirmed) { c.asks = `{"id":"grant"}` }, notAsked},
		"the board asks two things":             {func(c *confirmed) { c.asks += `,{"id":"grant"}` }, notAsked},
		"the board names another issue":         {func(c *confirmed) { c.board = "Issue text fingerprint (SHA-256): " + hashOf("another issue") }, notAsked},
		"rejected first, accepted later":        {func(c *confirmed) { c.first = reject }, earlier},
		"signed after the board expired":        {func(c *confirmed) { c.expires = "2026-11-01T00:01:00Z" }, notCounted},
		"the board has no end date":             {func(c *confirmed) { c.expires = "" }, notCounted},
		"the board asks someone else":           {func(c *confirmed) { c.answerers = `"u2"` }, notCounted},
		"signed after the work started":         {func(c *confirmed) { c.early = true }, "FAIL the work started before it was confirmed: event 2 records a version of task " + chTask + ", and signer u1 signed the confirmation only in event 5"},
		"no option":                             {func(c *confirmed) { c.response = `{"action":"accept","decisionId":"intake-confirm"}` }, notAccepted + "1"},
		"unknown option": {func(c *confirmed) {
			c.response = `{"action":"accept","decisionId":"intake-confirm","optionId":"other"}`
		}, notAccepted + "1"},
		"rejected": {func(c *confirmed) { c.response = reject }, notAccepted + "1"},
		"accepted with changes": {func(c *confirmed) {
			c.response = `{"action":"accept","changes":"more","decisionId":"intake-confirm","optionId":"start"}`
		}, notAccepted + "1"},
		"answers another decision": {func(c *confirmed) { c.response = `{"action":"accept","decisionId":"scope-widen","optionId":"start"}` }, notAccepted + "1"},
		"answers twice":            {func(c *confirmed) { c.response = accept + `,` + reject }, notAccepted + "1"},
	} {
		t.Run(name, func(t *testing.T) {
			f := confirmedChange(t, c.edit)
			r := CheckWith(f.seal(), f.options())
			got := said(r)
			passed := strings.Contains(got, "PASS the summary of the card was confirmed")
			unread := strings.Contains(got, "NOT CHECKED what the confirmed summary says: the checks and the Scope in task version 1 are not compared with the text of decision board board-1")
			if c.want == "" && (len(r.Failures)+len(r.NotProved) != 0 || !passed || !unread) {
				t.Fatalf("an honest confirmation:\n%s", got)
			}
			if c.want != "" && (!strings.Contains(got, c.want) || passed || strings.Contains(got, "PASS no decision recorded")) {
				t.Fatalf("want %q and no claim that it was confirmed in:\n%s", c.want, got)
			}
		})
	}
}

func TestIssueHashStaysAsExported(t *testing.T) {
	if got := IssueSHA256("Größe", "Body\n"); got != "b02ccf07dba9f734bab550810ff4ec2bb593bd52fc831c4206e5646951355537" {
		t.Fatalf("the formula changed: %s; bundles already exported name the old one", got)
	}
}

func TestAnswersBoardNeedsVersionAndHash(t *testing.T) {
	answer := Record{Canonical: `{"boardHash":"a","boardVersion":1}`}
	if !answersBoard(answer, 1, "a") || answersBoard(answer, 2, "a") || answersBoard(answer, 1, "b") {
		t.Fatal("an answer to another version or another text of the board was taken as an answer to this one")
	}
}

func TestStartedFromReadsOnlyAConfirmation(t *testing.T) {
	for content, wantErr := range map[string]bool{
		`{}`: false, `{"contract":"old"}`: false, `{"contract":{"acceptance":[]}}`: false, `{"contract":{"intake":{"source":"unconfirmed"}}}`: false,
		`{"contract":{"intake":{"source":"confirmed"}}}`: true, `{"contract":{"intake":"x"}}`: true, `{"contract":{"intake":{}}}`: true,
		`{"contract":{"intake":{"source":"other","readerTaskId":"t","issueSHA256":"` + hashOf("i") + `","board":{"recordId":"b","version":1,"hash":"` + hashOf("b") + `","answerRecordId":"a","answerHash":"` + hashOf("a") + `","signerId":"u"}}}}`: true,
	} {
		if got, err := StartedFrom([]byte(content)); got != nil || (err != nil) != wantErr {
			t.Errorf("%s: %+v, %v", content, got, err)
		}
	}
}

// Encoding/json keeps the last of two equal keys and matches keys in any
// letter case, so a person reading the raw file could read text the checker
// did not. Both are refused, in the envelope and at every depth of the payload.
func TestChangeBundleRefusesRepeatedAndMiscasedKeys(t *testing.T) {
	f := completeChange(t)
	good := string(f.seal())
	payload, _ := json.Marshal(f.p)
	resigned := func(payload string) string { // signed again with the listed key: only the key check can refuse it
		env, err := SignChange(payload, f.instance)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(env)
		return string(raw)
	}
	in := func(old, new string) string {
		if strings.Count(string(payload), old) < 1 {
			t.Fatalf("the payload has no %s", old)
		}
		return resigned(strings.Replace(string(payload), old, new, 1))
	}
	for name, c := range map[string]struct{ raw, want string }{
		"a second payload before the real one":  {strings.Replace(good, `"payload":`, `"payload":"{}","payload":`, 1), `the key "payload" is given twice in one object`},
		"a payload under a key in capitals":     {strings.Replace(good, `"payload":`, `"PAYLOAD":"{}","payload":`, 1), `the key "PAYLOAD" is not a field of this format`},
		"the format given twice":                {strings.Replace(good, `{"format":`, `{"format":"`+ChangeFormat+`","format":`, 1), `the key "format" is given twice in one object`},
		"a signature key in other letter case":  {strings.Replace(good, `"publicKey":`, `"publickey":`, 1), `the key "publickey" is not a field of this format`},
		"a key given twice in the payload":      {in(`"origin":`, `"origin":"https://forged.example","origin":`), `the key "origin" is given twice in one object`},
		"a key given twice deep in the payload": {in(`"taskId":`, `"taskId":"task-9","taskId":`), `the key "taskId" is given twice in one object`},
		"a key given twice in an event":         {in(`"kind":"task.created"`, `"kind":"task.forged","kind":"task.created"`), `the key "kind" is given twice in one object`},
		"a payload key in other letter case":    {in(`"change":`, `"Change":`), `the key "Change" is not a field of this format`},
		"a nested payload key in other case":    {in(`"reviewVerdict":`, `"reviewverdict":`), `the key "reviewverdict" is not a field of this format`},
	} {
		r := CheckWith([]byte(c.raw), f.options())
		if got := said(r); len(r.Failures) != 1 || !strings.Contains(got, c.want) || len(r.Proved) != 0 {
			t.Errorf("%s: want only a FAIL with %q in:\n%s", name, c.want, got)
		}
	}
	if r := CheckWith([]byte(resigned(string(payload))), f.options()); len(r.Failures) != 0 {
		t.Fatalf("the unchanged payload, signed again, must pass:\n%s", said(r))
	}
}

// A file that calls itself a change bundle and is damaged, or has
// something after its end, is refused as a bundle, not read as an audit export.
func TestDamagedChangeBundleIsRefusedAsABundle(t *testing.T) {
	f := completeChange(t)
	good := string(f.seal())
	for name, raw := range map[string]string{
		"data after the end":        good + `{"more":1}`,
		"cut off before the end":    good[:len(good)-20],
		"a syntax error in the end": strings.Replace(good, `"algorithm"`, `algorithm`, 1),
	} {
		out, err := Verify([]byte(raw), Input{RPID: rp, Origin: origin, Signers: f.listFile()})
		got := said(Report{Lines: out.Lines})
		if err != nil || !out.ChangeBundle || out.Code != 1 || !strings.Contains(got, "FAIL the file is not a valid change bundle:") || out.Verdict != "FAILED: this bundle does not match what Forelead recorded" {
			t.Errorf("%s: %v %s\n%s", name, err, out.Summary(), got)
		}
		if _, err := Verify([]byte(raw), Input{RPID: rp, Origin: origin, Head: f.p.ChainHead.Hash}); err == nil {
			t.Errorf("%s: a head was accepted with a damaged bundle", name)
		}
	}
	// An export is still an export, wherever its format key sits.
	export, _ := json.Marshal(fixture(t))
	if isChange(export) || isChange([]byte(`{"events":[],"format":"`+Format+`"}`)) || !isChange([]byte(`{"payload":"{}","format":"`+ChangeFormat+`"}`)) || isChange([]byte(`[]`)) || isChange(nil) {
		t.Fatal("isChange")
	}
}

// Hex is kept whole up to a length no real value reaches, and cut past it.
func TestClipCutsHexNoRealValueReaches(t *testing.T) {
	for _, n := range []int{64, 128, 154, 2046, maxHex} { // a hash, a signature, a passkey public key, the longest credential id
		if v := strings.Repeat("a", n); Clip(v) != v {
			t.Errorf("%d hex characters were cut", n)
		}
	}
	if got := Clip(strings.Repeat("ab", 1<<20)); len(got) > maxValue+len("…(cut)") || !strings.HasSuffix(got, "…(cut)") {
		t.Fatalf("a megabyte of hex printed %d bytes", len(got))
	}
	// In a result line too: a bundle whose task id is a megabyte of hex.
	f := plainChange(t)
	f.p.Change.TaskID = strings.Repeat("ab", 1<<20)
	for _, l := range CheckWith(f.seal(), f.options()).Lines {
		if len(l.Text) > 4096 {
			t.Fatalf("a line of %d bytes: %s...", len(l.Text), l.Text[:120])
		}
	}
}

// The instance key in a file is lowercase hex: one key has one spelling, and
// a signer list names it letter for letter.
func TestChangeBundleInstanceKeyInCapitalsIsRefused(t *testing.T) {
	f := plainChange(t)
	var env ChangeEnvelope
	_ = json.Unmarshal(f.seal(), &env)
	env.InstanceSignature.PublicKey = strings.ToUpper(env.InstanceSignature.PublicKey)
	raw, _ := json.Marshal(env)
	r := CheckWith(raw, Options{RPID: rp, Origin: origin})
	if got := said(r); !strings.Contains(got, "FAIL the bundle is not what the instance key signed") {
		t.Fatalf("an instance key in capitals:\n%s", got)
	}
}

// wrongSigner answers with a signature over something else.
type wrongSigner struct{ ed25519.PrivateKey }

func (w wrongSigner) Sign(_ io.Reader, _ []byte, _ crypto.SignerOpts) ([]byte, error) {
	return ed25519.Sign(w.PrivateKey, []byte("something else")), nil
}

func TestSignChangeChecksWhatTheSignerAnswered(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := SignChange(`{"format":"`+ChangeFormat+`"}`, wrongSigner{key}); err == nil || !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("a signer that signed something else produced a file: %v", err)
	}
	for _, payload := range []string{"{}", `{"format":"` + SignedFormat + `"}`, "not json"} {
		if _, err := SignChange(payload, key); err == nil {
			t.Fatalf("signed %q as a change bundle", payload)
		}
	}
}

// The result lines an older task gets, logged for a person to read.
func TestChangeBundleOlderTaskWithNoListOfSources(t *testing.T) {
	f := plain(t, strings.Replace(taskContent("", ""), `,"derivedFrom":[]`, "", 1))
	out, err := Verify(f.seal(), Input{RPID: rp, Origin: origin, Signers: f.listFile(), Strict: true})
	if err != nil || out.Code != 1 || out.Fail != 0 || out.NotProved != 1 || out.Verdict != "FAILED under -strict: some checks are not proved or not anchored" {
		t.Fatalf("%v %s", err, out.Summary())
	}
	// Nobody recorded what stands behind the task, so the tool cannot say no decision does.
	if got := printed(out); !strings.Contains(got, "NOT PROVED    record task-1 version 1 has no list of sources") || strings.Contains(got, DecisionsNone) {
		t.Fatalf("a task with no list of sources must not get the line %q:\n%s", DecisionsNone, got)
	}
	t.Logf("result lines for an older task with no list of sources, under -strict:\n%s\n%s", printed(out), out.Summary())
}

func enforcedChange(t testing.TB, named bool, kind, said string, source string, older ...func(f *changeFixture)) *changeFixture {
	t.Helper()
	const request = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	f := newChange(t)
	f.p.Format = ChangeFormatV2
	task := f.record(chTask, 1, taskContent("", ""), "merge:approved")
	f.p.Change.Approval = ChangeApproval{SignatureID: "sig-" + chTask + "-1", Version: 1}
	f.p.Change.Decisions = DecisionsNone
	f.finish(task, chCommit, CheckedVersion{Version: 1, TaskHash: task.ContentHash, Commit: chCommit}, func(f *changeFixture) {
		for _, before := range older {
			before(f)
		}
		c := &f.p.Change
		c.Checked.CheckpointRequestHash = request
		basis := ReviewBasis{Source: OffrunnerSource, Kind: kind, CheckpointRequestHash: request}
		if !named {
			basis.CheckpointRequestHash = ""
		}
		seq := f.event(ReviewVerdictKind, map[string]any{"taskId": chTask, "version": 1, "taskHash": c.Checked.TaskHash, "commit": chCommit, "verdict": said, "source": source, "checkpointRequestHash": request})
		c.ReviewVerdict = ChangeVerdict{Stored: true, Verdict: said, EventSequence: seq, Events: []uint64{seq}}
		switch kind {
		case BasisStatement:
			basis.StatementSequence = seq
		case BasisCoordinator:
			basis.CoordinatorCommentID, basis.TakeoverBy = 77, "lead"
		}
		c.ReviewBasis = &basis
		if !named {
			c.ReviewVerdict = ChangeVerdict{Statement: VerdictNotStored}
		}
		f.mergeExtra = map[string]any{"reviewSource": OffrunnerSource, "reviewBasis": basis.Event(), "checkpointRequestHash": basis.CheckpointRequestHash, "takeoverBy": basis.TakeoverBy}
	})
	return f
}

func TestChangeBundleV2ReviewBasis(t *testing.T) {
	for name, c := range map[string]struct {
		build  func(t testing.TB) *changeFixture
		mutate func(f *changeFixture)
		want   string
		fail   bool
	}{
		"a statement basis": {func(t testing.TB) *changeFixture {
			return enforcedChange(t, true, BasisStatement, "no blocking issues", OffrunnerSource)
		}, nil,
			`PASS review verdict: "no blocking issues", stored as event`, false},
		"a statement basis that could not verify": {func(t testing.TB) *changeFixture {
			return enforcedChange(t, true, BasisStatement, "could not verify", OffrunnerSource)
		}, nil,
			`NOT PROVED review verdict: the control plane's review stored "could not verify"`, false},
		"a coordinator basis": {func(t testing.TB) *changeFixture {
			return enforcedChange(t, true, BasisCoordinator, "could not verify", OffrunnerSource)
		}, nil,
			"NOT PROVED review verdict: not proved by a stored review: coordinator takeover by lead (comment 77 on the pull request)", false},
		"a coordinator takeover that names no checkpoint": {func(t testing.TB) *changeFixture {
			return enforcedChange(t, false, BasisCoordinator, "could not verify", OffrunnerSource)
		}, nil,
			"NOT PROVED review verdict: not proved by a stored review: coordinator takeover by lead (comment 77 on the pull request), with no publish checkpoint named", false},
		"a coordinator takeover with no checkpoint that names a statement": {func(t testing.TB) *changeFixture {
			return enforcedChange(t, false, BasisCoordinator, "could not verify", OffrunnerSource)
		}, func(f *changeFixture) { f.p.Change.ReviewBasis.StatementSequence = f.riskAt },
			"FAIL review basis: a coordinator takeover names its comment and who took over", true},
		"a runner statement listed under a coordinator takeover": {func(t testing.TB) *changeFixture {
			return enforcedChange(t, true, BasisCoordinator, "no blocking issues", "")
		}, nil,
			"is not the control plane's review of task version 1 at its publish checkpoint", true},
		"no basis": {func(t testing.TB) *changeFixture {
			return enforcedChange(t, true, BasisNone, "could not verify", OffrunnerSource)
		}, nil,
			"FAIL review basis: the merge recorded no review it was decided on", true},
		"a runner statement as the basis": {func(t testing.TB) *changeFixture {
			return enforcedChange(t, true, BasisStatement, "no blocking issues", "")
		}, nil,
			"FAIL review basis: event ", true},
		"a basis the merge event does not name": {func(t testing.TB) *changeFixture {
			return enforcedChange(t, true, BasisStatement, "no blocking issues", OffrunnerSource)
		},
			func(f *changeFixture) { f.p.Change.ReviewBasis.StatementSequence = f.riskAt }, "FAIL review basis: the bundle says the merge was decided on", true},
		"a v2 bundle with no basis": {func(t testing.TB) *changeFixture {
			return enforcedChange(t, true, BasisStatement, "no blocking issues", OffrunnerSource)
		},
			func(f *changeFixture) { f.p.Change.ReviewBasis = nil }, "FAIL review basis: a forelead-change-bundle-v2 bundle names the review", true},
		"an enforced merge in a v1 bundle": {func(t testing.TB) *changeFixture {
			return enforcedChange(t, true, BasisStatement, "no blocking issues", OffrunnerSource)
		},
			func(f *changeFixture) { f.p.Format = ChangeFormat }, "FAIL review verdict: the merge was decided on the control plane's own review", true},
	} {
		t.Run(name, func(t *testing.T) {
			f := c.build(t)
			if c.mutate != nil {
				c.mutate(f)
			}
			out, err := Verify(f.seal(), Input{RPID: rp, Origin: origin, Signers: f.listFile()})
			got := said(Report{Lines: out.Lines})
			if err != nil || !strings.Contains(got, c.want) || (out.Fail != 0) != c.fail {
				t.Fatalf("want %q (fail %v):\n%s", c.want, c.fail, got)
			}
		})
	}
	f := enforcedChange(t, true, BasisStatement, "no blocking issues", OffrunnerSource)
	var env ChangeEnvelope
	if err := json.Unmarshal(f.seal(), &env); err != nil || env.Format != ChangeFormatV2 {
		t.Fatalf("a v2 payload is sealed as %q: %v", env.Format, err)
	}
	env.Format = ChangeFormat
	raw, _ := json.Marshal(env)
	if out, _ := Verify(raw, Input{RPID: rp, Origin: origin, Signers: f.listFile()}); out.Fail == 0 {
		t.Fatalf("a v2 payload under a v1 label passed:\n%s", said(Report{Lines: out.Lines}))
	}
}

func TestAnEarlierUnconfirmedCriterionPassesTheChecker(t *testing.T) {
	for name, extra := range map[string]map[string]any{
		"a plain unfinished review": {"reason": "the review did not complete", "basis": "none"},
		"only the criterion open": {"reason": "the review finished and only the acceptance criterion is open", "basis": "derived", "changedHash": strings.Repeat("c", 64),
			"calls": []map[string]any{{"kind": "criterion", "batch": 1, "requestSha256": strings.Repeat("3", 64), "answerSha256": strings.Repeat("4", 64)}}},
	} {
		f := plain(t, taskContent("", ""), func(f *changeFixture) {
			payload := map[string]any{"taskId": chTask, "commit": chCommit, "verdict": "could not verify"}
			maps.Copy(payload, extra)
			unsure := f.event(ReviewVerdictKind, payload)
			clean := f.verdict(chCommit, "no blocking issues")
			f.p.Change.ReviewVerdict = ChangeVerdict{Stored: true, Verdict: "no blocking issues", EventSequence: clean, Events: []uint64{unsure, clean}}
		})
		out, err := Verify(f.seal(), Input{RPID: rp, Origin: origin, Signers: f.listFile(), Strict: true})
		if err != nil || out.Code != 0 {
			t.Errorf("%s: %v %s\n%s", name, err, out.Summary(), said(Report{Lines: out.Lines}))
		}
	}
}
