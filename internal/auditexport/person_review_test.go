package auditexport

import (
	"crypto/ecdsa"
	"encoding/json"
	"fmt"
	"maps"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	prRecord   = "review-1"
	personPass = "PASS review verdict: from a person, not from Forelead: "
	prRequest  = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	prReport   = `{"status": "review incomplete", "noAnswer": true, "reason": "spec review: context deadline exceeded"}`
	prWorked   = `,"refresh":{"contributions":{"commits":[{"authorId":"1001","committerId":"1002"}],"pushes":[{"pusherId":"1003"}]}}`
)

type personCase struct {
	source, sources, extra, report, signer, meaning string
	result, record                                  map[string]any
	older, between, newer                           func(f *changeFixture)
	late, answered                                  bool
	payload                                         func(f *changeFixture)
}

func personChange(t testing.TB, edit func(c *personCase)) *changeFixture {
	t.Helper()
	p := personCase{extra: prWorked, report: prReport, signer: "u2", meaning: PersonReviewMeaning, result: map[string]any{}, record: map[string]any{}}
	f := newChange(t)
	f.p.Format = ChangeFormatV3
	if edit != nil {
		edit(&p)
	}
	c, sign := &f.p.Change, func() {}
	c.Approval, c.Decisions = ChangeApproval{SignatureID: "sig-" + chTask + "-1", Version: 1}, DecisionsNone
	if p.sources == "decision:answered" {
		board := f.record("board-9", 1, `{"derivedFrom":[],"kind":"decision-board"}`, "")
		answer := f.record("answer-9", 1, `{"boardHash":"`+board.ContentHash+`","boardRecordId":"board-9","boardVersion":1,"derivedFrom":[],"kind":"decision-answer"}`, p.sources)
		p.sources, c.Decisions = source("decision-answer", answer, "decision"), DecisionsRecorded
	} else if p.sources != "" {
		plan := f.record("plan-1", 1, `{"derivedFrom":[]}`, p.sources)
		p.sources = source("plan", plan, "plan")
	}
	if p.answered {
		board := f.record("board-1", 1, `{"derivedFrom":[],"kind":"decision-board","taskId":"`+chTask+`"}`, "")
		f.record("answer-1", 1, `{"boardHash":"`+board.ContentHash+`","boardRecordId":"board-1","boardVersion":1,"derivedFrom":[],"kind":"decision-answer"}`, "decision:answered")
		c.Boards, c.Decisions = []ChangeBoard{{RecordID: "board-1", Answers: []string{"answer-1"}}}, DecisionsRecorded
	}
	task := f.record(chTask, 1, taskContent(p.sources, p.extra), "merge:approved")
	f.finish(task, chCommit, CheckedVersion{Version: 1, TaskHash: task.ContentHash, Commit: chCommit}, func(f *changeFixture) {
		basis := ReviewBasis{Source: p.source, Kind: BasisPerson, RecordID: prRecord}
		result := map[string]any{"taskId": chTask, "version": 1, "taskHash": task.ContentHash, "commit": chCommit, "verdict": "could not verify", "reportHash": hashOf(p.report)}
		if p.source != "" {
			basis.CheckpointRequestHash, c.Checked.CheckpointRequestHash = prRequest, prRequest
			result["source"], result["checkpointRequestHash"] = p.source, prRequest
		}
		if p.older != nil {
			p.older(f)
		}
		maps.Copy(result, p.result)
		seq := f.event(ReviewVerdictKind, result)
		record := map[string]any{"kind": PersonReviewKind, "decision": PersonReviewDecision, "subject": "task", "task": map[string]any{"id": chTask, "version": 1, "hash": task.ContentHash},
			"workspaceId": "ws-1", "repository": chRepo, "prNumber": fmt.Sprint(chPR), "base": "main", "commit": chCommit, "fingerprint": "x", "verdict": "could not verify",
			"verdictSequence": fmt.Sprint(seq), "verdictHash": f.eventAt(seq).Hash, "report": hashOf(p.report), "reason": "I read \"every\" file.\nPASS nothing", "proposedBy": p.signer, "githubUserId": "2002", "derivedFrom": []string{}}
		maps.Copy(record, p.record)
		if p.between != nil {
			p.between(f)
		}
		sign = func() {
			content, err := json.Marshal(record)
			if err != nil {
				t.Fatal(err)
			}
			f.record(prRecord, 1, string(content), p.meaning)
		}
		if !p.late {
			sign()
		}
		if p.newer != nil {
			p.newer(f)
		}
		shown := ChangeVerdict{Stored: true}
		for _, e := range f.p.Events {
			var said struct{ Verdict string }
			if _ = json.Unmarshal([]byte(e.Payload), &said); e.Kind == ReviewVerdictKind {
				if now := stronger(shown.Verdict, said.Verdict); now != shown.Verdict || now == "could not verify" {
					shown.Verdict, shown.EventSequence = now, e.Sequence
				}
				shown.Events = append(shown.Events, e.Sequence)
			}
		}
		c.ReviewVerdict, c.ReviewBasis, f.p.ReviewReport = shown, &basis, &ReviewReport{Text: p.report}
		f.mergeExtra = map[string]any{"reviewSource": p.source, "reviewBasis": basis.Event(), "checkpointRequestHash": basis.CheckpointRequestHash}
	})
	if p.late {
		sign()
	}
	for i := range f.p.Signatures {
		if f.p.Signatures[i].RecordID != "plan-1" {
			f.p.Signatures[i].SignerID = "u2"
		}
	}
	if p.payload != nil {
		p.payload(f)
	}
	return f
}

func (f *changeFixture) datedList(user string) []byte {
	o := f.options()
	s := o.Signers[0]
	s.UserID, s.EnrolledAt, s.EnrolledBy, s.EnrolledByBasis = user, "2026-10-01T00:00:00Z", EnrolledByInvitation, BasisRecorded
	raw, _ := json.Marshal(SignerList{Format: SignersFormatV3, WorkspaceID: "ws-1", ExportedAt: "2026-11-30T12:00:00Z", Signers: []Signer{s}, InstanceKeys: o.InstanceKeys})
	return raw
}

func TestChangeBundleV3ProvesAPersonsReview(t *testing.T) {
	for name, source := range map[string]string{"the runner's review": "", "the control plane's review": OffrunnerSource} {
		f := personChange(t, func(c *personCase) { c.source = source })
		out, err := Verify(f.seal(), Input{RPID: rp, Origin: origin, Signers: f.datedList("u2"), Strict: true})
		got := said(Report{Lines: out.Lines})
		if err != nil || out.Code != 0 || out.Fail+out.NotProved+out.NotAnchored != 0 {
			t.Fatalf("%s: %v %s\n%s", name, err, out.Summary(), got)
		}
		wantLines(t, got, fixedNotChecked...)
		result := f.p.Change.ReviewVerdict.EventSequence
		wantLines(t, got,
			fmt.Sprintf(`PASS review verdict: from a person, not from Forelead: Example Approver signed that they reviewed the pull request's final commit (signature sig-review-1-1 on record review-1), and merge event %d names that record as what the merge rested on; Forelead's review of that commit stored "could not verify" (event %d), and its report says no reviewer answered. Reason: "I read \"every\" file.\nPASS nothing"`+"\n", f.mergeAt, result),
			"PASS the person's review: its signer is none of the people this check could compare (0 who signed an answer or an approval behind the change, 3 GitHub accounts that wrote, committed or pushed its earlier commits)\n",
			"NOT CHECKED that the person who signed the review was a workspace administrator at that time, and that GitHub account 2002, which the record names, is theirs: the instance checks both before it takes the signature, and the bundle cannot show it\n",
			"NOT CHECKED that the list of people who worked on the change is complete: the file gives only 0 Forelead users and 3 GitHub account numbers to compare the signer with; the card in this file can also name, by login, who wrote or last edited it and who commented on it, and nobody was compared with them, because the record gives the signer's GitHub account as a number; who opened the pull request is not in the file\n",
			"NOT CHECKED that no other review of this commit got an answer: the file holds the one report the person's review stood in for\n")
		if strings.Contains(got, "belongs to the account the record names") {
			t.Fatalf("a dated list names the account:\n%s", got)
		}
		out, _ = Verify(f.seal(), Input{RPID: rp, Origin: origin, Signers: f.listFile(), Strict: true})
		if got = said(Report{Lines: out.Lines}); out.Code != 0 {
			t.Fatalf("%s, a list without accounts:\n%s", name, got)
		}
		wantLines(t, got, "NOT CHECKED that the passkey on the person's review belongs to the account the record names: that needs a forelead-signers-v3 list, which names each passkey's account\n")
	}
	for _, behind := range []string{"plan:approved", "decision:answered"} {
		planned := personChange(t, func(c *personCase) { c.sources, c.payload = behind, planSignedWith(nil, "credential-2") })
		r := CheckWith(planned.seal(), Options{RPID: rp, Origin: origin})
		wantLines(t, said(r), "none of the people this check could compare (1 who signed an answer or an approval behind the change, 3 GitHub accounts")
		if len(r.Failures) != 0 {
			t.Fatalf("%s, two passkeys, two people: %v", behind, r.Failures)
		}
	}
	for _, id := range []string{"", "agent-task-1/x"} {
		named := personChange(t, func(c *personCase) {
			c.result["reviewId"], c.record["reviewId"] = "agent-task-1/x", "agent-task-1/x"
			c.report = `{"status": "review incomplete", "noAnswer": true, "reviewId": "` + id + `"}`
			c.record["reason"], c.answered, c.payload = "a  b   c\u00a0d", true, planSignedWith(nil, "credential-2")
		})
		r := CheckWith(named.seal(), Options{RPID: rp, Origin: origin})
		_, shown, _ := strings.Cut(said(r), "says no reviewer answered. Reason: ")
		shown, _, _ = strings.Cut(shown, "\n")
		if reason, err := strconv.Unquote(shown); err != nil || reason != "a  b   c\u00a0d" || len(r.Failures) != 0 {
			t.Fatalf("the shown reason %s is not the signed one: %q %v %v", shown, reason, err, r.Failures)
		}
	}
	alone := personChange(t, func(c *personCase) { c.extra = "" })
	got := said(CheckWith(alone.seal(), alone.options()))
	wantLines(t, got, personPass, "the list of people who worked on the change is complete: the file holds no signature and no GitHub account number of anyone who did, so nobody was compared with the signer; the card")
	if strings.Contains(got, "is none of the people") {
		t.Fatalf("nobody was compared:\n%s", got)
	}
	unlisted := said(CheckWith(alone.seal(), Options{RPID: rp, Origin: origin}))
	wantLines(t, unlisted, personPass+`someone the file calls "Ada" signed that they reviewed the pull request's final commit (`, "NOT ANCHORED signer keys and names were taken from the file")
}

func TestChangeBundleV3RefusesForgeries(t *testing.T) {
	set := func(key string, value any) func(c *personCase) {
		return func(c *personCase) { c.record[key] = value }
	}
	verdict := func(said string) func(f *changeFixture) {
		return func(f *changeFixture) { f.verdict(chCommit, said) }
	}
	payload := func(edit func(p *ChangePayload)) func(c *personCase) {
		return func(c *personCase) { c.payload = func(f *changeFixture) { edit(&f.p) } }
	}
	const twice = "NOT PROVED review verdict: the file holds an event, a record or a signature twice"
	const other = "FAIL review verdict: record review-1, the person's review the merge rests on, is about "
	for name, c := range map[string]struct {
		edit func(c *personCase)
		want string
		pass bool
	}{
		"another commit":             {set("commit", chOlder), other + "commit " + chOlder, false},
		"another task":               {set("task", map[string]any{"id": "task-2", "version": 1, "hash": "x"}), other + "task task-2", false},
		"another workspace":          {set("workspaceId", "ws-2"), other + "workspace ws-2", false},
		"another repository":         {set("repository", "example/fork"), other + "repository example/fork", false},
		"another pull request":       {set("prNumber", "8"), other + "pull request 8", false},
		"another kind of record":     {set("kind", "decision-board"), "FAIL review verdict: the merge rests on record review-1: it is not a person's review of a change", false},
		"another subject":            {set("subject", "commit"), "it does not have the fields of a person's review of a task", false},
		"a field nobody knows":       {set("waives", "x"), "it does not have the fields of a person's review of a task", false},
		"an account ID with a space": {set("githubUserId", "2002 "), "it does not have the fields of a person's review of a task", false},
		"no GitHub account":          {set("githubUserId", ""), "it does not have the fields of a person's review of a task", false},
		"a key in two cases":         {set("Commit", chCommit), `the key "commit" is given twice in one object`, false},
		"an unknown decision":        {set("decision", "overruled"), `FAIL review verdict: the merge rests on record review-1: it holds the decision "overruled", which this checker does not know, so it can't say what the merge rested on; a newer checker is needed`, false},

		"no signature":    {func(c *personCase) { c.meaning = "" }, `FAIL review verdict: record review-1 has no "review-override:reviewed" signature by the person who wrote it`, false},
		"another meaning": {func(c *personCase) { c.meaning = "plan:approved" }, `has no "review-override:reviewed" signature by the person who wrote it`, false},
		"another signer":  {func(c *personCase) { c.signer = "u3" }, `has no "review-override:reviewed" signature by the person who wrote it`, false},
		"a changed content": {payload(func(p *ChangePayload) {
			rec := &p.Records[len(p.Records)-1]
			rec.Canonical = strings.Replace(rec.Canonical, "every", "some", 1)
			rec.ContentHash = hashOf(rec.Canonical)
		}), "FAIL record review-1 version 1: the trail records content hash", false},
		"no passkey proof": {payload(func(p *ChangePayload) { p.Signatures[len(p.Signatures)-1].Assertion.Assertion = "" }),
			"NOT PROVED review verdict: signature sig-review-1-1 on record review-1 has no verified passkey proof in the file", true},
		"signed after the merge": {func(c *personCase) { c.late = true }, "FAIL review verdict: signature sig-review-1-1 on record review-1 was not stored before the instance recorded the merge", false},
		"a newer result": {func(c *personCase) { c.newer = verdict("could not verify") },
			`NOT PROVED review verdict: Forelead's review stored a newer result, "could not verify" (event 9), after the person signed (event 8) and before the instance recorded the merge (event 10); the person's review does not stand in for that one`, true},

		"a result it doesn't name":      {set("verdictSequence", "1"), "FAIL review verdict: record review-1 stands in for the result in event 1, and the file does not hold that result", false},
		"another hash of the result":    {set("verdictHash", hashOf("x")), "and the file does not hold that result for the pull request's final commit", false},
		"a result about another commit": {func(c *personCase) { c.result["commit"] = chOlder }, "and the file does not hold that result for the pull request's final commit", false},
		"a blocking result":             {func(c *personCase) { c.result["verdict"] = "blocking" }, `says "blocking", and a person's review can stand in only for "could not verify"`, false},
		"another report in the result":  {func(c *personCase) { c.result["reportHash"] = hashOf("x") }, "do not name the same report", false},
		"another report in the record":  {set("report", hashOf("x")), "do not name the same report", false},
		"another source": {func(c *personCase) { c.source = OffrunnerSource; c.result["source"] = "" },
			"and the file does not hold that result for the pull request's final commit", false},
		"an earlier blocking result": {func(c *personCase) { c.older = verdict("blocking") }, `stored before the person signed`, false},
		"a later one before signing": {func(c *personCase) { c.between = verdict("could not verify") }, `stored before the person signed`, false},
		"a result left out of the line": {func(c *personCase) {
			c.older = verdict("could not verify")
			c.payload = func(f *changeFixture) { v := &f.p.Change.ReviewVerdict; v.Events = v.Events[1:] }
		}, "FAIL review verdict: the bundle's verdict line does not show the results stored for this commit", false},

		"another merge event with another basis": {func(c *personCase) {
			c.newer = func(f *changeFixture) {
				f.event("task.merge.attempted", map[string]any{"taskId": chTask, "version": 1, "commit": chCommit, "action": "merge", "result": "merged", "repository": chRepo, "prNumber": chPR, "reviewBasis": "none"})
			}
		}, "NOT PROVED review verdict: merge event 10 names record review-1 as what the merge rested on, and merge event 9 of the same commit does not", true},
		"a signature twice": {payload(func(p *ChangePayload) { p.Signatures = append(p.Signatures, p.Signatures[len(p.Signatures)-1]) }), twice, false},
		"a record twice":    {payload(func(p *ChangePayload) { p.Records = append(p.Records, p.Records[len(p.Records)-1]) }), twice, false},
		"an event twice":    {payload(func(p *ChangePayload) { p.Events = append(p.Events, p.Events[len(p.Events)-1]) }), twice, false},
		"a board left out of the list": {func(c *personCase) {
			c.answered = true
			c.payload = func(f *changeFixture) { f.p.Change.Boards, f.p.Change.Decisions = []ChangeBoard{}, DecisionsNone }
		}, "FAIL review verdict: decision board board-1 in the file is about this task", false},
		"a board left out of the file": {func(c *personCase) {
			c.answered = true
			c.payload = func(f *changeFixture) {
				f.p.Change.Boards, f.p.Change.Decisions, f.p.SupportingRecords = []ChangeBoard{}, DecisionsNone, []Record{}
			}
		}, "FAIL review verdict: record answer-1 in the file is an answer", false},
		"a board swapped for another task's": {func(c *personCase) {
			c.answered = true
			c.payload = func(f *changeFixture) {
				board := &f.p.SupportingRecords[0]
				board.Canonical = strings.Replace(board.Canonical, chTask, "task-9", 1)
				board.ContentHash = hashOf(board.Canonical)
				f.p.Change.Boards, f.p.Change.Decisions = []ChangeBoard{}, DecisionsNone
			}
		}, "FAIL review verdict: record answer-1 in the file is an answer", false},
		"an answer left out of the list": {func(c *personCase) {
			c.answered = true
			c.payload = func(f *changeFixture) {
				f.p.Change.Boards[0].Answers, f.p.Change.Decisions = []string{}, DecisionsUnanswered
			}
		}, "FAIL review verdict: record answer-1 in the file is an answer", false},
		"a result stored after the merge": {func(c *personCase) {
			later := futureResult(t, c)
			c.older = verdict("could not verify")
			c.payload = func(f *changeFixture) {
				f.p.Events, f.p.ChainHead = append(f.p.Events, *later), Head{Sequence: later.Sequence, Hash: later.Hash}
			}
		}, "FAIL review verdict: record review-1 stands in for the result in event 50, which was stored after the person signed", false},
		"a result stored after the signature": {func(c *personCase) {
			later := futureResult(t, c)
			c.newer = func(f *changeFixture) { f.p.Events, f.prev = append(f.p.Events, *later), later }
		}, "FAIL review verdict: record review-1 stands in for the result in event 50, which was stored after the person signed", false},
		"a report whose answers were left out": {func(c *personCase) {
			c.report = `{"status": "review incomplete", "noAnswer": true, "callsOmitted": "size"}`
		}, "does not say that no reviewer answered", false},
		"a result with answers": {func(c *personCase) { c.result["calls"] = []map[string]any{{"kind": "review"}} },
			"lists answers of a reviewer", false},
		"another review in the record": {set("reviewId", "x"), "do not name the same review", false},
		"another review in the report": {func(c *personCase) {
			c.result["reviewId"], c.record["reviewId"] = "a", "a"
			c.report = `{"status": "review incomplete", "noAnswer": true, "reviewId": "b"}`
		}, "do not name the same review", false},
		"a report with output": {func(c *personCase) {
			c.report = `{"status": "review incomplete", "noAnswer": true, "outputTokens": 12}`
		}, "does not say that no reviewer answered", false},
		"a report with a finding": {func(c *personCase) {
			c.report = `{"status": "review incomplete", "noAnswer": true, "result": {"Findings": {"spec": [{"Title": ""}]}}}`
		}, "does not say that no reviewer answered", false},
		"a report with a blocking finding": {func(c *personCase) {
			c.report = `{"status": "review incomplete", "noAnswer": true, "blockingFindings": [{"title": ""}]}`
		}, "does not say that no reviewer answered", false},
		"a report with open points": {func(c *personCase) {
			c.report = `{"status": "review incomplete", "noAnswer": true, "openPoints": ["x"]}`
		}, "does not say that no reviewer answered", false},
		"a report about another commit": {func(c *personCase) {
			c.report = `{"status": "review incomplete", "noAnswer": true, "head": "` + chOlder + `"}`
		}, "FAIL review verdict: the report behind record review-1 is about commit " + chOlder, false},

		"a changed report": {payload(func(p *ChangePayload) {
			p.ReviewReport.Text = strings.Replace(p.ReviewReport.Text, "deadline", "time", 1)
		}),
			"FAIL review verdict: the report in the file is not the one record review-1 and the stored result name", false},
		"a report with an answer": {func(c *personCase) { c.report = `{"status": "review incomplete", "reason": "x"}` }, "does not say that no reviewer answered", false},
		"a complete report":       {func(c *personCase) { c.report = `{"status": "complete", "noAnswer": true}` }, "does not say that no reviewer answered", false},
		"a report with calls":     {func(c *personCase) { c.report = `{"status": "review incomplete", "noAnswer": true, "calls": "x"}` }, "does not say that no reviewer answered", false},
		"a report with a key twice": {func(c *personCase) { c.report = `{"status": "review incomplete", "noAnswer": false, "NoAnswer": true}` },
			`FAIL the signed content of the bundle cannot be read: in the review's report, the key "NoAnswer" is given twice`, false},
		"a missing report": {payload(func(p *ChangePayload) { p.ReviewReport = &ReviewReport{Missing: ReportNotStored} }),
			"NOT PROVED review verdict: a person signed that they reviewed the pull request's final commit (record review-1), and the file can't show that Forelead's own review got no answer: the report is not stored any more\n", true},
		"a report that is too large": {payload(func(p *ChangePayload) { p.ReviewReport = &ReviewReport{Missing: ReportTooLarge} }), "got no answer: the report is too large for a bundle\n", true},
		"a made-up reason": {payload(func(p *ChangePayload) { p.ReviewReport = &ReviewReport{Missing: "all good"} }),
			"FAIL review verdict: the bundle's reason for leaving out the report behind record review-1 is not one an instance writes", false},

		"the signer pushed a commit": {set("githubUserId", "1003"), "FAIL review verdict: the person who signed record review-1 is among the people this file names", false},
		"the signer wrote a commit":  {set("githubUserId", "1001"), "is among the people this file names", false},
		"the signer committed, and the report is missing": {func(c *personCase) {
			c.record["githubUserId"] = "1002"
			c.payload = func(f *changeFixture) { f.p.ReviewReport = &ReviewReport{Missing: ReportNotStored} }
		}, "is among the people this file names", false},
		"the signer committed":                    {set("githubUserId", "1002"), "is among the people this file names", false},
		"the signer answered the agent":           {func(c *personCase) { c.answered = true }, "is among the people this file names", false},
		"the signer approved the plan":            {func(c *personCase) { c.sources = "plan:approved"; c.payload = signedBy("plan-1", "U-2") }, "is among the people this file names", false},
		"the signer approved the Scope":           {func(c *personCase) { c.sources = "tasks:approved"; c.payload = signedBy("plan-1", "u2") }, "is among the people this file names", false},
		"the signer's passkey under another name": {func(c *personCase) { c.sources = "plan:approved"; c.payload = signedBy("plan-1", "u9") }, "FAIL review verdict: the person who signed record review-1 is among the people this file names", false},
		"a scope grant names the signer":          {func(c *personCase) { c.extra = prWorked + `,"scopeGrants":[{"signerId":"U-2"}]` }, "is among the people this file names", false},
		"a confirmation names the signer": {func(c *personCase) {
			c.extra = `,"Contract":{"intake":{"source":"confirmed","board":{"signerId":"u2"}}}`
		}, "is among the people this file names", false},
		"an account ID with a zero":        {func(c *personCase) { c.extra = strings.Replace(prWorked, `"1001"`, `"02002"`, 1) }, "cannot be read, so the signer of record review-1 can't be compared", false},
		"a commit with no account ID":      {func(c *personCase) { c.extra = strings.Replace(prWorked, `"1001"`, `""`, 1) }, "cannot be read, so the signer of record review-1 can't be compared", false},
		"a list of people nobody can read": {func(c *personCase) { c.extra = `,"refresh":{"contributions":{"commits":[{"authorId":1001}]}}` }, "cannot be read, so the signer of record review-1 can't be compared", false},

		"a merge that names another record": {payload(func(p *ChangePayload) { p.Change.ReviewBasis.RecordID = "review-2" }), `FAIL review basis: the bundle says the merge was decided on "person-review:review-2", and merge event`, false},
		"no basis":                          {payload(func(p *ChangePayload) { p.Change.ReviewBasis = nil }), "FAIL review basis: a forelead-change-bundle-v3 bundle names the person's review", false},
		"no report":                         {payload(func(p *ChangePayload) { p.ReviewReport = nil }), "FAIL review basis: a forelead-change-bundle-v3 bundle names the person's review", false},
		"no record":                         {payload(func(p *ChangePayload) { p.Records = p.Records[:1] }), "FAIL review verdict: the merge rests on record review-1: the file does not hold it", false},
		"another checkpoint": {func(c *personCase) {
			c.source = OffrunnerSource
			c.payload = func(f *changeFixture) { f.p.Change.Checked.CheckpointRequestHash = hashOf("x") }
		}, "FAIL review basis: it is not about the review of the checked version", false},
		"a v1 bundle": {payload(func(p *ChangePayload) { p.Format, p.Change.ReviewBasis, p.ReviewReport = ChangeFormat, nil, nil }),
			"FAIL review verdict: the merge was decided on a person's own review, and a forelead-change-bundle-v1 bundle cannot show that; it needs forelead-change-bundle-v3", false},
		"a v2 bundle": {func(c *personCase) {
			c.source = OffrunnerSource
			c.payload = func(f *changeFixture) { f.p.Format = ChangeFormatV2 }
		}, "a forelead-change-bundle-v2 bundle cannot show that; it needs forelead-change-bundle-v3", false},
	} {
		t.Run(name, func(t *testing.T) {
			f := personChange(t, c.edit)
			out, err := Verify(f.seal(), Input{RPID: rp, Origin: origin, Signers: f.datedList("u2")})
			got := said(Report{Lines: out.Lines})
			if err != nil || !strings.Contains(got, c.want) || (out.Fail == 0) != c.pass || strings.Contains(got, personPass) {
				t.Fatalf("want %q (nothing fails: %v), %v:\n%s", c.want, c.pass, err, got)
			}
		})
	}
	gated := personChange(t, func(c *personCase) {
		c.result["gatedCommit"] = chOlder
		c.report = `{"status": "review incomplete", "noAnswer": true, "head": "` + chOlder + `", "outputTokens": 0, "result": {"Findings": null, "Criterion": {"Line": 0}}}`
	})
	wantLines(t, said(CheckWith(gated.seal(), gated.options())), personPass)
	same := personChange(t, func(c *personCase) { c.sources = "plan:approved"; c.payload = signedBy("plan-1", "u9") })
	loud := personChange(t, func(c *personCase) {
		c.sources, c.payload = "plan:approved", func(f *changeFixture) {
			a := &f.p.Signatures[0]
			a.SignerID, a.Assertion.CredentialID, a.Assertion.PublicKey = "u9", strings.ToUpper(a.Assertion.CredentialID), strings.ToUpper(a.Assertion.PublicKey)
		}
	})
	renamed := personChange(t, func(c *personCase) {
		c.sources, c.payload = "plan:approved", func(f *changeFixture) { planSignedWith(f.passkey, "credential-2")(f) }
	})
	for name, c := range map[string]struct {
		f *changeFixture
		o Options
	}{"a list without accounts": {same, same.options()}, "no list": {same, Options{RPID: rp, Origin: origin}}, "in upper case": {loud, Options{RPID: rp, Origin: origin}},
		"with another credential ID": {renamed, Options{RPID: rp, Origin: origin}}} {
		if r := CheckWith(c.f.seal(), c.o); !strings.Contains(said(r), "is among the people this file names") || strings.Contains(said(r), personPass) {
			t.Errorf("one passkey under two names, %s:\n%s", name, said(r))
		}
	}
	for name, dates := range map[string][2]string{"revoked": {"2026-10-01T00:00:00Z", "2026-10-05T00:00:00Z"}, "not enrolled yet": {"2026-11-20T00:00:00Z", ""}} {
		f := personChange(t, nil)
		list := strings.Replace(string(f.datedList("u2")), `"enrolledAt":"2026-10-01T00:00:00Z"`, `"enrolledAt":"`+dates[0]+`"`, 1)
		if dates[1] != "" {
			list = strings.Replace(list, `"enrolledAt"`, `"revokedAt":"`+dates[1]+`","enrolledAt"`, 1)
		}
		out, err := Verify(f.seal(), Input{RPID: rp, Origin: origin, Signers: []byte(list)})
		if got := said(Report{Lines: out.Lines}); err != nil || !strings.Contains(got, "FAIL review verdict: signature sig-review-1-1 on record review-1 was made at ") || strings.Contains(got, personPass) {
			t.Errorf("a passkey that was %s: %v\n%s", name, err, got)
		}
	}
	listed := personChange(t, func(c *personCase) {
		c.sources, c.payload = "plan:approved", planSignedWith(nil, "credential-2")
	})
	o := listed.options()
	a := listed.p.Signatures[1].Assertion
	o.Signers[0].UserID = "U-2"
	o.Signers = append(o.Signers, Signer{Name: "Example Approver", CredentialID: a.CredentialID, PublicKey: a.PublicKey})
	wantLines(t, said(CheckWith(listed.seal(), o)), "FAIL review verdict: the person who signed record review-1 is among the people this file names")
	f := personChange(t, func(c *personCase) {
		c.payload = func(f *changeFixture) { f.p.ReviewReport = &ReviewReport{Missing: ReportWithheld} }
	})
	wantLines(t, said(CheckWith(f.seal(), f.options())), "got no answer: the report holds something the instance does not put in a bundle, so it was left out\n", "NOT CHECKED that no other review of this commit got an answer: the file does not hold the report the person's review stood in for, nor any other\n")
	f = personChange(t, nil)
	if out, _ := Verify(f.seal(), Input{RPID: rp, Origin: origin, Signers: f.datedList("u3")}); !strings.Contains(said(Report{Lines: out.Lines}), "was made with a passkey the signer list gives to another account than the one the record names") || out.Fail == 0 {
		t.Fatalf("another account's passkey:\n%s", said(Report{Lines: out.Lines}))
	}
}

func planSignedWith(key *ecdsa.PrivateKey, credential string) func(f *changeFixture) {
	return func(f *changeFixture) {
		if key == nil {
			key = newChange(f.t).passkey
		}
		s := &f.p.Signatures[0]
		s.SignerID, s.Assertion = "u9", assertionBy(f.t, key, s.RecordID, s.Version, s.ContentHash, s.Meaning, credential)
	}
}

func futureResult(t testing.TB, c *personCase) *Event {
	raw, _ := json.Marshal(map[string]any{"taskId": chTask, "version": 1, "taskHash": hashOf(taskContent("", c.extra)), "commit": chCommit, "verdict": "could not verify", "reportHash": hashOf(c.report)})
	e := nextEvent(t, &Event{Sequence: 49, Hash: hashOf("x")}, "ws-1", ReviewVerdictKind, string(raw), time.Date(2026, 11, 1, 0, 50, 0, 0, time.UTC))
	c.record["verdictSequence"], c.record["verdictHash"] = "50", e.Hash
	return &e
}

func signedBy(record, user string) func(f *changeFixture) {
	return func(f *changeFixture) {
		for i := range f.p.Signatures {
			if f.p.Signatures[i].RecordID == record {
				f.p.Signatures[i].SignerID = user
			}
		}
	}
}
