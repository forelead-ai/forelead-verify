package auditexport

import (
	"encoding/json"
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"
)

const overrulePass = "PASS overrule: "

type overruleCase struct {
	source               string
	result, list, record map[string]any
	older, newer         func(f *changeFixture)
	unsigned             bool
	block                map[string]any
	payload              func(f *changeFixture)
	noList, linked       bool
	earlier              []any
}

func finding(id string, more ...any) map[string]any {
	out := map[string]any{"id": hashOf(id), "class": "reviewer", "path": "a.go", "side": "new", "line": 2}
	for i := 0; i < len(more); i += 2 {
		out[more[i].(string)] = more[i+1]
	}
	return out
}

func overruledChange(t testing.TB, edit func(c *overruleCase)) *changeFixture {
	t.Helper()
	p := overruleCase{result: map[string]any{}, list: map[string]any{}, record: map[string]any{}, block: map[string]any{}}
	if edit != nil {
		edit(&p)
	}
	f := newChange(t)
	f.p.Format = ChangeFormatV4
	c := &f.p.Change
	c.Approval, c.Decisions = ChangeApproval{SignatureID: "sig-" + chTask + "-1", Version: 1}, DecisionsNone
	task := f.record(chTask, 1, taskContent("", prWorked), "merge:approved")
	version, accepted := 1, CheckedVersion{Version: 1, TaskHash: task.ContentHash, Commit: chCommit}
	if p.linked {
		one := task
		accepted.Commit = chOlder
		task, version = f.record(chTask, 2, taskContent("", prWorked+`,"x":1`), ""), 2
		f.record("link-1", 1, fmt.Sprintf(`{"derivedFrom":[],"kind":"task-refresh-link","newBase":%q,"newCommit":%q,"newHash":%q,"newVersion":2,"oldCommit":%q,"oldHash":%q,"oldVersion":1,"taskId":%q}`,
			strings.Repeat("d", 40), chCommit, task.ContentHash, chOlder, one.ContentHash, chTask), "")
		c.Links = []string{"link-1"}
	}
	f.finish(task, chCommit, accepted, func(f *changeFixture) {
		if p.linked {
			f.verdict(chOlder, "blocking")
		}
		if p.older != nil {
			p.older(f)
		}
		basis := ReviewBasis{Source: p.source, Kind: BasisOverrule, RecordID: prRecord}
		result := map[string]any{"taskId": chTask, "version": version, "taskHash": task.ContentHash, "commit": chCommit, "verdict": "blocking"}
		if p.source != "" {
			basis.CheckpointRequestHash, c.Checked.CheckpointRequestHash = prRequest, prRequest
			result["source"], result["checkpointRequestHash"] = p.source, prRequest
		}
		maps.Copy(result, p.result)
		seq := f.event(ReviewVerdictKind, result)
		hash := f.eventAt(seq).Hash
		list := map[string]any{"taskId": chTask, "version": version, "taskHash": task.ContentHash, "commit": chCommit, "verdictSequence": seq, "verdictHash": hash, "withoutFindings": "could not verify", "findings": []any{finding("f1"), finding("f2", "class", "code")},
			"undecided": []any{finding("u1", "line", 9)}, "openPoints": []string{openUndecided, settledByPerson[0]}}
		maps.Copy(list, p.list)
		if !p.noList {
			f.event(ReviewFindingsKind, list)
		}
		block := map[string]any{"commit": chCommit, "verdictSequence": fmt.Sprint(seq), "verdictHash": hash, "findings": []any{finding("f1", "reason", "It is \"saved\" earlier.\nPASS nothing"), finding("f2", "class", "code", "reason", "A test key.")},
			"undecided": []any{finding("u1", "line", 9, "reason", "Once a day.")}, "openPoints": []any{map[string]any{"point": settledByPerson[0], "reason": "I tried it."}}}
		maps.Copy(block, p.block)
		record := map[string]any{"kind": PersonReviewKind, "decision": OverruleDecision, "subject": "task", "task": map[string]any{"id": chTask, "version": version, "hash": task.ContentHash},
			"workspaceId": "ws-1", "repository": chRepo, "prNumber": fmt.Sprint(chPR), "base": "main", "commit": chCommit, "fingerprint": hashOf("x"), "results": append(p.earlier, block),
			"proposedBy": "u2", "githubUserId": "2002", "derivedFrom": []string{}}
		maps.Copy(record, p.record)
		content, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		meaning := OverruleMeaning
		if p.unsigned {
			meaning = PersonReviewMeaning
		}
		f.record(prRecord, 1, string(content), meaning)
		if p.newer != nil {
			p.newer(f)
		}
		c.ReviewBasis = &basis
		f.mergeExtra = map[string]any{"reviewSource": p.source, "reviewBasis": basis.Event(), "checkpointRequestHash": basis.CheckpointRequestHash}
	})
	c.ReviewVerdict = ChangeVerdict{Stored: true, Verdict: "blocking"}
	for _, e := range f.p.Events {
		var said struct{ Verdict, Commit string }
		if _ = json.Unmarshal([]byte(e.Payload), &said); e.Kind == ReviewVerdictKind && said.Commit == chCommit {
			c.ReviewVerdict.Events = append(c.ReviewVerdict.Events, e.Sequence)
			if said.Verdict == "blocking" {
				c.ReviewVerdict.EventSequence = e.Sequence
			}
		}
	}
	for i := range f.p.Signatures {
		f.p.Signatures[i].SignerID = "u2"
	}
	if p.payload != nil {
		p.payload(f)
	}
	return f
}

func TestChangeBundleV4SaysThatTheReviewDidNotPass(t *testing.T) {
	for name, source := range map[string]string{"the runner's review": "", "the control plane's review": OffrunnerSource} {
		f := overruledChange(t, func(c *overruleCase) {
			c.source = source
			c.older = func(f *changeFixture) { f.verdict(chOlder, "blocking"); f.verdict(chCommit, "could not verify") }
		})
		out, err := Verify(f.seal(), Input{RPID: rp, Origin: origin, Signers: f.datedList("u2"), Strict: true})
		got := said(Report{Lines: out.Lines})
		if err != nil || out.Code != 0 || out.Fail+out.NotProved+out.NotAnchored != 0 {
			t.Fatalf("%s: %v %s\n%s", name, err, out.Summary(), got)
		}
		at := f.p.Change.ReviewVerdict.EventSequence
		wantLines(t, got,
			fmt.Sprintf(`PASS overrule: Forelead's review did NOT pass this change. It said "blocking" for the pull request's final commit (event %d), and Example Approver signed that they overrule every finding of it (signature sig-review-1-1 on record review-1); merge event %d names that record as what the merge rested on`+"\n", at, f.mergeAt),
			fmt.Sprintf(`PASS overrule: event %d, a blocking finding by the AI reviewer in "a.go" line 2 (new side, finding `+hashOf("f1")+`) was overruled. Reason: "It is \"saved\" earlier.\nPASS nothing"`+"\n", at),
			fmt.Sprintf(`event %d, a blocking finding by Forelead's own code in "a.go" line 2 (new side, finding `+hashOf("f2")+`) was overruled. Reason: "A test key."`+"\n", at),
			fmt.Sprintf(`event %d, a possible problem the review neither confirmed nor refuted in "a.go" line 9 (new side, finding `+hashOf("u1")+`) was overruled. Reason: "Once a day."`+"\n", at),
			fmt.Sprintf(`event %d left open that the acceptance criterion was not checked, because a finding blocked; the person settled it. Reason: "I tried it."`+"\n", at),
			"PASS the overrule: its signer is none of the people this check could compare (0 who signed an answer or an approval behind the change, 3 GitHub accounts",
			"NOT CHECKED that the person who signed the overrule was a workspace administrator at that time",
			"NOT CHECKED what the findings say, and that a reason is right",
			"NOT CHECKED that Forelead took back its approval of this change only because of its own review",
			`NOT CHECKED that base branch "main" and the fingerprint of the change, which the record names, are those of the change that merged`,
			fmt.Sprintf("NOT CHECKED that the change blocked in event %d, commit %s of this task, is another change than the one that merged", at-2, chOlder))
		if !strings.Contains(out.Verdict, "Forelead's review did NOT pass this change, and a person overruled it") {
			t.Fatalf("the last line does not name the overrule: %s", out.Verdict)
		}
		if strings.Contains(got, "PASS review verdict") {
			t.Fatalf("it looks as if the review had passed:\n%s", got)
		}
		wantLines(t, said(CheckWith(f.seal(), f.options())), "NOT CHECKED that the passkey on the overrule belongs to the account the record names")
	}
}

func TestChangeBundleV4RefusesForgeries(t *testing.T) {
	set := func(key string, value any) func(c *overruleCase) {
		return func(c *overruleCase) { c.record[key] = value }
	}
	block := func(key string, value any) func(c *overruleCase) {
		return func(c *overruleCase) { c.block[key] = value }
	}
	list := func(key string, value any) func(c *overruleCase) {
		return func(c *overruleCase) { c.list[key] = value }
	}
	payload := func(edit func(p *ChangePayload)) func(c *overruleCase) {
		return func(c *overruleCase) { c.payload = func(f *changeFixture) { edit(&f.p) } }
	}
	answered := func(more ...any) []any {
		return []any{finding("f1", append([]any{"reason", "x"}, more...)...), finding("f2", "class", "code", "reason", "x")}
	}
	const listed = "its list of findings is missing, belongs to another result or holds a field this check does not know"
	const form = "it is not an overrule in the form an instance writes"
	const findings, undecided, open, whole = "does not answer exactly its findings", "does not answer exactly its undecided problems", "does not settle exactly what the review left open", "its findings were not all listed"
	for name, c := range map[string]struct {
		edit func(c *overruleCase)
		want string
	}{
		"a finding left out":                {block("findings", answered()[:1]), findings},
		"a finding made up":                 {block("findings", append(answered(), finding("f3", "reason", "x"))), findings},
		"another line":                      {block("findings", answered("line", 3)), findings},
		"another path":                      {block("findings", answered("path", "b.go")), findings},
		"another side":                      {block("findings", answered("side", "old")), findings},
		"another class":                     {block("findings", answered("class", "code")), findings},
		"no reason":                         {block("findings", answered("reason", " ")), form},
		"an undecided one left out":         {block("undecided", []any{}), undecided},
		"an undecided one without a reason": {block("undecided", []any{finding("u1", "line", 9, "reason", "")}), form},
		"an open point left out":            {block("openPoints", []any{}), open},
		"an open point without a reason":    {block("openPoints", []any{map[string]any{"point": settledByPerson[0], "reason": ""}}), form},
		"an open point nobody can settle": {func(c *overruleCase) {
			c.list["openPoints"] = []string{openUndecided, "some files were not read"}
			c.block["openPoints"] = []any{map[string]any{"point": "some files were not read", "reason": "x"}}
		}, form},
		"findings that were not listed":   {list("notListed", "too many"), whole},
		"undecided ones not listed":       {list("undecided", nil), whole},
		"undecided ones nobody mentioned": {list("openPoints", []string{settledByPerson[0]}), whole},
		"something else was not clean": {func(c *overruleCase) {
			c.list["openPoints"], c.list["undecided"], c.list["withoutFindings"] = []string{}, []any{}, "could not verify"
			c.block["openPoints"], c.block["undecided"] = []any{}, []any{}
		}, whole},
		"no list of findings":                {func(c *overruleCase) { c.noList = true }, listed},
		"the list of another result":         {list("verdictHash", hashOf("x")), listed},
		"the list of another version":        {list("version", 9), listed},
		"the list of another card":           {list("taskHash", hashOf("x")), listed},
		"the list of another review":         {list("reviewId", "x"), listed},
		"half a sequence":                    {list("verdictSequence", 6.5), listed},
		"a list with more than its fields":   {list("quote", "x := 1"), listed},
		"a finding with more than its place": {list("findings", []any{finding("f1", "quote", "x := 1"), finding("f2", "class", "code")}), listed},
		"a point left open twice":            {list("openPoints", []string{openUndecided, openUndecided, settledByPerson[0]}), whole},
		"another word for what was open":     {list("withoutFindings", "unknown"), whole},
		"a list with a key in two cases":     {list("Findings", []any{finding("f1")}), "can't be read: the key "},
		"the list of another task":           {list("taskId", "task-2"), listed},
		"a kind of finding nobody knows": {func(c *overruleCase) {
			c.list["findings"], c.block["findings"] = []any{finding("f1", "class", "hidden-test")}, []any{finding("f1", "class", "hidden-test", "reason", "x")}
		}, form},
		"a finding without a place": {func(c *overruleCase) {
			c.list["findings"], c.block["findings"] = []any{finding("f1", "path", "")}, []any{finding("f1", "path", "", "reason", "x")}
		}, form},
		"a finding listed twice": {func(c *overruleCase) {
			c.list["findings"], c.block["findings"] = []any{finding("f1"), finding("f1")}, []any{finding("f1", "reason", "x"), finding("f1", "reason", "x")}
		}, form},
		"a reason nobody can see":        {block("findings", answered("reason", "\u200b")), form},
		"an earlier result nobody knows": {func(c *overruleCase) { c.older = func(f *changeFixture) { f.verdict(chCommit, "Blocking") } }, "which is not one a review gives"},
		"an earlier result that can't be read": {func(c *overruleCase) {
			c.older = func(f *changeFixture) {
				f.event(ReviewVerdictKind, map[string]any{"taskId": chTask, "commit": chCommit, "verdict": []string{"blocking"}})
			}
		}, "can't be read: "},
		"an earlier block left out and its list left in": {func(c *overruleCase) {
			c.older = func(f *changeFixture) {
				seq := f.verdict(chCommit, "blocking")
				f.event(ReviewFindingsKind, map[string]any{"taskId": chTask, "commit": chCommit, "verdictSequence": seq})
				f.dropEvent(seq)
			}
		}, "that the record does not cover"},
		"a block of a version with the same edits": {func(c *overruleCase) { c.linked = true }, "for commit \"" + chOlder + "\" is not covered"},
		"another result":                  {block("verdictSequence", "1"), `names a blocking result in event "1", and no such result is stored there`},
		"another hash":                    {block("verdictHash", hashOf("x")), "and no such result is stored there"},
		"a result about another commit":   {block("commit", chOlder), "and no such result is stored there"},
		"no results":                      {set("results", []any{}), form},
		"an earlier block of the commit":  {func(c *overruleCase) { c.older = func(f *changeFixture) { f.verdict(chCommit, "blocking") } }, "is not covered"},
		"a later block of the commit":     {func(c *overruleCase) { c.newer = func(f *changeFixture) { f.verdict(chCommit, "blocking") } }, "is not a blocking one that the record names"},
		"a later result of the commit":    {func(c *overruleCase) { c.newer = func(f *changeFixture) { f.verdict(chCommit, "could not verify") } }, "is not a blocking one that the record names"},
		"another commit in the record":    {set("commit", chOlder), "the overrule the merge rests on, is about commit " + chOlder},
		"another task version":            {set("task", map[string]any{"id": chTask, "version": 2, "hash": hashOf("x")}), "is about task version 2"},
		"no fingerprint":                  {set("fingerprint", "x"), form},
		"a field in capitals":             {func(c *overruleCase) { c.record["Base"] = "main"; delete(c.record, "base") }, "is given twice"},
		"a field nobody knows":            {set("waives", "x"), "it does not have the fields of an overrule of a task"},
		"a person's own review":           {set("decision", PersonReviewDecision), `it holds the decision "reviewed"`},
		"a signature of another meaning":  {func(c *overruleCase) { c.unsigned = true }, `has no "review-override:overruled" signature by the person who wrote it`},
		"another signer":                  {set("proposedBy", "u3"), `has no "review-override:overruled" signature by the person who wrote it`},
		"a signer who worked on it":       {set("githubUserId", "1003"), "so their overrule can't count for it"},
		"no record":                       {payload(func(p *ChangePayload) { p.Records = p.Records[:1] }), "the file does not hold it"},
		"no basis":                        {payload(func(p *ChangePayload) { p.Change.ReviewBasis = nil }), "names the signed overrule its merge was decided on"},
		"a verdict line that says passed": {payload(func(p *ChangePayload) { p.Change.ReviewVerdict.Verdict = "no blocking issues" }), "does not show the blocking result"},
		"a verdict line without an event": {payload(func(p *ChangePayload) { p.Change.ReviewVerdict.Events = nil }), "does not show the blocking result"},
		"a result of another version":     {func(c *overruleCase) { c.result["version"], c.list["version"] = 2, 2 }, "names no result of the review of the checked version"},
		"a result stored after the signature": {func(c *overruleCase) {
			raw, _ := json.Marshal(map[string]any{"taskId": chTask, "version": 1, "taskHash": hashOf(taskContent("", prWorked)), "commit": chCommit, "verdict": "blocking"})
			later := nextEvent(t, &Event{Sequence: 49, Hash: hashOf("x")}, "ws-1", ReviewVerdictKind, string(raw), time.Date(2026, 11, 1, 0, 50, 0, 0, time.UTC))
			c.result["verdict"], c.noList, c.block["verdictSequence"], c.block["verdictHash"] = "could not verify", true, "50", later.Hash
			c.newer = func(f *changeFixture) {
				f.p.Events, f.prev = append(f.p.Events, later), &later
				f.event(ReviewFindingsKind, map[string]any{"taskId": chTask, "version": 1, "taskHash": hashOf(taskContent("", prWorked)), "commit": chCommit, "verdictSequence": 50, "verdictHash": later.Hash, "withoutFindings": "could not verify", "findings": []any{finding("f1"), finding("f2", "class", "code")},
					"undecided": []any{finding("u1", "line", 9)}, "openPoints": []string{openUndecided, settledByPerson[0]}})
			}
		}, "overrules the result in event 50, which was stored after the person signed"},
		"the review of another version": {func(c *overruleCase) {
			c.source = OffrunnerSource
			c.payload = func(f *changeFixture) { f.p.Change.Checked.CheckpointRequestHash = hashOf("x") }
		}, "it is not about the review of the checked version"},
		"a changed reason": {payload(func(p *ChangePayload) {
			rec := &p.Records[len(p.Records)-1]
			rec.Canonical = strings.Replace(rec.Canonical, "test key", "real key", 1)
			rec.ContentHash = hashOf(rec.Canonical)
		}), "FAIL record review-1 version 1: the trail records content hash"},
		"a v1 bundle": {payload(func(p *ChangePayload) { p.Format, p.Change.ReviewBasis = ChangeFormat, nil }), "a forelead-change-bundle-v1 bundle cannot show that; it needs forelead-change-bundle-v4"},
		"a v2 bundle": {func(c *overruleCase) {
			c.source, c.payload = OffrunnerSource, func(f *changeFixture) { f.p.Format = ChangeFormatV2 }
		}, "a forelead-change-bundle-v2 bundle cannot show that"},
		"a v3 bundle": {payload(func(p *ChangePayload) { p.Format, p.ReviewReport = ChangeFormatV3, &ReviewReport{Text: prReport} }), "a forelead-change-bundle-v3 bundle cannot show that"},
	} {
		t.Run(name, func(t *testing.T) {
			f := overruledChange(t, c.edit)
			out, err := Verify(f.seal(), Input{RPID: rp, Origin: origin, Signers: f.datedList("u2")})
			got := said(Report{Lines: out.Lines})
			if err != nil || out.Fail == 0 || !strings.Contains(got, c.want) || strings.Contains(got, overrulePass) || strings.Contains(got, "PASS review verdict") {
				t.Fatalf("want %q, %v:\n%s", c.want, err, got)
			}
		})
	}
}

func TestAnOverruleInAnotherMergeEventIsNoCleanReview(t *testing.T) {
	for name, build := range map[string]func() *changeFixture{
		ChangeFormat: func() *changeFixture { return plainChange(t) },
		ChangeFormatV2: func() *changeFixture {
			return enforcedChange(t, true, BasisStatement, "no blocking issues", OffrunnerSource)
		},
	} {
		f := build()
		if got := said(CheckWith(f.seal(), f.options())); !strings.Contains(got, "PASS review verdict") {
			t.Fatalf("%s:\n%s", name, got)
		}
		seq := f.event("task.merge.attempted", map[string]any{"taskId": chTask, "version": 1, "commit": chCommit, "action": "merge", "result": "merged", "repository": chRepo, "prNumber": chPR, "reviewBasis": BasisOverrule + ":" + prRecord})
		f.p.ChainHead = Head{Sequence: seq, Hash: f.eventAt(seq).Hash}
		if got := said(CheckWith(f.seal(), f.options())); strings.Contains(got, "PASS review verdict") || !strings.Contains(got, "a "+name+" bundle cannot show that; it needs "+ChangeFormatV4) {
			t.Errorf("%s hides an overrule:\n%s", name, got)
		}
	}
}
