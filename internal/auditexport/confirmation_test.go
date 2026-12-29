package auditexport

import (
	"encoding/json"
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"
)

const confirmationPass = "PASS confirmation: "

func criterionOnly() map[string]any {
	call := func(kind, axis string) map[string]any {
		out := map[string]any{"kind": kind, "batch": 1, "requestSha256": hashOf(kind + axis), "answerSha256": hashOf(axis + kind)}
		if axis != "" {
			out["axis"] = axis
		}
		return out
	}
	return map[string]any{"verdict": unverified, "reportedVerdict": unverified, "basis": "derived", "reason": ReasonCriterionOnly, "gatedCommit": strings.Repeat("4", 40), "base": strings.Repeat("5", 40),
		"reviewId": "review-7", "reviewerModel": "reviewer-model", "promptVersion": strings.Repeat("1", 12), "requestVersion": strings.Repeat("2", 12),
		"controlPlanePromptVersion": strings.Repeat("1", 12), "controlPlaneRequestVersion": strings.Repeat("2", 12), "withheldCalls": 0, "unfinishedCalls": 0,
		"reportHash": hashOf("report"), "changedHash": hashOf("a.go"), "calls": []any{call("seat", "standards"), call("seat", "spec"), call("verifier", ""), call("criterion", ""), call("criterion", "")}}
}

func confirmedPoint(reason string) []any {
	return []any{map[string]any{"point": CriterionUnconfirmed, "reason": reason}}
}

func criterionChange(t testing.TB, edit func(c *overruleCase)) *changeFixture {
	return overruledChange(t, func(c *overruleCase) {
		c.result, c.noList = criterionOnly(), true
		c.block = map[string]any{"findings": []any{}, "undecided": []any{}, "openPoints": confirmedPoint("I ran it.\nPASS review verdict")}
		if edit != nil {
			edit(c)
		}
		last := c.payload
		c.payload = func(f *changeFixture) {
			v := &f.p.Change.ReviewVerdict
			f.p.Format, v.Verdict, v.EventSequence = ChangeFormatV6, unverified, v.Events[len(v.Events)-1]
			gated(f, `"commit":`, fmt.Sprintf(`"secretScan":{"base":%q},"sourceCommit":%q,"commit":`, strings.Repeat("5", 40), strings.Repeat("4", 40)))
			gated(f, `"status":"passed"}`, fmt.Sprintf(`"status":"passed"},{"name":"web","scope":"unit","status":"skipped","skip":{"patterns":["web/"],"base":%q,"changedHash":%q}}`, strings.Repeat("5", 40), hashOf("a.go")))
			if last != nil {
				last(f)
			}
		}
	})
}

func gated(f *changeFixture, old, new string) {
	g := f.p.GateResults
	g.Evidence = strings.Replace(g.Evidence, old, new, 1)
	g.EvidenceSHA256 = hashOf(g.Evidence)
}

func answeredBlock(c *overruleCase) func(f *changeFixture) {
	return func(f *changeFixture) {
		seq := f.verdict(chOlder, "blocking")
		hash := f.eventAt(seq).Hash
		f.event(ReviewFindingsKind, map[string]any{"taskId": chTask, "commit": chOlder, "verdictSequence": seq, "verdictHash": hash, "withoutFindings": "no blocking issues", "findings": []any{finding("f1")}, "undecided": []any{}, "openPoints": []string{}})
		c.earlier = []any{map[string]any{"commit": chOlder, "verdictSequence": fmt.Sprint(seq), "verdictHash": hash, "findings": []any{finding("f1", "reason", "It is saved.")}, "undecided": []any{}, "openPoints": []any{}}}
	}
}

func TestABundleSaysThatAPersonConfirmedThePointOfTheCard(t *testing.T) {
	for name, c := range map[string]struct {
		edit         func(c *overruleCase)
		more         []string
		block, rules bool
	}{
		"alone": {},
		"after a review that stopped": {edit: func(c *overruleCase) {
			c.older = func(f *changeFixture) { f.verdict(chCommit, unverified) }
		}},
		"with an answer to an earlier block": {edit: func(c *overruleCase) { c.older = answeredBlock(c) }, block: true, more: []string{`was overruled. Reason: "It is saved."`, "NOT CHECKED what the findings say"}},
		"with a block of another change": {edit: func(c *overruleCase) { c.older = func(f *changeFixture) { f.verdict(chOlder, "blocking") } },
			more: []string{"is another change than the one that merged: the confirmation does not cover it"}},
		"with long commit IDs": {edit: func(c *overruleCase) {
			c.result["gatedCommit"], c.result["base"] = strings.Repeat("A", 64), strings.Repeat("b", 64)
			c.payload = func(f *changeFixture) {
				gated(f, strings.Repeat("4", 40), strings.Repeat("A", 64))
				gated(f, strings.Repeat("5", 40), strings.Repeat("b", 64))
				gated(f, strings.Repeat("5", 40), strings.Repeat("b", 64))
			}
		}},
		"with the setting on who may sign": {edit: func(c *overruleCase) {
			c.older = func(f *changeFixture) { f.setting("on", 1); f.signerExtra = checkedSigner("on", 1, chCommit, "u2") }
		}, rules: true, more: []string{"PASS merge of task-1 at commit " + chCommit}},
	} {
		f := criterionChange(t, c.edit)
		out, err := Verify(f.seal(), Input{RPID: rp, Origin: origin, Signers: f.datedList("u2"), Strict: true})
		got := said(Report{Lines: out.Lines})
		if err != nil || out.Code != 0 || out.Fail+out.NotProved+out.NotAnchored != 0 {
			t.Fatalf("%s: %v %s\n%s", name, err, out.Summary(), got)
		}
		wantLines(t, got, append(c.more,
			fmt.Sprintf("\n"+`PASS confirmation: Forelead's review could NOT verify this change, so it did not pass it. For the pull request's final commit it stored "could not verify" (event %d), with the reason "the review finished and only the acceptance criterion is open". Example Approver signed that they confirm themselves that the change does what its card asks (signature sig-review-1-1 on record review-1); merge event %d names that record as what the merge rested on. Their reason: "I ran it.\nPASS review verdict"`+"\n", f.p.Change.ReviewVerdict.EventSequence, f.mergeAt),
			"PASS the confirmation: its signer is none of the people this check could compare",
			"NOT CHECKED that the change does what the card asks, and that the person's reason for confirming it is right",
			"NOT CHECKED that the person who signed the confirmation was a workspace administrator at that time",
			"NOT CHECKED that Forelead took back no approval of this change for another reason than its own review, that nobody else's review blocked it, and that the person who confirmed the point was still an administrator when it merged")...)
		if strings.Contains(got, "\nPASS review verdict") || strings.Contains(got, "did NOT pass this change") || !c.block && strings.Contains(strings.ReplaceAll(got, OverruleMeaning, "")+out.Verdict, "overrule") || strings.Contains(got, "NOT CHECKED what the findings say") != c.block || strings.Contains(got, "PASS merge of task-1") != c.rules {
			t.Errorf("%s: it reads like something else:\n%s", name, got)
		}
		if last := "; Forelead's review could NOT verify this change, and a person confirmed that it does what its card asks"; !strings.Contains(out.Verdict, last) || strings.Contains(out.Verdict, " and overruled what it had blocked in another version") != c.block {
			t.Errorf("%s: %s", name, out.Verdict)
		}
	}
}

func TestAConfirmationNeedsAllItsEvidence(t *testing.T) {
	const form, evidence, line = "it is not an overrule in the form an instance writes", "does not show a finished review that left only the acceptance criterion open", "the bundle's verdict line does not show the could not verify result"
	const other = "is about another commit, base or list of changed files than the check results in this file"
	block := func(key string, value any) func(c *overruleCase) {
		return func(c *overruleCase) { c.block[key] = value }
	}
	result := func(key string, value any) func(c *overruleCase) {
		return func(c *overruleCase) { c.result[key] = value }
	}
	payload := func(edit func(p *ChangePayload)) func(c *overruleCase) {
		return func(c *overruleCase) { c.payload = func(f *changeFixture) { edit(&f.p) } }
	}
	point := func(name string) map[string]any { return map[string]any{"point": name, "reason": "x"} }
	gate := func(old, new string) func(c *overruleCase) {
		return func(c *overruleCase) { c.payload = func(f *changeFixture) { gated(f, old, new) } }
	}
	answer := func(i int, key string, value any) func(c *overruleCase) {
		return func(c *overruleCase) { c.result["calls"].([]any)[i].(map[string]any)[key] = value }
	}
	again := func(i int) func(c *overruleCase) {
		return func(c *overruleCase) { calls := c.result["calls"].([]any); c.result["calls"] = append(calls, calls[i]) }
	}
	stored := func(commit, verdict string) func(f *changeFixture) {
		return func(f *changeFixture) { f.verdict(commit, verdict) }
	}
	for name, c := range map[string]struct {
		edit func(c *overruleCase)
		want string
	}{
		"beside a finding":              {block("findings", []any{finding("f1", "reason", "x")}), form},
		"beside an undecided one":       {block("undecided", []any{finding("u1", "reason", "x")}), form},
		"beside another point":          {block("openPoints", append(confirmedPoint("x"), point(settledByPerson[1]))), form},
		"twice":                         {block("openPoints", append(confirmedPoint("x"), confirmedPoint("x")...)), form},
		"without a reason":              {block("openPoints", confirmedPoint(" ")), form},
		"nothing confirmed":             {block("openPoints", []any{}), form},
		"no list of findings":           {block("findings", nil), form},
		"no list of undecided ones":     {block("undecided", nil), form},
		"the point of a blocked review": {block("openPoints", []any{point(settledByPerson[0])}), form},
		"of another commit":             {block("commit", chOlder), form},
		"two results": {func(c *overruleCase) {
			c.earlier = []any{map[string]any{"commit": chCommit, "verdictSequence": "3", "verdictHash": hashOf("x"), "findings": []any{}, "undecided": []any{}, "openPoints": confirmedPoint("x")}}
		}, form},
		"another hash":                      {block("verdictHash", hashOf("x")), "and no such result is stored there"},
		"another event":                     {block("verdictSequence", "1"), "and no such result is stored there"},
		"a blocking result":                 {result("verdict", "blocking"), "and no such result is stored there"},
		"a clean result":                    {result("verdict", "no blocking issues"), "and no such result is stored there"},
		"another reason":                    {result("reason", "the review did not complete"), evidence},
		"not worked out":                    {result("basis", "none"), evidence},
		"the runner's word":                 {result("basis", "reported"), evidence},
		"reported clean":                    {result("reportedVerdict", "no blocking issues"), evidence},
		"no list of changed files":          {func(c *overruleCase) { delete(c.result, "changedHash") }, evidence},
		"no report":                         {result("reportHash", ""), evidence},
		"another prompt":                    {result("promptVersion", strings.Repeat("3", 12)), evidence},
		"another request":                   {result("requestVersion", strings.Repeat("3", 12)), evidence},
		"an empty list of answers":          {result("calls", []any{}), evidence},
		"no review ID":                      {result("reviewId", ""), evidence},
		"a line break in the review ID":     {result("reviewId", "review\n7"), evidence},
		"a line break in the model":         {result("reviewerModel", "a\nb"), evidence},
		"no model":                          {result("reviewerModel", ""), evidence},
		"a model without end":               {result("reviewerModel", strings.Repeat("m", 257)), evidence},
		"a review ID without end":           {result("reviewId", strings.Repeat("r", 257)), evidence},
		"half a gated commit":               {result("gatedCommit", "444"), evidence},
		"no base":                           {result("base", ""), evidence},
		"a file list that is no hash":       {result("changedHash", "a.go"), evidence},
		"a version that is no hash":         {func(c *overruleCase) { c.result["promptVersion"], c.result["controlPlanePromptVersion"] = "x", "x" }, evidence},
		"a request version that is no hash": {func(c *overruleCase) { c.result["requestVersion"], c.result["controlPlaneRequestVersion"] = "x", "x" }, evidence},
		"an answer without its hash":        {answer(0, "answerSha256", ""), evidence},
		"an answer without its request":     {answer(0, "requestSha256", ""), evidence},
		"an answer to no batch":             {answer(2, "batch", 0), evidence},
		"a batch without its answers":       {answer(2, "batch", 2), evidence},
		"two standards answers":             {again(0), evidence},
		"two verifier answers":              {again(2), evidence},
		"three answers on the criterion":    {again(3), evidence},
		"no answer on the criterion":        {func(c *overruleCase) { c.result["calls"] = c.result["calls"].([]any)[:3] }, evidence},
		"more answers than are stored": {func(c *overruleCase) {
			var all []any
			for b := 1; b <= maxCallCount/3+1; b++ {
				for _, call := range criterionOnly()["calls"].([]any) {
					if one := call.(map[string]any); one["kind"] != "verifier" {
						one["batch"] = b
						all = append(all, one)
					}
				}
			}
			c.result["calls"] = all
		}, evidence},
		"checks of another commit":           {gate(strings.Repeat("4", 40), strings.Repeat("6", 40)), other},
		"checks that name no commit":         {gate(`"sourceCommit"`, `"source"`), other},
		"a skip against another base":        {gate(`"skip":{"patterns":["web/"],"base":"5`, `"skip":{"patterns":["web/"],"base":"6`), other},
		"a secret scan against another base": {gate(`"secretScan":{"base":"5`, `"secretScan":{"base":"6`), other},
		"no secret scan":                     {gate(`"secretScan"`, `"scan"`), other},
		"a skip for other files":             {gate(hashOf("a.go"), hashOf("b.go")), other},
		"a report of a review beside it":     {payload(func(p *ChangePayload) { p.ReviewReport = &ReviewReport{} }), "bundle holds no report of a review, and this one does"},
		"a withheld answer":                  {result("withheldCalls", 1), evidence},
		"an unfinished answer":               {result("unfinishedCalls", 1), evidence},
		"no answers":                         {func(c *overruleCase) { delete(c.result, "calls") }, evidence},
		"no spec answer": {func(c *overruleCase) {
			c.result["calls"] = append(c.result["calls"].([]any)[:1:1], c.result["calls"].([]any)[2:]...)
		}, evidence},
		"an answer about something else":      {func(c *overruleCase) { c.result["calls"].([]any)[2].(map[string]any)["axis"] = "spec" }, evidence},
		"a field nobody knows":                {result("note", "x"), evidence},
		"a field in capitals":                 {func(c *overruleCase) { c.result["Basis"] = "derived"; delete(c.result, "basis") }, evidence},
		"a result with findings":              {func(c *overruleCase) { c.noList = false }, evidence},
		"a result of another version":         {result("version", 2), "names no result of the review of the checked version"},
		"the control plane's review":          {func(c *overruleCase) { c.source = OffrunnerSource }, evidence},
		"a newer unfinished result":           {func(c *overruleCase) { c.newer = stored(chCommit, unverified) }, "the newest result for the commit that merged is event "},
		"a newer block":                       {func(c *overruleCase) { c.newer = stored(chCommit, "blocking") }, "the newest result for the commit that merged is event "},
		"an earlier block of the commit":      {func(c *overruleCase) { c.older = stored(chCommit, "blocking") }, `says "blocking" for the commit that merged`},
		"an earlier clean one of the commit":  {func(c *overruleCase) { c.older = stored(chCommit, "no blocking issues") }, `says "no blocking issues" for the commit that merged`},
		"a block of the same edits left open": {func(c *overruleCase) { c.linked = true }, "is not covered"},
		"a signature of another meaning":      {func(c *overruleCase) { c.unsigned = true }, `has no "review-override:overruled" signature by the person who wrote it`},
		"a signer who worked on it":           {func(c *overruleCase) { c.record["githubUserId"] = "1003" }, "so their confirmation can't count for it"},
		"a verdict line that says blocked":    {payload(func(p *ChangePayload) { p.Change.ReviewVerdict.Verdict = "blocking" }), line},
		"a verdict line that says passed":     {payload(func(p *ChangePayload) { p.Change.ReviewVerdict.Verdict = "no blocking issues" }), line},
		"a verdict line with an older result": {func(c *overruleCase) {
			c.older, c.payload = stored(chCommit, unverified), func(f *changeFixture) { v := &f.p.Change.ReviewVerdict; v.EventSequence = v.Events[0] }
		}, line},
		"signed before the result": {func(c *overruleCase) {
			whole := maps.Clone(c.result)
			maps.Copy(whole, map[string]any{"taskId": chTask, "version": 1, "taskHash": hashOf(taskContent("", prWorked)), "commit": chCommit})
			raw, _ := json.Marshal(whole)
			later := nextEvent(t, &Event{Sequence: 49, Hash: hashOf("x")}, "ws-1", ReviewVerdictKind, string(raw), time.Date(2026, 11, 1, 0, 50, 0, 0, time.UTC))
			c.result["reason"], c.block["verdictSequence"], c.block["verdictHash"] = "the review did not complete", "50", later.Hash
			c.newer = func(f *changeFixture) { f.p.Events, f.prev = append(f.p.Events, later), &later }
		}, "confirms the result in event 50, which was stored after the person signed"},
		"in a v4 bundle": {payload(func(p *ChangePayload) { p.Format = ChangeFormatV4 }), "a forelead-change-bundle-v4 bundle cannot show that; it needs " + ChangeFormatV6},
		"in a v5 bundle": {payload(func(p *ChangePayload) { p.Format = ChangeFormatV5 }), "bundle cannot show that; it needs " + ChangeFormatV6},
		"in a v1 bundle": {payload(func(p *ChangePayload) { p.Format = ChangeFormat }), "bundle cannot show that; it needs " + ChangeFormatV6},
	} {
		t.Run(name, func(t *testing.T) {
			f := criterionChange(t, c.edit)
			out, err := Verify(f.seal(), Input{RPID: rp, Origin: origin, Signers: f.datedList("u2")})
			got := said(Report{Lines: out.Lines})
			if err != nil || out.Fail == 0 || !strings.Contains(got, c.want) || strings.Contains(got, confirmationPass) || strings.Contains(got, overrulePass) || strings.Contains(got, "PASS review verdict") {
				t.Fatalf("want %q, %v:\n%s", c.want, err, got)
			}
		})
	}
}

func TestTheConfirmationFormatHoldsNothingElse(t *testing.T) {
	for name, f := range map[string]*changeFixture{
		"a clean review":             plainChange(t),
		"the control plane's review": enforcedChange(t, true, BasisStatement, "no blocking issues", OffrunnerSource),
		"a person's review":          personChange(t, nil),
		"an overrule":                overruledChange(t, nil),
	} {
		f.p.Format = ChangeFormatV6
		if got := said(CheckWith(f.seal(), f.options())); !strings.Contains(got, "is for a merge that rests on a person's confirmation of a point of the card, and this file names none") || strings.Contains(got, "PASS review verdict") || strings.Contains(got, overrulePass) {
			t.Errorf("%s:\n%s", name, got)
		}
	}
}

func TestAConfirmationDoesNotCountInAFileThatFails(t *testing.T) {
	for name, c := range map[string]struct {
		edit func(f *changeFixture)
		seal func(raw []byte) []byte
		want string
		pass bool
	}{
		"changed after signing": {seal: func(raw []byte) []byte {
			var env ChangeEnvelope
			if err := json.Unmarshal(raw, &env); err != nil {
				t.Fatal(err)
			}
			env.InstanceSignature.Signature = strings.Repeat("0", len(env.InstanceSignature.Signature))
			out, _ := json.Marshal(env)
			return out
		}, want: "NOT PROVED review verdict: the confirmation in record review-1 does not count, because the instance's signature on this file failed"},
		"without check results":                        {edit: func(f *changeFixture) { f.p.GateResults = nil }, want: "NOT PROVED review verdict: the confirmation in record review-1 was not compared with the check results"},
		"without the runner that delivered the checks": {edit: func(f *changeFixture) { f.p.GateResults.DeliveryRunnerID = "" }, want: "NOT PROVED review verdict: the confirmation in record review-1 was not compared with the check results"},
		"with another fault":                           {edit: func(f *changeFixture) { f.p.RunManifests[0].ContentHash = hashOf("x") }, want: confirmationPass, pass: true},
	} {
		f := criterionChange(t, nil)
		if c.edit != nil {
			c.edit(f)
		}
		raw := f.seal()
		if c.seal != nil {
			raw = c.seal(raw)
		}
		out, err := Verify(raw, Input{RPID: rp, Origin: origin, Signers: f.datedList("u2"), Strict: true})
		got := said(Report{Lines: out.Lines})
		if err != nil || out.Code == 0 || !strings.Contains(got, c.want) || strings.Contains(got, confirmationPass) != c.pass || strings.Contains(out.Verdict, "a person confirmed") {
			t.Errorf("%s: %v %s\n%s", name, err, out.Verdict, got)
		}
	}
}

func TestOnlyAnUnsureStatementLeavesTheCriterionOpen(t *testing.T) {
	f := criterionChange(t, nil)
	payload := f.eventAt(f.p.Change.ReviewVerdict.EventSequence).Payload
	blocking := strings.Replace(payload, `"verdict":"could not verify"`, `"verdict":"blocking"`, 1)
	if !OnlyCriterionOpen(payload) || blocking == payload || OnlyCriterionOpen(blocking) {
		t.Errorf("read wrongly: %s", payload)
	}
}
