package auditexport

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
)

func (f *changeFixture) setting(rule string, version int) {
	f.p.Format = ChangeFormatV5
	f.record(settingID, version, settingText(rule, f.p.WorkspaceID), signerRuleMeaning)
}

func checkedSigner(rule string, version int, commit, signer string) map[string]any {
	e := checkedAs(rule, version, commit)
	e["checkedSigner"] = signer
	return e
}

func ruledChange(t testing.TB, older func(f *changeFixture)) *changeFixture {
	return plain(t, taskContent("", ""), func(f *changeFixture) {
		if older != nil {
			older(f)
		}
		seq := f.verdict(chCommit, "no blocking issues")
		f.p.Change.ReviewVerdict = ChangeVerdict{Stored: true, Verdict: "no blocking issues", EventSequence: seq, Events: []uint64{seq}}
	})
}

func checkedOn(f *changeFixture) {
	f.setting("on", 1)
	f.signerExtra = checkedSigner("on", 1, chCommit, "u1")
}

func (f *changeFixture) checkedLines(t testing.TB) (string, Outcome) {
	t.Helper()
	out, err := Verify(f.seal(), Input{RPID: rp, Origin: origin, Signers: f.listFile(), Strict: true})
	if err != nil {
		t.Fatal(err)
	}
	return said(Report{Lines: out.Lines}), out
}

func (f *changeFixture) dropSetting(events bool) {
	f.p.Records = slices.DeleteFunc(f.p.Records, func(r Record) bool { return r.RecordID == settingID })
	f.p.Signatures = slices.DeleteFunc(f.p.Signatures, func(s Signature) bool { return s.RecordID == settingID })
	if events {
		f.p.Events = slices.DeleteFunc(f.p.Events, func(e Event) bool { return strings.Contains(e.Payload, `"recordId":"`+settingID) })
	}
}

func TestABundleShowsTheSettingInForceAtTheMerge(t *testing.T) {
	const on = "PASS merge of task-1 at commit CCCC (event N): the setting on who may sign a merge was on when Forelead recorded the merge (independent-signer_1 version V, signed in event S), and event C records that Forelead checked the signer on that commit"
	want := func(line string, f *changeFixture, version int) string {
		signed, checked := uint64(0), uint64(0)
		for _, e := range f.p.Events {
			if strings.Contains(e.Payload, `"checkedCommit"`) {
				checked = e.Sequence
			}
			if e.Kind == "record.signed" && strings.Contains(e.Payload, fmt.Sprintf(`"signatureId":"sig-%s-%d"`, settingID, version)) {
				signed = e.Sequence
			}
		}
		return strings.NewReplacer("CCCC", chCommit, "event N", fmt.Sprintf("event %d", f.mergeAt), "version V", fmt.Sprintf("version %d", version), "event S", fmt.Sprintf("event %d", signed), "event C", fmt.Sprintf("event %d", checked)).Replace(line)
	}
	status := func(f *changeFixture, evidence map[string]any) {
		row := map[string]any{"taskId": chTask, "version": 1, "commit": chCommit, "action": "status", "result": "success"}
		maps.Copy(row, evidence)
		f.event("task.merge_status.attempted", row)
	}
	for name, c := range map[string]struct {
		older   func(f *changeFixture)
		want    string
		version int
		clean   bool
	}{
		"on": {checkedOn, on, 1, true},
		"on, asked by an app": {func(f *changeFixture) { checkedOn(f); f.signerExtra["requesterUnknown"] = true },
			on + "; Forelead can't tell who asked for the work", 1, true},
		"on, merged by the queue": {func(f *changeFixture) { f.setting("on", 1); status(f, checkedSigner("on", 1, chCommit, "u1")) }, on, 1, true},
		"off": {func(f *changeFixture) { f.setting("off", 1); f.signerExtra = checkedSigner("off", 1, "", "u1") },
			"NOT CHECKED merge of task-1 at commit CCCC (event N): the setting on who may sign a merge was off when Forelead recorded the merge (independent-signer_1 version V, signed in event S)", 1, true},
		"an approval not taken back in time": {func(f *changeFixture) { status(f, map[string]any{"signerRule": "off"}); f.setting("on", 1) },
			"NOT PROVED merge of task-1 at commit CCCC (event N): the setting on who may sign a merge was on when Forelead recorded the merge (independent-signer_1 version V, signed in event S). No check of the signer under it is shown for this merge", 1, false},
		"checked under an older setting": {func(f *changeFixture) {
			f.setting("on", 1)
			status(f, checkedSigner("on", 1, chCommit, "u1"))
			f.setting("on", 2)
		}, "NOT PROVED merge of task-1 at commit CCCC (event N): the setting on who may sign a merge was on when Forelead recorded the merge (independent-signer_1 version V, signed in event S). No check of the signer under it is shown for this merge", 2, false},
		"signed only after the merge": {func(f *changeFixture) { f.p.Format = ChangeFormatV5 },
			"NOT CHECKED who may sign a merge: this bundle holds no setting that was signed before Forelead recorded the merge. That none was in force then is the instance's word", 0, true},
	} {
		f := ruledChange(t, c.older)
		got, out := f.checkedLines(t)
		if line := want(c.want, f, c.version); !strings.Contains(got, line+"\n") && !strings.Contains(got, line+", ") || strings.Count(got, " merge of task-1") > 1 || (out.Code == 0) != c.clean || out.Fail != 0 {
			t.Errorf("%s: want %q (clean %v) in\n%s", name, line, c.clean, got)
		}
		if !strings.Contains(got, "PASS a "+ChangeFormatV5+" file") || !strings.Contains(got, "PASS merge approval: signature sig-task-1-1") ||
			!strings.Contains(got, "NOT CHECKED that the setting shown on who may sign a merge is the newest one signed before Forelead recorded the merge") {
			t.Errorf("%s:\n%s", name, got)
		}
	}
}

func TestV5KeepsWhatEachReviewBasisShows(t *testing.T) {
	for format, c := range map[string]struct {
		build func(older func(f *changeFixture)) *changeFixture
		want  []string
	}{
		ChangeFormat: {func(older func(f *changeFixture)) *changeFixture { return ruledChange(t, older) }, []string{`PASS review verdict: "no blocking issues", stored as event `}},
		ChangeFormatV2: {func(older func(f *changeFixture)) *changeFixture {
			return enforcedChange(t, true, BasisStatement, "no blocking issues", OffrunnerSource, older)
		}, []string{"by the control plane's own review of the commit that merged"}},
		ChangeFormatV3: {func(older func(f *changeFixture)) *changeFixture {
			return personChange(t, func(c *personCase) { c.older = older })
		}, []string{"PASS review verdict: from a person, not from Forelead: "}},
		ChangeFormatV4: {func(older func(f *changeFixture)) *changeFixture {
			return overruledChange(t, func(c *overruleCase) { c.older = older })
		}, []string{overrulePass, "Reason: \"A test key.\""}},
	} {
		lines := func(older func(f *changeFixture)) string {
			f := c.build(older)
			for i := range f.p.Signatures {
				f.p.Signatures[i].SignerID = "u2"
			}
			out, err := Verify(f.seal(), Input{RPID: rp, Origin: origin, Signers: f.datedList("u2")})
			if err != nil || out.Fail != 0 {
				t.Fatalf("%s: %v\n%s", format, err, said(Report{Lines: out.Lines}))
			}
			return said(Report{Lines: out.Lines})
		}
		old := lines(func(f *changeFixture) {})
		now := lines(func(f *changeFixture) { f.setting("on", 1); f.signerExtra = checkedSigner("on", 1, chCommit, "u2") })
		for _, want := range append(c.want, "PASS merge of task-1") {
			if !strings.Contains(now, want) || strings.Contains(old, want) != (want != "PASS merge of task-1") {
				t.Errorf("%s: %q is missing:\n%s", format, want, now)
			}
		}
		if a, b := strings.Count(old, "\n"), strings.Count(now, "\n"); b != a+5 {
			t.Errorf("%s: %d lines, and %d with the setting:\n%s\n%s", format, a, b, old, now)
		}
	}
}

func TestForgedSettingsInABundle(t *testing.T) {
	const closes = "to close the task after its pull request was merged by hand"
	for name, c := range map[string]struct {
		older func(f *changeFixture)
		edit  func(f *changeFixture)
		want  string
	}{
		"of another workspace": {func(f *changeFixture) {
			f.p.Format = ChangeFormatV5
			f.record(settingID, 1, settingText("off", "another"), signerRuleMeaning)
			f.signerExtra = checkedAs("off", 1, "")
		}, nil, "it is a setting of workspace another, not of this one"},
		"an older one signed again": {func(f *changeFixture) {
			f.setting("on", 2)
			f.setting("off", 1)
			f.signerExtra = checkedAs("off", 1, "")
		}, nil, "so an older setting is passed off as the current one"},
		"events swapped":           {checkedOn, func(f *changeFixture) { f.p.Events[2], f.p.Events[3] = f.p.Events[3], f.p.Events[2] }, " is out of order after event "},
		"left out":                 {checkedOn, func(f *changeFixture) { f.dropSetting(false) }, "but the export leaves that signature out"},
		"left out with its events": {checkedOn, func(f *changeFixture) { f.dropSetting(true) }, `names independent-signer_1 version 1 ("on") as the setting, and this bundle holds no such setting signed before it`},
		"another rule than signed": {func(f *changeFixture) { f.setting("on", 1); f.signerExtra = checkedSigner("off", 1, "", "u1") }, nil, `names independent-signer_1 version 1 ("off") as the setting, and this bundle holds no such setting signed before it`},
		"another commit":           {func(f *changeFixture) { f.setting("on", 1); f.signerExtra = checkedSigner("on", 1, chOlder, "u1") }, nil, "says the signer was checked on commit " + chOlder},
		"another signer": {func(f *changeFixture) { f.setting("on", 1); f.signerExtra = checkedSigner("on", 1, chCommit, "u9") }, nil,
			"FAIL merge approval: the bundle names signature sig-task-1-1 by u1 as the approval, and event "},
		"another signer, the rule off": {func(f *changeFixture) { f.setting("off", 1); f.signerExtra = checkedSigner("off", 1, "", "u9") }, nil,
			"FAIL merge approval: the bundle names signature sig-task-1-1 by u1 as the approval, and event "},
		"no signer named, the rule off": {func(f *changeFixture) { f.setting("off", 1); f.signerExtra = checkedAs("off", 1, "") }, nil,
			"FAIL merge approval: the bundle names signature sig-task-1-1 by u1 as the approval, and event "},
		"no signer named": {func(f *changeFixture) { f.setting("on", 1); f.signerExtra = checkedSigner("on", 1, chCommit, "") }, nil, "FAIL merge approval: the bundle names signature sig-task-1-1 by u1 as the approval, and event "},
		"an event in another letter case": {func(f *changeFixture) {
			f.setting("on", 1)
			f.signerExtra = checkedSigner("on", 1, chCommit, "u1")
			f.signerExtra["CheckedCommit"] = chOlder
		}, nil, "is not written the way Forelead writes it"},
		"in a v1 bundle":       {func(f *changeFixture) { f.setting("off", 1) }, func(f *changeFixture) { f.p.Format = ChangeFormat }, "FAIL who may sign a merge: this file holds a signed setting on it, and a forelead-change-bundle-v1 bundle cannot show that; it needs " + ChangeFormatV5},
		"named by a v1 bundle": {checkedOn, func(f *changeFixture) { f.p.Format = ChangeFormat; f.dropSetting(true) }, "and a forelead-change-bundle-v1 bundle cannot show that"},
		"a closing signature as the approval": {checkedOn, func(f *changeFixture) {
			at := slices.IndexFunc(f.p.Signatures, func(s Signature) bool { return s.RecordID == chTask })
			s := &f.p.Signatures[at]
			s.Assertion = assertionOver(t, f.passkey, fmt.Appendf(nil, `{"meaning":"merge:approved","records":[{"recordId":%q,"version":1,"contentHash":%q,"afterMerge":true}]}`, chTask, s.ContentHash))
		}, "FAIL merge approval: signature sig-task-1-1 was made " + closes},
		"an approval without its proof": {checkedOn, func(f *changeFixture) {
			at := slices.IndexFunc(f.p.Signatures, func(s Signature) bool { return s.RecordID == chTask })
			f.p.Signatures[at].Assertion.Assertion = ""
		}, "this file doesn't prove that they approved it before"},
		"a setting under another meaning": {checkedOn, func(f *changeFixture) {
			at := slices.IndexFunc(f.p.Signatures, func(s Signature) bool { return s.RecordID == settingID })
			f.p.Signatures[at].Assertion.Assertion, f.p.Signatures[at].Meaning = "", "plan:approved"
		}, "could not be verified, so whether the signer had to be checked is not shown"},
		"an unproven setting": {checkedOn, func(f *changeFixture) {
			at := slices.IndexFunc(f.p.Signatures, func(s Signature) bool { return s.RecordID == settingID })
			f.p.Signatures[at].Assertion.Assertion = ""
		}, "could not be verified, so whether the signer had to be checked is not shown"},
	} {
		f := ruledChange(t, c.older)
		if c.edit != nil {
			c.edit(f)
		}
		got, out := f.checkedLines(t)
		if !strings.Contains(got, c.want) || out.Code == 0 || name != "events swapped" && name != "left out" && name != "a closing signature as the approval" && strings.Contains(got, "PASS merge of task-1") {
			t.Errorf("%s: want %q in\n%s", name, c.want, got)
		}
	}
	f := ruledChange(t, func(f *changeFixture) {
		f.setting("on", 1)
		f.setting("off", 2)
		f.signerExtra = checkedSigner("off", 2, "", "u1")
	})
	signed := f.seal()
	f.p.Change.PRNumber++
	if out, _ := Verify(f.edited(signed), Input{RPID: rp, Origin: origin, Signers: f.listFile()}); out.Fail == 0 {
		t.Errorf("a changed v5 bundle passes")
	}
}

func TestAnOlderSettingInABundleShowsOnlyInTheTrail(t *testing.T) {
	f := ruledChange(t, func(f *changeFixture) { f.setting("off", 1); f.skip() })
	if got, out := f.checkedLines(t); out.Fail != 0 || !strings.Contains(got, "was off when Forelead recorded the merge") || !strings.Contains(got, "an audit export of the whole trail shows it") {
		t.Errorf("a setting left out without a trace: the limits have to say so:\n%s", got)
	}
}

func TestTheCheckStoredWithTheApprovalAloneIsNotClearInABundle(t *testing.T) {
	for commit, want := range map[string]string{chCommit: "so which approval the merge rests on isn't clear from this file", chOlder: "No check of the signer under it is shown for this merge"} {
		f := newChange(t)
		f.setting("on", 1)
		f.signedExtra = checkedAs("on", 1, commit)
		if got, out := completeChangeOf(t, f).checkedLines(t); out.Fail != 0 || !strings.Contains(got, want) || strings.Contains(got, "PASS merge of") {
			t.Errorf("%s: want %q in\n%s", commit, want, got)
		}
	}
}

func TestABundleSaysNothingAboutTheRole(t *testing.T) {
	f := newChange(t)
	id := assertionBy(t, f.passkey, settingID, 1, chCommit, signerRuleMeaning).CredentialID
	f.event(PasskeyRegisteredKind, map[string]any{"userId": "u1", "credentialId": id})
	f.event("local_user.provisioned", map[string]any{"userId": "u1", "admin": true})
	checkedOn(f)
	if got, _ := completeChangeOf(t, f).checkedLines(t); strings.Contains(got, "by the audit trail") || !strings.Contains(got, "turned on") {
		t.Errorf("a pick of events can leave out a later change of role:\n%s", got)
	}
}
