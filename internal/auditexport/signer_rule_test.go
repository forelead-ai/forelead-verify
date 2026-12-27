package auditexport

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"
)

const settingID = "independent-signer_1"

type ruleFile struct {
	t      *testing.T
	key    *ecdsa.PrivateKey
	b      Bundle
	events []trailEvent
}

func newRuleFile(t *testing.T) *ruleFile {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &ruleFile{t: t, key: key, b: Bundle{WorkspaceID: datedWorkspace, Contiguous: true, Records: []Record{}, Signatures: []Signature{}}}
}

func (f *ruleFile) event(kind string, fields map[string]any) {
	f.events = append(f.events, trailEvent{day: len(f.events) + 1, kind: kind, payload: payload(f.t, fields)})
}

func (f *ruleFile) sign(record string, version int, canonical, meaning string, mark any, evidence map[string]any) {
	sum := sha256.Sum256([]byte(canonical))
	hash, id := hex.EncodeToString(sum[:]), fmt.Sprintf("sig-%d", len(f.events)+1)
	named := map[string]any{"recordId": record, "version": version, "contentHash": hash}
	target := maps.Clone(named)
	if mark != nil {
		target["afterMerge"] = mark
	}
	raw, _ := json.Marshal(map[string]any{"meaning": meaning, "records": []any{target}})
	rec := Record{RecordID: record, Version: version, ContentHash: hash, Canonical: canonical}
	if !slices.Contains(f.b.Records, rec) {
		f.b.Records = append(f.b.Records, rec)
	}
	f.b.Signatures = append(f.b.Signatures, Signature{SignatureID: id, RecordID: record, Version: version, ContentHash: hash, SignerID: "u1", PrintedName: "Ada", Meaning: meaning, SignedAt: stamp(at(len(f.events) + 1)), Assertion: assertionOver(f.t, f.key, raw)})
	named["signatureId"] = id
	maps.Copy(named, evidence)
	f.event("record.signed", named)
}

func (f *ruleFile) setting(rule string, version int) {
	f.sign(settingID, version, settingText(rule, datedWorkspace), "independent-signer:approved", nil, nil)
}

func settingText(rule, workspace string) string {
	return fmt.Sprintf(`{"derivedFrom":[],"kind":"independent-signer","proposedBy":"u1","rule":%q,"workspaceId":%q}`, rule, workspace)
}

func checkedAs(rule string, version int, commit string) map[string]any {
	e := map[string]any{"signerRule": rule, "signerRuleRecord": settingID, "signerRuleVersion": fmt.Sprint(version)}
	if commit != "" {
		e["checkedCommit"] = commit
	}
	return e
}

var headA, headB = strings.Repeat("a", 40), strings.Repeat("b", 40)

func (f *ruleFile) merge(result string, evidence map[string]any) {
	fields := map[string]any{"taskId": "task-1", "commit": headA, "result": result}
	if evidence["checkedCommit"] != nil {
		fields["checkedSigner"] = "u1"
	}
	maps.Copy(fields, evidence)
	f.event("task.merge.attempted", fields)
}

func (f *ruleFile) approve(evidence map[string]any) {
	f.sign("task-1", 1, "{}", "merge:approved", nil, evidence)
}

func (f *ruleFile) byHand() {
	f.event("task.transitioned", map[string]any{"taskId": "task-1", "from": "in_review", "to": "merged"})
}

func (f *ruleFile) bundle() Bundle {
	b := f.b
	b.Events = chain(f.t, f.events)
	b = seal(b)
	b.Format = FormatFor(b)
	return b
}

func (f *ruleFile) lines(edit func(*Bundle)) string {
	f.t.Helper()
	b := f.bundle()
	if edit != nil {
		edit(&b)
	}
	return f.verify(b, b.ChainHead.Hash)
}

func (f *ruleFile) options(head string) Options {
	f.t.Helper()
	o := Options{RPID: rp, Origin: origin, Signers: signerList(f.t, f.b)}
	o.Signers[0].UserID = "u1"
	if head != "" {
		h, err := ParseHead(head)
		if err != nil {
			f.t.Fatal(err)
		}
		o.Head = &h
	}
	return o
}

func (f *ruleFile) verify(b Bundle, head string) string {
	f.t.Helper()
	return said(CheckWith(marshal(f.t, b), f.options(head)))
}

func TestTheSettingInForceAtEachMergeFollowsFromTheTrail(t *testing.T) {
	const on = "PASS merge of task-1 at commit AAAA (event N): the setting on who may sign a merge was on when Forelead recorded the merge (independent-signer_1 version V, signed in event S), and event 2 records that Forelead checked the signer on that commit"
	const unchecked = "NOT PROVED merge of task-1 at commit AAAA (event N): the setting on who may sign a merge was on when Forelead recorded the merge (independent-signer_1 version V, signed in event S). No check of the signer under it is shown for this merge"
	const off = "NOT CHECKED merge of task-1 at commit AAAA (event N): the setting on who may sign a merge was off when Forelead recorded the merge (independent-signer_1 version V, signed in event S)"
	want := func(line string, event, version, signed int) string {
		return strings.NewReplacer("AAAA", headA, "event N", fmt.Sprintf("event %d", event), "version V", fmt.Sprintf("version %d", version), "event S", fmt.Sprintf("event %d", signed)).Replace(line)
	}
	const byHand = "the setting on who may sign a merge was on when Forelead recorded the merge (independent-signer_1 version 1, signed in event 1). Event 2 shows a check of a signer on commit " +
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa. Which commit was merged is not in the file, so it isn't clear whether that check was for this merge"
	atEvent := func(event int) string {
		return strings.Replace(want(on, event, 1, 1), "event 2 records", "event 3 records", 1)
	}
	asked := func(e map[string]any) map[string]any { e["requesterUnknown"] = true; return e }
	for name, c := range map[string]struct {
		build func(*ruleFile)
		want  string
	}{
		"checked": {func(f *ruleFile) { f.setting("on", 1); f.approve(nil); f.merge("merged", checkedAs("on", 1, headA)) }, atEvent(3)},
		"checked, asked by an app": {func(f *ruleFile) {
			f.setting("on", 1)
			f.approve(nil)
			f.merge("merged", asked(checkedAs("on", 1, headA)))
		}, atEvent(3) + "; Forelead can't tell who asked for the work"},
		"checked in the merge queue": {func(f *ruleFile) {
			f.setting("on", 1)
			f.approve(nil)
			entry := checkedAs("on", 1, headA)
			entry["taskId"], entry["commit"], entry["checkedSigner"] = "task-1", headA, "u1"
			f.event("task.merge_group_status.attempted", map[string]any{"groupCommit": headB, "result": "attempting", "entries": []any{map[string]any{"taskId": "task-2", "commit": headB}, entry}})
			f.merge("queue_merged", nil)
		}, atEvent(4)},
		"off": {func(f *ruleFile) { f.setting("off", 1); f.merge("merged", checkedAs("off", 1, "")) }, want(off, 2, 1, 1)},
		"turned off before the merge": {func(f *ruleFile) {
			f.setting("on", 1)
			f.merge("attempting", checkedAs("on", 1, headA))
			f.setting("off", 2)
			f.merge("merged", checkedAs("off", 2, ""))
		}, want(off, 4, 2, 3)},
		"turned on after the approval": {func(f *ruleFile) {
			f.merge("attempting", map[string]any{"signerRule": "off"})
			f.setting("on", 1)
			f.merge("queue_merged", nil)
		}, want(unchecked, 3, 1, 2)},
		"checked under an older version": {func(f *ruleFile) {
			f.setting("on", 1)
			f.merge("attempting", checkedAs("on", 1, headA))
			f.setting("on", 2)
			f.merge("queue_merged", nil)
		}, want(unchecked, 4, 2, 3)},
		"no checked commit": {func(f *ruleFile) { f.setting("on", 1); f.merge("merged", checkedAs("on", 1, "")) }, want(unchecked, 2, 1, 1)},
		"another change was checked": {func(f *ruleFile) {
			f.setting("on", 1)
			f.event("task.merge.attempted", map[string]any{"taskId": "task-2", "commit": headA, "result": "attempting", "signerRule": "on", "signerRuleRecord": settingID, "signerRuleVersion": "1", "checkedCommit": headA})
			f.merge("merged", nil)
		}, want(unchecked, 3, 1, 1)},
		"an earlier commit was checked": {func(f *ruleFile) {
			f.setting("on", 1)
			f.merge("attempting", map[string]any{"commit": headB, "signerRule": "on", "signerRuleRecord": settingID, "signerRuleVersion": "1", "checkedCommit": headB})
			f.merge("queue_merged", nil)
		}, want(unchecked, 3, 1, 1)},
		"checked only after the merge": {func(f *ruleFile) {
			f.setting("on", 1)
			f.byHand()
			f.merge("merged", checkedAs("on", 1, headA))
		}, want(unchecked, 2, 1, 1)},
		"by hand": {func(f *ruleFile) { f.setting("on", 1); f.byHand() },
			"NOT PROVED merge of task-1 (event 2), which Forelead did not record as its own: the setting on who may sign a merge was on when Forelead recorded the merge (independent-signer_1 version 1, signed in event 1). No check of the signer under it is shown for this merge"},
		"by hand, checked for the approval before": {func(f *ruleFile) { f.setting("on", 1); f.merge("attempting", checkedAs("on", 1, headA)); f.byHand() },
			"NOT PROVED merge of task-1 (event 3), which Forelead did not record as its own: " + byHand},
		"by hand, checked when it was signed": {func(f *ruleFile) { f.setting("on", 1); f.approve(checkedAs("on", 1, headA)); f.byHand() },
			"NOT PROVED merge of task-1 (event 3), which Forelead did not record as its own: " + byHand},
		"checked when it was signed": {func(f *ruleFile) {
			f.setting("on", 1)
			f.approve(asked(checkedAs("on", 1, headA)))
			f.merge("queue_merged", nil)
		}, want(on, 3, 1, 1) + "; Forelead can't tell who asked for the work"},
		"both checked when they were signed": {func(f *ruleFile) {
			f.setting("on", 1)
			f.approve(checkedAs("on", 1, headA))
			f.approve(checkedAs("on", 1, headA))
			f.merge("queue_merged", nil)
		}, strings.Replace(want(on, 4, 1, 1), "event 2 records", "event 3 records", 1)},
		"only one of two checked when it was signed": {func(f *ruleFile) {
			f.approve(map[string]any{"signerRule": "off"})
			f.setting("on", 1)
			f.approve(checkedAs("on", 1, headA))
			f.merge("queue_merged", nil)
		}, "NOT PROVED merge of task-1 at commit " + headA + " (event 4): the setting on who may sign a merge was on when Forelead recorded the merge (independent-signer_1 version 1, signed in event 2). Event 3 shows a check of the signer on that commit, and another signature shows none. It isn't clear which of them the merge rests on"},
		"checked on another commit when it was signed": {func(f *ruleFile) {
			f.setting("on", 1)
			f.approve(checkedAs("on", 1, headB))
			f.merge("queue_merged", nil)
		},
			want(unchecked, 3, 1, 1)},
		"checked under an older version when it was signed": {func(f *ruleFile) {
			f.setting("on", 1)
			f.approve(checkedAs("on", 1, headA))
			f.setting("on", 2)
			f.merge("queue_merged", nil)
		}, want(unchecked, 4, 2, 3)},
		"checked at the merge, and not when two people signed": {func(f *ruleFile) {
			f.approve(nil)
			f.setting("on", 1)
			f.approve(nil)
			f.merge("merged", checkedAs("on", 1, headA))
		}, strings.Replace(want(on, 4, 1, 2), "event 2 records", "event 4 records", 1)},
		"another signature on the task, and one that closed it": {func(f *ruleFile) {
			f.setting("on", 1)
			f.approve(checkedAs("on", 1, headA))
			f.sign("task-1", 1, "{}", "plan:approved", nil, nil)
			f.sign("task-1", 1, "{}", "merge:approved", true, map[string]any{"afterMerge": "no_sign_of_work"})
			f.merge("queue_merged", nil)
		}, want(on, 5, 1, 1)},
		"checked when it was signed, by another record": {func(f *ruleFile) {
			f.setting("on", 1)
			other := checkedAs("on", 1, headA)
			other["signerRuleRecord"] = "independent-signer_2"
			f.approve(other)
			f.merge("queue_merged", nil)
		}, want(unchecked, 3, 1, 1)},
		"checked when it was signed, with the setting named as off": {func(f *ruleFile) {
			f.setting("on", 1)
			f.approve(checkedAs("off", 1, headA))
			f.merge("queue_merged", nil)
		},
			want(unchecked, 3, 1, 1)},
		"recorded twice, and then the task moved": {func(f *ruleFile) {
			f.setting("on", 1)
			f.approve(nil)
			f.merge("merged", checkedAs("on", 1, headA))
			f.merge("merged", nil)
			f.byHand()
		}, atEvent(3)},
		"checked at the merge, and the approval is by somebody else": {func(f *ruleFile) {
			f.setting("on", 1)
			f.approve(nil)
			other := checkedAs("on", 1, headA)
			other["checkedSigner"] = "u2"
			f.merge("merged", other)
		}, `FAIL merge of task-1 at commit ` + headA + ` (event 3): event 3 says the signer Forelead checked was "u2", and this file holds no approval by them from before the merge`},
		"checked at the merge, and approved only after it": {func(f *ruleFile) {
			f.setting("on", 1)
			f.merge("merged", checkedAs("on", 1, headA))
			f.approve(nil)
		}, `FAIL merge of task-1 at commit ` + headA + ` (event 2): event 2 says the signer Forelead checked was "u1", and this file holds no approval`},
		"checked at the merge, and nobody is named": {func(f *ruleFile) {
			f.setting("on", 1)
			f.approve(nil)
			unnamed := checkedAs("on", 1, headA)
			unnamed["checkedSigner"] = ""
			f.merge("merged", unnamed)
		}, "Event 3 shows a check of a signer on that commit, and doesn't say who was checked"},
		"checked when it was signed, and another person is named": {func(f *ruleFile) {
			f.setting("on", 1)
			other := checkedAs("on", 1, headA)
			other["checkedSigner"] = "u2"
			f.approve(other)
			f.merge("queue_merged", nil)
		}, want(unchecked, 3, 1, 1)},
		"signed and checked only after the merge": {func(f *ruleFile) {
			f.setting("on", 1)
			f.merge("queue_merged", nil)
			f.approve(checkedAs("on", 1, headA))
		},
			want(unchecked, 2, 1, 1)},
		"by hand, signed again since": {func(f *ruleFile) {
			f.setting("on", 1)
			f.byHand()
			f.sign("task-1", 1, "{}", "merge:approved", true, map[string]any{"signerRule": "on", "signerRuleRecord": settingID, "signerRuleVersion": "1", "afterMerge": "worked_on_change"})
		}, "No check of the signer under it is shown for this merge"},
		"another commit was checked": {func(f *ruleFile) { f.setting("on", 1); f.merge("merged", checkedAs("on", 1, headB)) },
			"FAIL merge of task-1 at commit " + headA + " (event 2): event 2 says the signer was checked on commit " + headB},
		"a version nobody signed": {func(f *ruleFile) { f.setting("on", 1); f.merge("merged", checkedAs("on", 2, headA)) },
			`FAIL merge of task-1 at commit ` + headA + ` (event 2): event 2 names independent-signer_1 version 2 ("on") as the setting, and no such setting was signed before it`},
		"on, where off was signed": {func(f *ruleFile) { f.setting("off", 1); f.merge("merged", checkedAs("on", 1, headA)) },
			`names independent-signer_1 version 1 ("on") as the setting, and no such setting was signed before it`},
		"a version signed only later": {func(f *ruleFile) { f.merge("merged", checkedAs("on", 1, headA)); f.setting("on", 1) },
			`FAIL merge of task-1 at commit ` + headA + ` (event 1): event 1 names independent-signer_1 version 1 ("on") as the setting, and no such setting was signed before it`},
		"not merged": {func(f *ruleFile) {
			f.setting("on", 1)
			f.event("task.transitioned", map[string]any{"taskId": "task-1", "from": "in_progress", "to": "in_review"})
			f.merge("attempting", checkedAs("on", 1, headA))
		}, ""},
		"before the setting": {func(f *ruleFile) { f.merge("merged", map[string]any{"signerRule": "off"}); f.setting("on", 1) }, ""},
	} {
		f := newRuleFile(t)
		c.build(f)
		got := f.lines(nil)
		if c.want == "" && strings.Contains(got, "merge of task-1") || !strings.Contains(got, c.want) {
			t.Errorf("%s: want %q in\n%s", name, c.want, got)
		}
		if strings.Count(got, " merge of task-1") > 1 || !strings.HasPrefix(c.want, "FAIL") && !strings.HasPrefix(c.want, "names") && strings.Contains(got, "FAIL") {
			t.Errorf("%s:\n%s", name, got)
		}
		if !strings.Contains(got, "NOT CHECKED who may sign a merge: ") {
			t.Errorf("%s: the limits are missing\n%s", name, got)
		}
		f.cutsSayNoMore(name, name != "checked when it was signed, by another record")
	}
}

func (f *ruleFile) inReview(task string) {
	f.event("task.transitioned", map[string]any{"taskId": task, "from": "published", "to": "in_review"})
}

func (f *ruleFile) cutsSayNoMore(name string, honest bool) {
	f.t.Helper()
	whole := f.lines(nil)
	for end := 1; end < len(f.events); end++ {
		single := func(b *Bundle) {
			b.SettingAtStart, b.Contiguous = nil, false
			b.Format = FormatFor(*b)
		}
		for as, cut := range map[string]string{"the range": f.later(end, nil), "single records": f.later(end, single)} {
			for line := range strings.Lines(cut) {
				claims := strings.HasPrefix(line, "PASS merge of") || strings.HasPrefix(line, "PASS setting on") || strings.HasPrefix(line, "PASS signature") ||
					strings.Contains(line, " merge of task-1") && strings.Contains(line, "was off when") && !strings.Contains(line, "isn't clear")
				if claims && !strings.Contains(whole, line) || honest && strings.HasPrefix(line, "FAIL") && !strings.Contains(whole, "FAIL") {
					f.t.Errorf("%s, %s from event %d on says more than the whole file:\n%s\n%s", name, as, end+1, line, whole)
				}
			}
		}
	}
}

func TestNoCutSaysMoreThanTheWholeFile(t *testing.T) {
	created := func(f *ruleFile) { f.event("task.created", map[string]any{"taskId": "task-1", "version": 1}) }
	moved := func(f *ruleFile, from, to string) {
		f.event("task.transitioned", map[string]any{"taskId": "task-1", "from": from, "to": to})
	}
	on := checkedAs("on", 1, headA)
	for name, build := range map[string]func(*ruleFile){
		"the whole life of a change": func(f *ruleFile) {
			f.setting("on", 1)
			created(f)
			f.inReview("task-1")
			f.approve(on)
			f.merge("attempting", on)
			f.merge("merged", on)
			f.byHand()
			moved(f, "merged", "done")
		},
		"noticed, turned off, and then recorded": func(f *ruleFile) {
			f.setting("on", 1)
			created(f)
			f.inReview("task-1")
			f.byHand()
			f.setting("off", 2)
			f.merge("queue_merged", checkedAs("off", 2, ""))
		},
		"recorded, turned off, and then noticed": func(f *ruleFile) {
			f.setting("on", 1)
			f.merge("merged", nil)
			f.setting("off", 2)
			f.byHand()
		},
		"recorded, blocked, turned off, and then noticed": func(f *ruleFile) {
			f.setting("on", 1)
			f.merge("merged", nil)
			moved(f, "in_review", "blocked")
			f.setting("off", 2)
			moved(f, "blocked", "in_review")
			f.byHand()
		},
		"recorded, turned off, and then noticed right after it was published": func(f *ruleFile) {
			f.setting("on", 1)
			f.merge("merged", nil)
			f.setting("off", 2)
			moved(f, "published", "merged")
		},
		"moved on, checked, and then recorded": func(f *ruleFile) {
			f.setting("on", 1)
			f.byHand()
			moved(f, "merged", "done")
			f.merge("attempting", on)
			f.merge("merged", on)
		},
		"noted while it waits, after an entry without a check": func(f *ruleFile) {
			f.setting("on", 1)
			f.merge("merged", nil)
			moved(f, "in_review", "in_review")
			f.merge("merged", on)
		},
	} {
		f := newRuleFile(t)
		build(f)
		f.cutsSayNoMore(name, true)
	}
}

func TestForgedSettings(t *testing.T) {
	merged := func(f *ruleFile) { f.setting("on", 1); f.merge("merged", checkedAs("on", 1, headA)) }
	drop := func(b *Bundle, record string) {
		b.Records = slices.DeleteFunc(slices.Clone(b.Records), func(r Record) bool { return r.RecordID == record })
		b.Signatures = slices.DeleteFunc(slices.Clone(b.Signatures), func(s Signature) bool { return s.RecordID == record })
	}
	rechain := func(t *testing.T, b *Bundle, events []trailEvent) {
		b.Events = chain(t, events)
		*b = seal(*b)
	}
	for name, c := range map[string]struct {
		build func(*ruleFile)
		edit  func(*testing.T, *Bundle)
		want  string
	}{
		"of another workspace": {func(f *ruleFile) {
			f.sign(settingID, 1, settingText("off", "another"), "independent-signer:approved", nil, nil)
			f.merge("merged", checkedAs("off", 1, ""))
		}, nil, `FAIL setting on who may sign a merge (independent-signer_1 version 1, signed in event 1): it is a setting of workspace another, not of this one`},
		"a second record": {func(f *ruleFile) {
			f.setting("on", 1)
			f.sign("independent-signer_2", 1, settingText("off", datedWorkspace), "independent-signer:approved", nil, nil)
			f.merge("merged", nil)
		}, nil, "a workspace has one record for this setting, and it is independent-signer_1"},
		"an older version signed again": {func(f *ruleFile) {
			f.setting("off", 1)
			f.setting("on", 2)
			f.setting("off", 1)
			f.merge("merged", nil)
		}, nil,
			"version 2 was signed before it, so an older setting is passed off as the current one"},
		"events swapped": {func(f *ruleFile) { f.setting("on", 1); f.setting("off", 2); f.merge("merged", checkedAs("off", 2, "")) },
			func(_ *testing.T, b *Bundle) { b.Events[0], b.Events[1] = b.Events[1], b.Events[0] }, "FAIL event 1 is out of order after event 2"},
		"events swapped and hashed again": {func(f *ruleFile) { f.setting("on", 1); f.setting("off", 2); f.merge("merged", checkedAs("off", 2, "")) },
			func(t *testing.T, b *Bundle) {
				ev := eventsOf(b.Events)
				rechain(t, b, []trailEvent{ev[1], ev[0], ev[2]})
			}, "so an older setting is passed off as the current one"},
		"record and signature removed": {merged, func(_ *testing.T, b *Bundle) { drop(b, settingID) }, "but the export leaves that signature out"},
		"removed with its event": {merged, func(_ *testing.T, b *Bundle) { drop(b, settingID); b.Events, b.FirstSequence = b.Events[1:], 2 },
			`NOT PROVED merge of task-1 at commit ` + headA + ` (event 2): event 2 names independent-signer_1 version 1 ("on") as the setting, and events before it are not in this export`},
		"removed and hashed again": {merged, func(t *testing.T, b *Bundle) {
			drop(b, settingID)
			rechain(t, b, eventsOf(b.Events)[1:])
		}, "no such setting was signed before it"},
		"an unchecked approval under another meaning": {func(f *ruleFile) {
			f.setting("on", 1)
			f.approve(map[string]any{"signerRule": "off"})
			f.approve(checkedAs("on", 1, headA))
			f.merge("queue_merged", nil)
		}, func(_ *testing.T, b *Bundle) {
			b.Signatures[1].Assertion.Assertion, b.Signatures[1].Meaning = "", "plan:approved"
		}, "It isn't clear which of them the merge rests on"},
		"its proof removed": {merged, func(_ *testing.T, b *Bundle) { b.Signatures[0].Assertion.Assertion = "" },
			"the setting in force (independent-signer_1 version 1, signed in event 1) could not be verified"},
	} {
		f := newRuleFile(t)
		c.build(f)
		if got := f.lines(func(b *Bundle) {
			if c.edit != nil {
				c.edit(t, b)
			}
		}); !strings.Contains(got, c.want) || !strings.Contains(got, "FAIL") && !strings.Contains(got, "NOT PROVED") || name != "events swapped" && (strings.Contains(got, "PASS merge of task-1") || strings.Contains(got, "was off when")) {
			t.Errorf("%s: want %q in\n%s", name, c.want, got)
		}
	}
	f := newRuleFile(t)
	merged(f)
	kept := f.bundle().ChainHead.Hash
	b := f.bundle()
	drop(&b, settingID)
	ev := eventsOf(b.Events)[1:]
	ev[0].payload = payload(t, map[string]any{"taskId": "task-1", "commit": headA, "result": "merged"})
	rechain(t, &b, ev)
	if got := f.verify(b, ""); !strings.Contains(got, "its format or its contents were changed") {
		t.Errorf("every trace removed, and the format kept:\n%s", got)
	}
	b.Format = Format
	if got := f.verify(b, kept); !strings.Contains(got, "FAIL the trail ends at event 1") {
		t.Errorf("every trace removed, and a head kept outside shows nothing:\n%s", got)
	}
	if got := f.verify(b, ""); strings.Contains(got, "FAIL") {
		t.Errorf("setup: only a head kept outside shows it:\n%s", got)
	}
}

func TestASettingIsReadStrictly(t *testing.T) {
	good := settingText("on", datedWorkspace)
	for name, text := range map[string]string{
		"good":             good,
		"no rule":          settingText("maybe", datedWorkspace),
		"another kind":     strings.Replace(good, `"independent-signer"`, `"review-mode"`, 1),
		"nobody's":         strings.Replace(good, `"u1"`, `""`, 1),
		"given twice":      strings.Replace(good, `"rule"`, `"rule":"off","rule"`, 1),
		"an unknown field": strings.Replace(good, `"rule"`, `"note":"off","rule"`, 1),
		"more behind it":   good + `{}`,
	} {
		f := newRuleFile(t)
		f.sign(settingID, 1, text, "independent-signer:approved", nil, nil)
		got, want := f.lines(nil), "FAIL setting on who may sign a merge (independent-signer_1 version 1, signed in event 1): its content is not a setting this checker can read"
		if name == "good" {
			want = "PASS setting on who may sign a merge (independent-signer_1 version 1, signed in event 1): turned on"
		}
		if !strings.Contains(got, want) {
			t.Errorf("%s: want %q in\n%s", name, want, got)
		}
	}
}

func TestAForgedEventNumberIsNoCrash(t *testing.T) {
	f := newRuleFile(t)
	f.setting("on", 1)
	f.merge("merged", checkedAs("on", 1, headA))
	for _, number := range []uint64{0, 1, 5, 1<<63 + 2, 1<<64 - 1} {
		if got := f.lines(func(b *Bundle) { b.Events[1].Sequence = number }); !strings.Contains(got, "FAIL") || strings.Contains(got, "PASS merge of") {
			t.Errorf("%d:\n%s", number, got)
		}
	}
}

func TestAClosingSignatureIsNoApproval(t *testing.T) {
	evidence := map[string]any{"signerRule": "on", "signerRuleRecord": settingID, "signerRuleVersion": "1"}
	marked := func(finding any) map[string]any { e := maps.Clone(evidence); e["afterMerge"] = finding; return e }
	const closed = `PASS signature sig-2: record task-1 version 1, "merge:approved", closed after the merge, signed by Example Approver (signer list); the export calls this signer "Ada": the passkey assertion signs content hash `
	for name, c := range map[string]struct {
		mark     any
		meaning  string
		evidence map[string]any
		want     string
	}{
		"closed":                     {true, "merge:approved", marked("worked_on_change"), "to close the task after its pull request was merged by hand. That is no approval of the merge. Forelead recorded that the signer worked on the change"},
		"closed, no sign of work":    {true, "merge:approved", marked("no_sign_of_work"), "Forelead recorded that it found no sign that the signer worked on the change"},
		"closed, unknown":            {true, "merge:approved", marked("unknown"), "Forelead recorded that it could not tell whether the signer worked on the change"},
		"closed, a new finding":      {true, "merge:approved", marked("later"), `Forelead recorded "later" about the signer`},
		"approved":                   {false, "merge:approved", evidence, "PASS signature sig-2: record task-1 version 1, \"merge:approved\", signed by"},
		"approved, an older page":    {nil, "merge:approved", evidence, "PASS signature sig-2: record task-1 version 1, \"merge:approved\", signed by"},
		"the mark removed":           {true, "merge:approved", evidence, "FAIL signature sig-2: record task-1 version 1, \"merge:approved\": the passkey signed that it closes the task after the merge, and the trail says it approves the merge"},
		"the mark added":             {false, "merge:approved", marked("unknown"), "the trail says it closes the task after the merge, and the passkey did not sign that"},
		"the mark added, older page": {nil, "merge:approved", marked("unknown"), "the trail says it closes the task after the merge, and the passkey did not sign that"},
		"on another meaning":         {true, "release:approved", marked("unknown"), "FAIL signature sig-2"},
	} {
		f := newRuleFile(t)
		f.setting("on", 1)
		f.sign("task-1", 1, "{}", c.meaning, c.mark, c.evidence)
		got := f.lines(nil)
		if !strings.Contains(got, c.want) || strings.HasPrefix(name, "closed") && !strings.Contains(got, closed) || strings.Contains(c.want, "the mark") && strings.Contains(got, "PASS signature sig-2") {
			t.Errorf("%s: want %q in\n%s", name, c.want, got)
		}
		r, b := Report{}, f.bundle()
		if counts := checkSignatures(&r, b, checkRecords(&r, b), Options{RPID: rp, Origin: origin})["sig-2"]; counts != strings.HasPrefix(name, "approved") {
			t.Errorf("%s: counts as an approval: %v", name, counts)
		}
	}
	f := newRuleFile(t)
	f.sign("task-1", 1, "{}", "merge:approved", true, marked("unknown"))
	if got := f.lines(func(b *Bundle) { b.Signatures[0].Assertion.Assertion = "" }); !strings.Contains(got, `NOT PROVED signature sig-1: record task-1 version 1, "merge:approved", closed after the merge, `) {
		t.Errorf("without a proof:\n%s", got)
	}
}

func TestTheFormatChangesOnlyWithTheSetting(t *testing.T) {
	plain := func(f *ruleFile) {
		f.sign("task-1", 1, "{}", "merge:approved", nil, map[string]any{"signerRule": "off"})
		f.merge("merged", map[string]any{"signerRule": "off"})
	}
	for name, c := range map[string]struct {
		build func(*ruleFile)
		want  string
	}{
		"never signed": {plain, Format},
		"a setting":    {func(f *ruleFile) { plain(f); f.setting("off", 1) }, FormatV2},
		"a closing": {func(f *ruleFile) {
			f.sign("task-1", 1, "{}", "merge:approved", true, map[string]any{"afterMerge": "unknown"})
		}, FormatV2},
	} {
		f := newRuleFile(t)
		c.build(f)
		got := f.lines(nil)
		if b := f.bundle(); b.Format != c.want || !strings.Contains(got, "PASS a "+c.want+" file for workspace") {
			t.Errorf("%s: %s\n%s", name, b.Format, got)
		}
		if name == "never signed" && strings.Contains(got, "who may sign") {
			t.Errorf("a file without the setting says something about it:\n%s", got)
		}
	}
	if strings.ContainsAny(FormatV2, " ()") || !strings.HasPrefix(FormatV2, "forelead-audit-export-v2-") {
		t.Errorf("%q", FormatV2)
	}
}

func TestPartsWithAndWithoutTheSetting(t *testing.T) {
	f := newRuleFile(t)
	f.enrol("u1", nil)
	f.setting("on", 1)
	f.approve(nil)
	f.merge("merged", checkedAs("on", 1, headA))
	from := at(1)
	whole := f.bundle()
	whole.Selection.From = &from
	first, second := whole, whole
	first.Events, first.LastSequence, first.Records, first.Signatures = whole.Events[:1], 1, []Record{}, []Signature{}
	second.Events, second.FirstSequence = whole.Events[1:], 2
	first.Format = FormatFor(first)
	if first.Format != Format {
		t.Fatalf("%s", first.Format)
	}
	in := Input{RPID: rp, Origin: origin, Signers: marshal(t, SignerList{Format: SignersFormat, Signers: signerList(t, whole)}), Head: whole.ChainHead.Hash}
	want, err := Verify(marshal(t, whole), in)
	if err != nil {
		t.Fatal(err)
	}
	got, err := VerifyParts([]Part{{"b.json", marshal(t, second)}, {"a.json", marshal(t, first)}}, in)
	if err != nil || linesOf(got) != linesOf(want) || !strings.Contains(linesOf(got), "PASS merge of task-1") {
		t.Fatalf("%v\n%s\nwant\n%s", err, linesOf(got), linesOf(want))
	}
}

func TestASettingUnderAnotherMeaningStillCounts(t *testing.T) {
	f := newRuleFile(t)
	f.setting("off", 1)
	f.setting("on", 2)
	f.byHand()
	for _, meaning := range []string{"plan:approved", ""} {
		got := f.lines(func(b *Bundle) { b.Signatures[1].Assertion.Assertion, b.Signatures[1].Meaning = "", meaning })
		if !strings.Contains(got, "the setting in force (independent-signer_1 version 2, signed in event 2) could not be verified") || strings.Contains(got, "was off when") {
			t.Errorf("%q:\n%s", meaning, got)
		}
	}
}

func TestAChangedFormatIsAFailure(t *testing.T) {
	f := newRuleFile(t)
	f.setting("on", 1)
	if got := f.lines(func(b *Bundle) { b.Format = Format }); !strings.Contains(got, "FAIL the file says it is a "+Format+" file, and what it holds makes it a "+FormatV2) {
		t.Error(got)
	}
	plain := newRuleFile(t)
	plain.sign("task-1", 1, "{}", "merge:approved", nil, map[string]any{"signerRule": "off"})
	plain.merge("merged", map[string]any{"signerRule": "off"})
	if got := plain.lines(func(b *Bundle) { b.Format = FormatV2 }); !strings.Contains(got, "its format or its contents were changed") {
		t.Error(got)
	}
	f.approve(nil)
	f.merge("merged", checkedAs("on", 1, headA))
	parts := f.cut(1)
	if got := f.together(parts); strings.Contains(got, "FAIL") {
		t.Errorf("in parts:\n%s", got)
	}
	parts[0].Raw = bytes.Replace(parts[0].Raw, []byte(FormatV2), []byte(Format), 1)
	if got := f.together(parts); !strings.Contains(got, "FAIL 0.json says it is a "+Format+" file") {
		t.Errorf("a renamed part:\n%s", got)
	}
	if got := f.lines(func(b *Bundle) {
		b.Format, b.Signatures[0].Meaning, b.Signatures[0].Assertion.Assertion = Format, "plan:approved", ""
	}); !strings.Contains(got, "its format or its contents were changed") {
		t.Errorf("renamed, and the setting under another meaning:\n%s", got)
	}
}

func TestTheTrailShowsWhetherAnAdministratorSignedTheSetting(t *testing.T) {
	const yes, no = "PASS setting on who may sign a merge (independent-signer_1 version 1, signed in event 3): by the audit trail, whoever signed it was an administrator then (event 1)", "whoever signed it was no administrator then"
	for name, c := range map[string]struct {
		kind    string
		payload map[string]any
		then    map[string]any
		want    string
	}{
		"provisioned":              {"local_user.provisioned", map[string]any{"admin": true}, nil, yes},
		"invited":                  {"local_user.invited", map[string]any{"admin": true}, nil, yes},
		"a member":                 {"local_user.invited", map[string]any{"admin": false}, nil, "FAIL"},
		"made one":                 {"local_user.admin_set", map[string]any{"admin": true}, nil, yes},
		"role changed":             {"local_user.role_changed", map[string]any{"to": "administrator"}, nil, yes},
		"role taken away":          {"local_user.role_changed", map[string]any{"to": "auditor"}, nil, "FAIL"},
		"taken away after signing": {"local_user.provisioned", map[string]any{"admin": true}, map[string]any{"userId": "u1", "admin": false}, yes},
		"an old event without it":  {"local_user.provisioned", map[string]any{}, nil, ""},
		"somebody else":            {"local_user.provisioned", map[string]any{"userId": "u2", "admin": false}, nil, ""},
	} {
		f := newRuleFile(t)
		fields := map[string]any{"userId": "u1"}
		maps.Copy(fields, c.payload)
		f.event(c.kind, fields)
		f.enrol("u1", nil)
		f.setting("on", 1)
		if c.then != nil {
			f.event("local_user.admin_set", c.then)
		}
		got := f.lines(nil)
		if c.want == "" && strings.Contains(got, "by the audit trail") || c.want == "FAIL" && !strings.Contains(got, no) || !strings.Contains(got, c.want) {
			t.Errorf("%s: want %q in\n%s", name, c.want, got)
		}
	}
	f := newRuleFile(t)
	f.event("local_user.provisioned", map[string]any{"userId": "u1", "admin": false})
	f.enrol("u1", nil)
	f.event("local_user.admin_set", map[string]any{"userId": "u1", "admin": true})
	f.setting("on", 1)
	if got := f.lines(func(b *Bundle) { b.Contiguous, b.Events = false, slices.Delete(b.Events, 2, 3) }); strings.Contains(got, "by the audit trail") {
		t.Errorf("a later change of role is missing from the file:\n%s", got)
	}
	g := newRuleFile(t)
	g.event("local_user.provisioned", map[string]any{"userId": "u1", "admin": false})
	g.event("local_user.provisioned", map[string]any{"userId": "u2", "admin": true})
	g.enrol("u1", nil)
	g.setting("on", 1)
	g.enrol("u2", nil)
	if got := g.lines(nil); !strings.Contains(got, no) || strings.Contains(got, "whoever signed it was an administrator then") {
		t.Errorf("the passkey enrolled again for an administrator:\n%s", got)
	}
}

func (f *ruleFile) enrol(user string, more map[string]any) {
	fields := map[string]any{"userId": user, "credentialId": signerList(f.t, f.credential())[0].CredentialID}
	maps.Copy(fields, more)
	f.event(PasskeyRegisteredKind, fields)
}

func (f *ruleFile) credential() Bundle {
	g := &ruleFile{t: f.t, key: f.key}
	g.setting("on", 1)
	return g.b
}

func TestManyMergesTakeNoLongerEach(t *testing.T) {
	f := newRuleFile(t)
	f.setting("on", 1)
	const n = 20000
	for i := range n {
		f.event("task.merge.attempted", map[string]any{"taskId": fmt.Sprint("t", i), "commit": headA, "result": "merged"})
	}
	b := f.bundle()
	b.Events[1].Payload = `{"entries":[` + strings.Repeat(`{"signerRule":"on"},`, 20*n) + `{}]}`
	r, start := Report{}, time.Now()
	checkSignerRule(&r, b, map[string]bool{"sig-1": true}, nil, Options{})
	if spent := time.Since(start); len(r.Lines) < n || spent > 20*time.Second {
		t.Errorf("%d lines in %v", len(r.Lines), spent)
	}
}

func TestEachMergedCommitHasItsOwnLine(t *testing.T) {
	f := newRuleFile(t)
	f.setting("on", 1)
	f.byHand()
	f.merge("merged", nil)
	f.merge("merged", map[string]any{"commit": headB})
	got := f.lines(nil)
	for _, want := range []string{"merge of task-1 at commit " + headA + " (event 2)", "merge of task-1 at commit " + headB + " (event 4)"} {
		if strings.Count(got, want) != 1 || strings.Count(got, " merge of task-1") != 2 {
			t.Errorf("want one %q in\n%s", want, got)
		}
	}
}

func (f *ruleFile) cut(ends ...int) (parts []Part) {
	whole, from := f.bundle(), 0
	for i, end := range append(ends, len(whole.Events)) {
		b := whole
		since := time.Unix(0, 0).UTC()
		b.Events, b.Selection, b.Signatures, b.Records = whole.Events[from:end], Selection{From: &since}, nil, nil
		for _, s := range whole.Signatures {
			if slices.ContainsFunc(b.Events, func(e Event) bool { return strings.Contains(e.Payload, `"signatureId":"`+s.SignatureID+`"`) }) {
				b.Signatures = append(b.Signatures, s)
				at := slices.IndexFunc(whole.Records, func(r Record) bool { return r.RecordID == s.RecordID && r.Version == s.Version })
				if !slices.Contains(b.Records, whole.Records[at]) {
					b.Records = append(b.Records, whole.Records[at])
				}
			}
		}
		b.FirstSequence, b.LastSequence = b.Events[0].Sequence, b.Events[len(b.Events)-1].Sequence
		for _, e := range whole.Events[:from] {
			at := slices.IndexFunc(whole.Signatures, func(s Signature) bool {
				return s.RecordID == settingID && strings.Contains(e.Payload, `"signatureId":"`+s.SignatureID+`"`)
			})
			if at >= 0 {
				s := whole.Signatures[at]
				rec := slices.IndexFunc(whole.Records, func(r Record) bool { return r.RecordID == s.RecordID && r.Version == s.Version })
				b.SettingAtStart = &SettingAtStart{e, whole.Records[rec], s}
			}
		}
		b.Format = FormatFor(b)
		parts, from = append(parts, Part{fmt.Sprintf("%d.json", i), marshal(f.t, b)}), end
	}
	return parts
}

func (f *ruleFile) together(parts []Part) string {
	f.t.Helper()
	b, list, err := join(parts)
	if err != nil {
		f.t.Fatal(err)
	}
	var r Report
	checkExport(&r, b, f.options(""), list, nil)
	return said(r)
}

func (f *ruleFile) later(end int, edit func(*Bundle)) string {
	f.t.Helper()
	var b Bundle
	if err := json.Unmarshal(f.cut(end)[1].Raw, &b); err != nil {
		f.t.Fatal(err)
	}
	if edit != nil {
		edit(&b)
	}
	return f.verify(b, "")
}

func TestAnExportNamesTheSettingInForceAtItsStart(t *testing.T) {
	const line = "NOT CHECKED the setting in force at the start of this export (independent-signer_1 version 2, signed in event 2)"
	f := newRuleFile(t)
	f.setting("off", 1)
	f.setting("on", 2)
	f.event("other", nil)
	f.merge("queue_merged", nil)
	f.inReview("task-2")
	f.sign("task-2", 1, "{}", "merge:approved", nil, nil)
	f.event("task.merge.attempted", map[string]any{"taskId": "task-2", "commit": headB, "result": "merged", "signerRule": "on", "signerRuleRecord": settingID, "signerRuleVersion": "2", "checkedCommit": headB, "checkedSigner": "u1"})
	got := f.later(3, nil)
	for _, want := range []string{line, "PASS a " + FormatV2, "PASS setting on who may sign a merge (independent-signer_1 version 2, signed in event 2): turned on",
		"NOT PROVED merge of task-1 at commit " + headA + " (event 4): the setting on who may sign a merge was on when Forelead recorded the merge (independent-signer_1 version 2, signed in event 2). No check",
		"PASS merge of task-2 at commit " + headB + " (event 7): the setting on who may sign a merge was on"} {
		if !strings.Contains(got, want) || strings.Contains(got, "FAIL") {
			t.Errorf("%q is missing in\n%s", want, got)
		}
	}
	older := *f.setAt(1)
	for name, c := range map[string]struct {
		edit func(*Bundle)
		want string
	}{
		"swapped for an older one":                     {func(b *Bundle) { b.SettingAtStart = &older }, "FAIL event 7 names independent-signer_1 version 2 as the setting, and this file holds no signature on it from before"},
		"swapped, and the first event is numbered 0":   {func(b *Bundle) { b.SettingAtStart, b.FirstSequence = &older, 0 }, "FAIL the file gives a setting for its start"},
		"swapped, and called a pick of events":         {func(b *Bundle) { b.SettingAtStart, b.Contiguous = &older, false }, "FAIL the file gives a setting for its start"},
		"the first event is numbered 0":                {func(b *Bundle) { b.FirstSequence = 0 }, "FAIL the file gives a setting for its start"},
		"called a pick of events":                      {func(b *Bundle) { b.Contiguous = false }, "FAIL the file gives a setting for its start"},
		"taken out, and the first event is numbered 0": {func(b *Bundle) { b.SettingAtStart, b.FirstSequence = nil, 0 }, "FAIL event 7 names independent-signer_1 version 2 as the setting"},
		"taken out": {func(b *Bundle) { b.SettingAtStart = nil }, "FAIL event 7 names independent-signer_1 version 2 as the setting"},
		"its event changed": {func(b *Bundle) {
			b.SettingAtStart.Event.Payload = strings.Replace(b.SettingAtStart.Event.Payload, `"version":2`, `"version":3`, 1)
		}, "FAIL the setting given for the start of this export"},
		"without its event":     {func(b *Bundle) { b.SettingAtStart.Event = Event{} }, "FAIL the setting given for the start of this export"},
		"another record":        {func(b *Bundle) { b.SettingAtStart.Record.Canonical = "{}" }, "FAIL the setting given for the start of this export"},
		"another kind of event": {func(b *Bundle) { b.SettingAtStart.Event = f.bundle().Events[2] }, "FAIL the setting given for the start of this export"},
		"its rule changed": {func(b *Bundle) {
			b.SettingAtStart.Record.Canonical = strings.Replace(b.SettingAtStart.Record.Canonical, `"on"`, `"off"`, 1)
		}, "its content does not match its content hash"},
		"its proof removed":    {func(b *Bundle) { b.SettingAtStart.Signature.Assertion.Assertion = "" }, "the setting in force (independent-signer_1 version 2, signed in event 2) could not be verified"},
		"renamed to version 1": {func(b *Bundle) { b.Format = Format }, "its format or its contents were changed"},
	} {
		if got := f.later(3, c.edit); !strings.Contains(got, c.want) || strings.Contains(got, "PASS merge of task-2") && name != "renamed to version 1" || strings.Contains(got, "was off when") && name != "swapped for an older one" {
			t.Errorf("%s: want %q in\n%s", name, c.want, got)
		}
	}
	quiet := newRuleFile(t)
	quiet.setting("off", 1)
	quiet.setting("on", 2)
	quiet.event("other", nil)
	quiet.merge("queue_merged", nil)
	swapped := quiet.later(3, func(b *Bundle) { b.SettingAtStart = quiet.setAt(1) })
	if strings.Contains(swapped, "FAIL") || !strings.Contains(swapped, "swap it for an older one or take it out, and nothing here shows that") {
		t.Errorf("a swap that no event gives away: the limits have to say so\n%s", swapped)
	}
}

func TestALaterExportIsHeldToWhatItsEventsName(t *testing.T) {
	named := checkedAs("on", 2, headA)
	other := maps.Clone(named)
	other["signerRuleRecord"], other["signerRuleVersion"] = "independent-signer_2", "1"
	entry := maps.Clone(named)
	entry["taskId"], entry["commit"] = "task-1", headA
	for name, c := range map[string]struct {
		last  func(*ruleFile)
		fails bool
	}{
		"by an approval": {func(f *ruleFile) { f.approve(named) }, false},
		"by the queue": {func(f *ruleFile) {
			f.event("task.merge_group_status.attempted", map[string]any{"entries": []any{entry}})
		}, false},
		"another setting": {func(f *ruleFile) { f.merge("merged", other) }, true},
	} {
		f := newRuleFile(t)
		f.setting("off", 1)
		f.setting("on", 2)
		f.event("other", nil)
		c.last(f)
		if got := f.later(3, nil); strings.Contains(got, "FAIL event 4 names") != c.fails {
			t.Errorf("%s:\n%s", name, got)
		}
		if got := f.later(3, func(b *Bundle) { b.SettingAtStart = f.setAt(1) }); !strings.Contains(got, "FAIL event 4 names") {
			t.Errorf("%s, and an older setting given:\n%s", name, got)
		}
		if got := f.later(3, func(b *Bundle) {
			b.SettingAtStart, b.Contiguous, b.Format = nil, false, FormatFor(Bundle{Signatures: b.Signatures})
		}); strings.Contains(got, "FAIL event 4 names") {
			t.Errorf("%s, in an export of single records:\n%s", name, got)
		}
	}
	f := newRuleFile(t)
	f.setting("on", 1)
	f.event("other", nil)
	f.setting("on", 1)
	f.setting("off", 2)
	f.event("other", nil)
	if got := f.later(2, nil); strings.Contains(got, "FAIL") {
		t.Errorf("the same version signed twice:\n%s", got)
	}
	if got := f.later(3, func(b *Bundle) { b.SettingAtStart = f.setAt(4) }); !strings.Contains(got, "FAIL the setting given for the start of this export") {
		t.Errorf("signed after the start:\n%s", got)
	}
	if list, err := ExportSigners(f.cut(4)[1].Raw); err != nil || len(list.Signers) != 1 {
		t.Errorf("the passkey of the setting at the start is not in the list: %v %+v", err, list)
	}
}

func (f *ruleFile) setAt(end int) *SettingAtStart {
	var b Bundle
	if err := json.Unmarshal(f.cut(end)[1].Raw, &b); err != nil {
		f.t.Fatal(err)
	}
	return b.SettingAtStart
}

func TestPartsAgreeOnTheSettingAtTheirStart(t *testing.T) {
	f := newRuleFile(t)
	f.event("other", nil)
	f.setting("off", 1)
	f.event("other", nil)
	f.setting("on", 2)
	f.setting("on", 2)
	f.inReview("task-1")
	f.approve(nil)
	f.merge("merged", checkedAs("on", 2, headA))
	parts := f.cut(1, 3, 4, 6)
	if got := f.together(parts); strings.Contains(got, "FAIL") || strings.Contains(got, "at the start of this export") || !strings.Contains(got, "PASS merge of task-1") {
		t.Errorf("honest parts:\n%s", got)
	}
	if got := f.together(parts[2:]); strings.Contains(got, "FAIL") || !strings.Contains(got, "at the start of this export (independent-signer_1 version 1, signed in event 2)") || !strings.Contains(got, "PASS merge of task-1") {
		t.Errorf("honest parts of a range that starts later:\n%s", got)
	}
	changed := func(edit func(*SettingAtStart)) *SettingAtStart {
		at := f.setAt(6)
		edit(at)
		return at
	}
	const differs = "FAIL 4.json gives the setting in force at its start (independent-signer_1 version 2, signed in event 5) with another event, content or proof than the parts before it"
	for name, c := range map[string]struct {
		part int
		at   *SettingAtStart
		want string
	}{
		"another content": {4, changed(func(s *SettingAtStart) {
			s.Record.Canonical = strings.Replace(s.Record.Canonical, `"on"`, `"off"`, 1)
		}), differs},
		"another content, also in the part's own records": {4, changed(func(s *SettingAtStart) {
			s.Record.Canonical = strings.Replace(s.Record.Canonical, `"on"`, `"off"`, 1)
			sum := sha256.Sum256([]byte(s.Record.Canonical))
			s.Record.ContentHash = hex.EncodeToString(sum[:])
		}), differs},
		"another proof":  {4, changed(func(s *SettingAtStart) { s.Signature.Assertion.Assertion = "" }), differs},
		"another signer": {4, changed(func(s *SettingAtStart) { s.Signature.PrintedName = "Kim" }), differs},
		"another event":  {4, changed(func(s *SettingAtStart) { s.Event.OccurredAt = stamp(at(9)) }), differs},
		"an older one":   {4, f.setAt(3), "FAIL 4.json gives independent-signer_1 version 1, signed in event 2 as the setting in force at its start, and by the parts before it that was independent-signer_1 version 2, signed in event 5"},
		"taken out":      {4, nil, "FAIL 4.json gives no setting as the setting in force at its start, and by the parts before it that was independent-signer_1 version 2, signed in event 5"},
		"added":          {1, f.setAt(3), "FAIL 1.json gives independent-signer_1 version 1, signed in event 2 as the setting in force at its start, and by the parts before it that was no setting"},
	} {
		forged := slices.Clone(parts)
		var b Bundle
		if err := json.Unmarshal(forged[c.part].Raw, &b); err != nil {
			t.Fatal(err)
		}
		b.SettingAtStart = c.at
		if strings.Contains(name, "in the part's own records") {
			b.Records = append(b.Records, c.at.Record)
		}
		b.Format = FormatFor(b)
		forged[c.part].Raw = marshal(t, b)
		if got := f.together(forged); !strings.Contains(got, c.want) {
			t.Errorf("%s: want %q in\n%s", name, c.want, got)
		}
	}
}

func TestAShorterExportShowsNoMoreThanTheWholeOne(t *testing.T) {
	created := func(f *ruleFile) { f.event("task.created", map[string]any{"taskId": "task-1", "version": 1}) }
	const unclear, passes = "but the file doesn't hold every event since the change began, so which approval the merge rests on isn't clear from this file", "PASS merge of task-1"
	for name, c := range map[string]struct {
		build       func(*ruleFile)
		whole, late string
		cut         int
	}{
		"an unchecked approval before the setting": {func(f *ruleFile) {
			created(f)
			f.approve(map[string]any{"signerRule": "off"})
			f.setting("on", 1)
			f.approve(checkedAs("on", 1, headA))
			f.merge("queue_merged", nil)
		}, "another signature shows none", unclear, 2},
		"an unchecked approval after the setting": {func(f *ruleFile) {
			f.setting("on", 1)
			created(f)
			f.approve(nil)
			f.approve(checkedAs("on", 1, headA))
			f.merge("queue_merged", nil)
		}, "another signature shows none", unclear, 3},
		"the counted one was given while it was off": {func(f *ruleFile) {
			f.setting("off", 1)
			created(f)
			f.approve(checkedAs("off", 1, ""))
			f.setting("on", 2)
			f.approve(checkedAs("on", 2, headA))
			f.merge("queue_merged", nil)
		}, "another signature shows none", unclear, 4},
		"checked at the merge": {func(f *ruleFile) {
			created(f)
			f.approve(nil)
			f.setting("on", 1)
			f.approve(checkedAs("on", 1, headA))
			f.inReview("task-1")
			f.merge("merged", checkedAs("on", 1, headA))
		}, passes, passes, 3},
		"checked at the merge, and in review before the cut": {func(f *ruleFile) {
			created(f)
			f.setting("on", 1)
			f.inReview("task-1")
			f.approve(checkedAs("on", 1, headA))
			f.merge("merged", checkedAs("on", 1, headA))
		}, passes, "The file doesn't show that the change was still unmerged before that", 3},
		"since the change began": {func(f *ruleFile) {
			f.setting("on", 1)
			f.event("other", nil)
			created(f)
			f.approve(checkedAs("on", 1, headA))
			f.merge("queue_merged", nil)
		}, passes, passes, 2},
		"since a request without a card began": {func(f *ruleFile) {
			f.setting("on", 1)
			f.event("other", nil)
			f.event("record.created", map[string]any{"recordId": "task-1", "version": 1})
			f.approve(checkedAs("on", 1, headA))
			f.merge("queue_merged", nil)
		}, passes, passes, 2},
		"named as begun only after the merge": {func(f *ruleFile) {
			f.approve(nil)
			f.setting("on", 1)
			f.approve(checkedAs("on", 1, headA))
			f.merge("queue_merged", nil)
			created(f)
		}, "another signature shows none", unclear, 2},
		"since another change began": {func(f *ruleFile) {
			f.setting("on", 1)
			f.event("other", nil)
			f.event("task.created", map[string]any{"taskId": "task-2", "version": 1})
			f.approve(checkedAs("on", 1, headA))
			f.merge("queue_merged", nil)
		}, passes, unclear, 2},
	} {
		f := newRuleFile(t)
		c.build(f)
		if got := f.lines(nil); !strings.Contains(got, c.whole) || strings.Contains(got, "FAIL") {
			t.Errorf("%s, whole: want %q in\n%s", name, c.whole, got)
		}
		for as, got := range map[string]string{
			"an export of a range": f.later(c.cut, nil),
			"later parts":          f.together(f.cut(c.cut, c.cut+1)[1:]),
		} {
			if !strings.Contains(got, c.late) || c.late != passes && strings.Contains(got, passes) || strings.Contains(got, "FAIL") {
				t.Errorf("%s, %s: want %q in\n%s", name, as, c.late, got)
			}
		}
	}
	f := newRuleFile(t)
	created(f)
	f.approve(nil)
	f.setting("on", 1)
	f.approve(checkedAs("on", 1, headA))
	f.merge("queue_merged", nil)
	if got := f.later(2, func(b *Bundle) { b.Contiguous = false }); !strings.Contains(got, unclear) || strings.Contains(got, passes) {
		t.Errorf("single records:\n%s", got)
	}
}

func TestAnEventThatForeleadWouldNotWriteIsAFailure(t *testing.T) {
	const refused = "is not written the way Forelead writes it"
	entry := map[string]any{"taskId": "task-1", "commit": headA, "SignerRule": "on"}
	for name, c := range map[string]struct {
		build        func(*ruleFile)
		fails, shows string
	}{
		"as Forelead writes it": {func(f *ruleFile) { f.approve(checkedAs("on", 1, headA)); f.merge("merged", checkedAs("on", 1, headA)) }, "", "PASS merge of task-1 at commit "},
		"an approval that can't be read": {func(f *ruleFile) {
			f.approve(checkedAs("on", 1, headA))
			f.approve(map[string]any{"commit": 5})
			f.merge("queue_merged", nil)
		}, "FAIL event 3 (record.signed) ", ""},
		"a merge that can't be read": {func(f *ruleFile) { f.approve(nil); f.merge("merged", map[string]any{"entries": "none"}) }, "FAIL event 3 (task.merge.attempted) ", ""},
		"a name in another letter case": {func(f *ruleFile) {
			f.approve(map[string]any{"SIGNERRULE": "on", "signerRuleRecord": settingID, "signerRuleVersion": "1", "checkedCommit": headA})
			f.merge("queue_merged", nil)
		}, "FAIL event 2 (record.signed) ", ""},
		"a name given twice, once in another letter case": {func(f *ruleFile) {
			e := checkedAs("on", 1, headA)
			e["CheckedCommit"] = headB
			f.approve(nil)
			f.merge("merged", e)
		}, "FAIL event 3 (task.merge.attempted) ", ""},
		"a name in another letter case in a queue entry": {func(f *ruleFile) {
			f.approve(nil)
			f.event("task.merge_group_status.attempted", map[string]any{"groupCommit": headB, "result": "attempting", "entries": []any{entry}})
			f.merge("queue_merged", nil)
		}, "FAIL event 3 (task.merge_group_status.attempted) ", ""},
		"a name given twice": {func(f *ruleFile) {
			f.approve(nil)
			f.merge("queue_merged", nil)
			last := &f.events[len(f.events)-1]
			last.payload = strings.Replace(last.payload, "{", `{"commit":"`+headB+`",`, 1)
		}, "FAIL event 3 (task.merge.attempted) ", ""},
		"a new task, in another letter case":  {func(f *ruleFile) { f.event("task.created", map[string]any{"TaskID": "task-1"}) }, "FAIL event 2 (task.created) ", ""},
		"a move of a task that can't be read": {func(f *ruleFile) { f.event("task.transitioned", map[string]any{"taskId": "task-1", "to": 5}) }, "FAIL event 2 (task.transitioned) ", ""},
		"a role that can't be read":           {func(f *ruleFile) { f.event("local_user.admin_set", map[string]any{"userId": "u1", "admin": "no"}) }, "FAIL event 2 (local_user.admin_set) ", ""},
		"a passkey in another letter case":    {func(f *ruleFile) { f.event(PasskeyRegisteredKind, map[string]any{"userid": "u1"}) }, "FAIL event 2 (" + PasskeyRegisteredKind + ") ", ""},
		"a fill-in in another letter case":    {func(f *ruleFile) { f.event(PasskeyBackfilledKind, map[string]any{"userid": "u1"}) }, "FAIL event 2 (" + PasskeyBackfilledKind + ") ", ""},
		"a key hash in another letter case":   {func(f *ruleFile) { f.enrol("u1", map[string]any{"PublicKeySHA256": "00"}) }, "FAIL event 2 (" + PasskeyRegisteredKind + ") ", ""},
		"another kind of event": {func(f *ruleFile) {
			f.event("other", map[string]any{"COMMIT": 5})
			f.approve(nil)
			f.merge("queue_merged", nil)
		}, "", "No check of the signer under it is shown for this merge"},
	} {
		f := newRuleFile(t)
		f.setting("on", 1)
		c.build(f)
		got := f.lines(nil)
		if strings.Contains(got, refused) != (c.fails != "") || !strings.Contains(got, c.fails) || c.fails != "" && strings.Contains(got, " merge of ") {
			t.Errorf("%s: want %q in\n%s", name, c.fails, got)
		}
		if c.fails == "" && (strings.Contains(got, "FAIL") || !strings.Contains(got, c.shows)) {
			t.Errorf("%s: want %q and no failure in\n%s", name, c.shows, got)
		}
	}
}

func TestAPasskeyThatSignedBothMeaningsProvesNeither(t *testing.T) {
	hash := func(text string) string { sum := sha256.Sum256([]byte(text)); return hex.EncodeToString(sum[:]) }
	entry := func(version int, content string, after bool) map[string]any {
		e := map[string]any{"recordId": "task-1", "version": version, "contentHash": hash(content)}
		if after {
			e["afterMerge"] = true
		}
		return e
	}
	for name, c := range map[string]struct {
		records []any
		mark    any
		passes  bool
	}{
		"approves":                             {[]any{entry(1, "{}", false)}, nil, true},
		"closes":                               {[]any{entry(1, "{}", true)}, "unknown", true},
		"approves, and closes another version": {[]any{entry(2, "[]", true), entry(1, "{}", false)}, nil, true},
		"closes, and approves another version": {[]any{entry(2, "[]", false), entry(1, "{}", true)}, "unknown", true},
		"closes, and the trail says approves":  {[]any{entry(2, "[]", false), entry(1, "{}", true)}, nil, false},
		"both, and the trail says approves":    {[]any{entry(1, "{}", false), entry(1, "{}", true)}, nil, false},
		"both, and the trail says closes":      {[]any{entry(1, "{}", true), entry(1, "{}", false)}, "unknown", false},
	} {
		f := newRuleFile(t)
		var evidence map[string]any
		if c.mark != nil {
			evidence = map[string]any{"afterMerge": c.mark}
		}
		f.approve(evidence)
		raw, _ := json.Marshal(map[string]any{"meaning": "merge:approved", "records": c.records})
		f.b.Signatures[0].Assertion = assertionOver(t, f.key, raw)
		if got := f.lines(nil); strings.Contains(got, "PASS signature sig-1") != c.passes || strings.Contains(got, "FAIL signature sig-1") == c.passes {
			t.Errorf("%s:\n%s", name, got)
		}
	}
}

func TestTheApproverIsWhoeverOwnsThePasskey(t *testing.T) {
	const passes, open = "PASS merge of task-1", "and this file doesn't prove that they approved it before"
	other := checkedAs("on", 1, headA)
	other["checkedSigner"] = "u2"
	for name, c := range map[string]struct {
		enrolled bool
		check    map[string]any
		edit     func(*Bundle, *Options)
		want     string
	}{
		"by the signer list":                    {false, checkedAs("on", 1, headA), nil, passes},
		"by the audit trail":                    {true, checkedAs("on", 1, headA), func(_ *Bundle, o *Options) { o.Signers[0].UserID = "" }, passes},
		"by neither":                            {false, checkedAs("on", 1, headA), func(_ *Bundle, o *Options) { o.Signers[0].UserID = "" }, open},
		"renamed, against the signer list":      {false, other, func(b *Bundle, _ *Options) { b.Signatures[1].SignerID = "u2" }, "FAIL merge of task-1"},
		"renamed, against the audit trail":      {true, other, func(b *Bundle, o *Options) { b.Signatures[1].SignerID, o.Signers[0].UserID = "u2", "" }, "FAIL merge of task-1"},
		"renamed, and nothing says whose it is": {false, other, func(b *Bundle, o *Options) { b.Signatures[1].SignerID, o.Signers[0].UserID = "u2", "" }, open},
		"without its proof":                     {false, checkedAs("on", 1, headA), func(b *Bundle, _ *Options) { b.Signatures[1].Assertion.Assertion = "" }, open},
		"renamed, of another kind, and no proof": {false, other, func(b *Bundle, _ *Options) {
			s := &b.Signatures[1]
			s.SignerID, s.Meaning, s.Assertion.Assertion = "u2", "plan:approved", ""
		}, open},
	} {
		f := newRuleFile(t)
		if c.enrolled {
			f.enrol("u1", nil)
		}
		f.setting("on", 1)
		f.approve(nil)
		f.merge("merged", c.check)
		b, o := f.bundle(), f.options("")
		if c.edit != nil {
			c.edit(&b, &o)
		}
		if got := said(CheckWith(marshal(t, b), o)); !strings.Contains(got, c.want) || c.want != passes && strings.Contains(got, passes) {
			t.Errorf("%s: want %q in\n%s", name, c.want, got)
		}
	}
	f := newRuleFile(t)
	f.setting("on", 1)
	f.approve(checkedAs("on", 1, headA))
	f.merge("queue_merged", nil)
	if got := f.lines(func(b *Bundle) { b.Signatures[1].Assertion.Assertion = "" }); strings.Contains(got, passes) {
		t.Errorf("a check when it was signed, and no proof of the signature:\n%s", got)
	}
	g := newRuleFile(t)
	g.setting("on", 1)
	g.approve(nil)
	g.inReview("task-1")
	g.merge("merged", other)
	if got := g.lines(nil); !strings.Contains(got, "FAIL merge of task-1") {
		t.Errorf("somebody else was checked, the whole file:\n%s", got)
	}
	if got := g.later(2, nil); !strings.Contains(got, "this file holds neither an approval by them nor every event since the change began") || strings.Contains(got, passes) {
		t.Errorf("somebody else was checked, a file that starts later:\n%s", got)
	}
}

func TestDeepEntriesTakeNoTime(t *testing.T) {
	f := newRuleFile(t)
	f.setting("on", 1)
	deep := strings.Repeat(`{"entries":[`, 4000) + strings.Repeat("]}", 4000)
	for range 10 {
		f.events = append(f.events, trailEvent{day: len(f.events) + 1, kind: "task.merge_group_status.attempted", payload: deep})
	}
	start := time.Now()
	f.lines(nil)
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("%s", took)
	}
}

func TestAnEnrolmentCountsOnlyFromBeforeTheApproval(t *testing.T) {
	const passes, open, fails = "PASS merge of task-1", "and this file doesn't prove that they approved it before", "FAIL merge of task-1"
	other := checkedAs("on", 1, headA)
	other["checkedSigner"] = "u2"
	nobody := func(_ *Bundle, o *Options) { o.Signers[0].UserID = "" }
	for name, c := range map[string]struct {
		before, after string
		more, fill    map[string]any
		check         map[string]any
		edit          func(*Bundle, *Options)
		want          string
	}{
		"for another person after the approval":           {"u1", "u2", nil, nil, other, nobody, fails},
		"only after the approval":                         {"", "u1", nil, nil, checkedAs("on", 1, headA), nobody, open},
		"only after the approval, for the person checked": {"", "u2", nil, nil, other, nobody, fails},
		"for another person, and the list says who":       {"u2", "", nil, nil, other, nil, fails},
		"of another key":                                  {"u2", "", map[string]any{"publicKeySha256": strings.Repeat("0", 64)}, nil, other, nobody, fails},
		"of another key, by a later fill-in":              {"u2", "", nil, map[string]any{"userId": "u2", "publicKeySha256": strings.Repeat("0", 64)}, other, nobody, fails},
		"by a fill-in only":                               {"", "", nil, map[string]any{}, checkedAs("on", 1, headA), nobody, passes},
		"before a gap": {"u2", "", nil, nil, other, func(b *Bundle, o *Options) {
			nobody(b, o)
			b.Contiguous, b.Events = false, slices.Delete(b.Events, 1, 2)
		}, "holds neither an approval by them nor every event"},
		"nowhere, and the list is for another workspace": {"", "", nil, nil, other, func(_ *Bundle, o *Options) {
			s := &o.Signers[0]
			s.UserID, s.EnrolledAt, s.EnrolledBy, s.EnrolledByBasis = "u2", stamp(at(0)), EnrolledByInvitation, BasisRecorded
			o.Dated, o.Workspace = true, "ws-2"
		}, fails},
	} {
		f := newRuleFile(t)
		if c.before != "" {
			f.enrol(c.before, c.more)
		}
		if c.fill != nil {
			f.enrol("u1", c.fill)
			f.events[len(f.events)-1].kind = PasskeyBackfilledKind
		} else {
			f.event("other", nil)
		}
		f.setting("on", 1)
		f.approve(nil)
		if c.after != "" {
			f.enrol(c.after, c.more)
		}
		f.merge("merged", c.check)
		b, o := f.bundle(), f.options("")
		if c.edit != nil {
			c.edit(&b, &o)
		}
		if got := said(CheckWith(marshal(t, b), o)); !strings.Contains(got, c.want) || c.want != passes && strings.Contains(got, passes) {
			t.Errorf("%s: want %q in\n%s", name, c.want, got)
		}
	}
}

func TestTheApproverWithEachSignerListFile(t *testing.T) {
	for _, enrolled := range []bool{true, false} {
		f := newRuleFile(t)
		one := signerList(t, f.credential())
		key, _ := hex.DecodeString(one[0].PublicKey)
		if enrolled {
			f.enrol("u1", map[string]any{"publicKeySha256": Fingerprint(key), "enrolledBy": EnrolledByInvitation})
		} else {
			f.event("other", nil)
		}
		f.setting("on", 1)
		f.approve(nil)
		f.merge("merged", checkedAs("on", 1, headA))
		b := f.bundle()
		dated := slices.Clone(one)
		dated[0].UserID, dated[0].EnrolledAt, dated[0].EnrolledBy, dated[0].EnrolledByBasis = "u1", b.Events[0].OccurredAt, EnrolledByInvitation, BasisRecorded
		for _, l := range []SignerList{
			{Format: SignersFormat, Signers: one},
			{Format: SignersFormatV3, WorkspaceID: datedWorkspace, ExportedAt: stamp(at(30)), Signers: dated},
		} {
			in := Input{RPID: rp, Origin: origin, Signers: marshal(t, l)}
			whole, err := Verify(marshal(t, b), in)
			if err != nil {
				t.Fatal(err)
			}
			parts, err := VerifyParts(f.cut(3), in)
			if err != nil {
				t.Fatal(err)
			}
			for from, got := range map[string]string{"whole": linesOf(whole), "in parts": linesOf(parts)} {
				if pass := strings.Contains(got, "PASS merge of task-1"); pass != (enrolled || l.Format == SignersFormatV3) || enrolled && strings.Contains(got, "FAIL") {
					t.Errorf("%s, %s, enrolled %v:\n%s", l.Format, from, enrolled, got)
				}
			}
		}
	}
}
