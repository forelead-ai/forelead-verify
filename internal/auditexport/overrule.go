package auditexport

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	ChangeFormatV4 = "forelead-change-bundle-v4"

	BasisOverrule = "review-overrule"

	OverruleDecision = "overruled"
	OverruleMeaning  = "review-override:overruled"

	ReviewFindingsKind = "task.review_findings.recorded"

	MaxOverruleReason = 1000

	maxOverruledResults = 20
	openUndecided       = "a blocking finding was neither confirmed nor refuted"
)

var settledByPerson = []string{"the acceptance criterion was not checked, because a finding blocked", "the change edits review guidance or agent instructions"}

type reviewFinding struct {
	ID    string `json:"id"`
	Class string `json:"class"`
	Path  string `json:"path"`
	Side  string `json:"side"`
	Line  int    `json:"line"`
}

type answeredFinding struct {
	reviewFinding
	Reason string `json:"reason"`
}

type settledPoint struct {
	Point  string `json:"point"`
	Reason string `json:"reason"`
}

type overruledResult struct {
	Commit          string            `json:"commit"`
	VerdictSequence string            `json:"verdictSequence"`
	VerdictHash     string            `json:"verdictHash"`
	Findings        []answeredFinding `json:"findings"`
	Undecided       []answeredFinding `json:"undecided"`
	OpenPoints      []settledPoint    `json:"openPoints"`
}

type overruleRecord struct {
	reviewRecord
	Results []overruledResult `json:"results"`
}

func (r overruledResult) sequence() uint64 {
	n, _ := strconv.ParseUint(r.VerdictSequence, 10, 64)
	return n
}

func OverruledResults(content string) (sequences []uint64, commits []string, err error) {
	var said overruleRecord
	if err := readReviewRecord(content, overruled, &said, &said.reviewRecord); err != nil {
		return nil, nil, err
	}
	for _, r := range said.Results {
		sequences, commits = append(sequences, r.sequence()), append(commits, r.Commit)
	}
	return sequences, commits, nil
}

func ValidOverrule(content string) error {
	_, _, err := OverruledResults(content)
	return err
}

func (o *overruleRecord) valid() bool {
	number := func(s string) bool { return accountID(s) && len(s) <= 18 }
	commit := func(s string) bool { return len(s) == 40 && isHash(s+strings.Repeat("0", 24)) }
	ok := o.Task.ID != "" && o.Task.Version > 0 && isHash(o.Task.Hash) && o.WorkspaceID != "" && o.Repository != "" && number(o.PRNumber) && o.Base != "" && commit(o.Commit) &&
		isHash(o.Fingerprint) && number(o.GitHubUserID) && o.DerivedFrom != nil && len(o.DerivedFrom) == 0 && len(o.Results) > 0 && len(o.Results) <= maxOverruledResults
	results := map[string]bool{}
	for _, r := range o.Results {
		ok = ok && commit(r.Commit) && number(r.VerdictSequence) && !results[r.VerdictSequence] && isHash(r.VerdictHash) && len(r.Findings) > 0 && r.Undecided != nil && r.OpenPoints != nil
		results[r.VerdictSequence] = true
		seen := map[string]bool{}
		for _, f := range slices.Concat(r.Findings, r.Undecided) {
			ok = ok && ValidFinding(f.ID, f.Class, f.Path, f.Side, f.Line) && !seen[f.ID] && ValidReason(f.Reason)
			seen[f.ID] = true
		}
		for _, p := range r.OpenPoints {
			ok = ok && slices.Contains(settledByPerson, p.Point) && !seen[p.Point] && ValidReason(p.Reason)
			seen[p.Point] = true
		}
	}
	return ok
}

func asWritten(content string, read any) bool {
	again, err := json.Marshal(read)
	var given, same any
	return err == nil && json.Unmarshal([]byte(content), &given) == nil && json.Unmarshal(again, &same) == nil && reflect.DeepEqual(given, same)
}

func ValidFinding(id, class, path, side string, line int) bool {
	return isHash(id) && (class == "reviewer" || class == "code") && (side == "new" || side == "old") && line >= 0 && line < 1_000_000 &&
		path != "" && len(path) <= 1024 && utf8.ValidString(path) && !strings.ContainsFunc(path, func(r rune) bool { return !unicode.IsGraphic(r) })
}

func ValidReason(reason string) bool {
	return strings.ContainsFunc(reason, func(r rune) bool {
		return unicode.In(r, unicode.L, unicode.N) && !unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r)
	}) && strings.TrimSpace(reason) == reason && utf8.ValidString(reason) && utf8.RuneCountInString(reason) <= MaxOverruleReason &&
		!strings.ContainsFunc(reason, func(r rune) bool {
			return unicode.IsControl(r) && r != '\n' || unicode.In(r, unicode.Bidi_Control)
		})
}

func OverruleCovers(content string, change ReviewedChange, events []Event) error {
	var said overruleRecord
	if err := readReviewRecord(content, overruled, &said, &said.reviewRecord); err != nil {
		return err
	}
	if what, record, merged := said.differs(change); what != "" {
		return fmt.Errorf("the record is about %s %q, and this change is about %q", what, Clip(record), Clip(merged))
	}
	return said.covers(change, events)
}

type resultStatement struct {
	TaskID, TaskHash, Commit, Verdict, Source, CheckpointRequestHash, ReviewID string

	Version int
}

func (o overruleRecord) covers(change ReviewedChange, events []Event) error {
	taskID, commit := change.TaskID, change.Checked.Commit
	verdicts, findings, said := map[uint64]Event{}, map[uint64]Event{}, map[uint64]resultStatement{}
	newest := uint64(0)
	for _, e := range events {
		var v resultStatement
		if e.Kind == ReviewFindingsKind || e.Kind == ReviewVerdictKind {
			if err := cmp.Or(exactKeys([]byte(e.Payload), nil, true), json.Unmarshal([]byte(e.Payload), &v)); err != nil {
				return fmt.Errorf("event %d can't be read: %w", e.Sequence, err)
			}
		}
		said[e.Sequence] = v
		switch {
		case v.TaskID != taskID:
		case e.Kind == ReviewFindingsKind:
			findings[e.Sequence] = e
		case e.Kind == ReviewVerdictKind && !slices.Contains([]string{"blocking", "no blocking issues", "could not verify"}, v.Verdict):
			return fmt.Errorf("the result in event %d is %q, which is not one a review gives", e.Sequence, Clip(v.Verdict))
		case e.Kind == ReviewVerdictKind:
			verdicts[e.Sequence] = e
			if v.Commit == commit {
				newest = max(newest, e.Sequence)
			}
		}
	}
	named, commits := map[uint64]bool{}, append([]string{commit}, change.Linked...)
	last, checked := uint64(0), false
	for _, r := range o.Results {
		at := r.sequence()
		e, ok := verdicts[at]
		v := said[at]
		if !ok || e.Hash != r.VerdictHash || v.Commit != r.Commit || v.Verdict != "blocking" {
			return fmt.Errorf("the record names a blocking result in event %q, and no such result is stored there", Clip(r.VerdictSequence))
		}
		if at <= last {
			return errors.New("the record does not name its results in the order they were stored")
		}
		if err := r.answers(findings[at+1], v); err != nil {
			return fmt.Errorf("the blocking result in event %d: %w", at, err)
		}
		last, named[at], commits = at, true, append(commits, r.Commit)
		checked = checked || v.Commit == commit && v.Version == change.Checked.Version && v.TaskHash == change.Checked.TaskHash && v.Source == change.Source && v.CheckpointRequestHash == change.Checked.CheckpointRequestHash
	}
	if !named[newest] {
		return fmt.Errorf("the newest result for the commit that merged, event %d, is not a blocking one that the record names", newest)
	}
	if !checked {
		return errors.New("the record names no result of the review of the checked version that the merge rests on")
	}
	for _, e := range events {
		v := said[e.Sequence]
		if v.TaskID != taskID || !slices.Contains(commits, v.Commit) {
			continue
		}
		if e.Kind == ReviewVerdictKind && v.Verdict == "blocking" && !named[e.Sequence] {
			return fmt.Errorf("the blocking result in event %d for commit %q is not covered", e.Sequence, Clip(v.Commit))
		} else if e.Kind == ReviewFindingsKind && !named[e.Sequence-1] {
			return fmt.Errorf("event %d lists findings for commit %q that the record does not cover", e.Sequence, Clip(v.Commit))
		}
	}
	return nil
}

func (r overruledResult) answers(e Event, v resultStatement) error {
	var list struct {
		TaskID, TaskHash, Commit, ReviewID, VerdictHash, NotListed, WithoutFindings string

		Version             int
		VerdictSequence     float64
		Findings, Undecided []reviewFinding
		OpenPoints          []string
	}
	d := json.NewDecoder(strings.NewReader(e.Payload))
	d.DisallowUnknownFields()
	if d.Decode(&list) != nil || list.TaskID != v.TaskID || list.Version != v.Version || list.TaskHash != v.TaskHash || list.Commit != r.Commit || list.ReviewID != v.ReviewID ||
		list.VerdictSequence != float64(r.sequence()) || list.VerdictHash != r.VerdictHash {
		return errors.New("its list of findings is missing, belongs to another result or holds a field this check does not know")
	}
	points := slices.DeleteFunc(slices.Clone(list.OpenPoints), func(p string) bool { return p == openUndecided })
	without := "unknown"
	if len(list.OpenPoints) == 0 {
		without = "no blocking issues"
	} else if len(points) < len(list.OpenPoints) || slices.ContainsFunc(points, func(p string) bool { return p != settledByPerson[0] }) {
		without = "could not verify"
	}
	if list.NotListed != "" || list.Undecided == nil || len(list.OpenPoints)-len(points) != min(len(list.Undecided), 1) || list.WithoutFindings != without {
		return errors.New("its findings were not all listed, so nobody can show that all were overruled")
	}
	same := func(was []reviewFinding, now []answeredFinding) bool {
		return slices.EqualFunc(was, now, func(f reviewFinding, a answeredFinding) bool { return f == a.reviewFinding })
	}
	if !same(list.Findings, r.Findings) {
		return errors.New("the record does not answer exactly its findings")
	}
	if !same(list.Undecided, r.Undecided) {
		return errors.New("the record does not answer exactly its undecided problems")
	}
	if !slices.EqualFunc(points, r.OpenPoints, func(point string, p settledPoint) bool { return point == p.Point }) {
		return errors.New("the record does not settle exactly what the review left open")
	}
	return nil
}

func (k *changeCheck) overrule(merge event) {
	c, b, v := k.c, k.c.ReviewBasis, k.c.ReviewVerdict
	if b == nil || b.Kind != BasisOverrule || k.report != nil {
		k.r.fail("review basis: a %s bundle names the signed overrule its merge was decided on, and this one does not", ChangeFormatV4)
		return
	}
	var said overruleRecord
	users, accounts, ok := k.signedRecord(merge, overruled, &said, &said.reviewRecord)
	if !ok {
		return
	}
	sig, at, ok := k.recordSignature(said.reviewRecord, overruled)
	if !ok {
		return
	}
	var before []Event
	var listed []uint64
	for _, e := range k.ordered {
		if e.Sequence >= k.mergedAt || e.Kind != ReviewVerdictKind && e.Kind != ReviewFindingsKind {
			continue
		}
		if !e.sound {
			k.changed("review verdict", e.Sequence)
			return
		}
		before = append(before, e.Event)
	}
	for _, e := range k.storedVerdicts() {
		if e.str("commit") == c.Checked.Commit {
			listed = append(listed, e.Sequence)
		}
	}
	if err := said.covers(k.reviewed(), before); err != nil {
		k.r.fail("review verdict: Forelead's review blocked this change, and record %s does not overrule all of it: %v", b.RecordID, phrase(err.Error()))
		return
	}
	if !v.Stored || v.Statement != "" || v.Verdict != "blocking" || !slices.Equal(v.Events, listed) || !slices.Contains(listed, v.EventSequence) || k.events[v.EventSequence].str("verdict") != "blocking" {
		k.r.fail("review verdict: the bundle's verdict line does not show the blocking result stored for this commit before %s", k.moment())
		return
	}
	for _, r := range said.Results {
		result := k.events[r.sequence()]
		if result.Sequence > at {
			k.r.fail("review verdict: record %s overrules the result in event %d, which was stored after the person signed (event %d)", b.RecordID, result.Sequence, at)
			return
		}
	}
	k.r.proved("overrule: Forelead's review did NOT pass this change. It said \"blocking\" for the pull request's final commit (event %d), and %s signed that they overrule every finding of it (signature %s on record %s); merge event %d names that record as what the merge rested on",
		v.EventSequence, k.signerName(sig), sig.SignatureID, b.RecordID, merge.Sequence)
	for _, r := range said.Results {
		for i, f := range slices.Concat(r.Findings, r.Undecided) {
			found := phrase("a blocking finding by the AI reviewer")
			if f.Class == "code" {
				found = "a blocking finding by Forelead's own code"
			}
			if i >= len(r.Findings) {
				found = "a possible problem the review neither confirmed nor refuted"
			}
			k.r.proved("overrule: event %d, %s in %q line %d (%s side, finding %s) was overruled. Reason: %s", r.sequence(), found, f.Path, f.Line, f.Side, f.ID, quotedReason(f.Reason))
		}
		for _, p := range r.OpenPoints {
			k.r.proved("overrule: event %d left open that %s; the person settled it. Reason: %s", r.sequence(), p.Point, quotedReason(p.Reason))
		}
	}
	k.compared(overruled, users, accounts)
}

func (k *changeCheck) overruleUnchecked() {
	var said overruleRecord
	if k.readRecord(overruled, &said, &said.reviewRecord) != nil || k.mergedAt == 0 {
		return
	}
	k.signerUnchecked(overruled, said.reviewRecord)
	k.r.unchecked("what the findings say, and that a reason is right: the file names each finding by its ID, its class and its place, and neither the overrule nor its lists of findings hold the reviewer's words or the code")
	k.r.unchecked("that Forelead took back its approval of this change only because of its own review, that nobody else's review blocked it, and that the person who overruled it was still an administrator when it merged: the instance checks this before the merge, and the file does not show it")
	for _, e := range k.ordered {
		if e.Kind == ReviewVerdictKind && e.str("taskId") == k.c.TaskID && e.str("verdict") == "blocking" && e.Sequence < k.mergedAt &&
			!slices.ContainsFunc(said.Results, func(r overruledResult) bool { return r.sequence() == e.Sequence }) {
			k.r.unchecked("that the change blocked in event %d, commit %s of this task, is another change than the one that merged: the overrule does not cover it, the instance compared the two, and the file can't show that they differ", e.Sequence, e.str("commit"))
		}
	}
	k.passkeyUnchecked(overruled)
}
