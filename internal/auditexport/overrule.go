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
	commit := func(s string) bool { return isHex(s, 40) }
	ok := o.Task.ID != "" && o.Task.Version > 0 && isHash(o.Task.Hash) && o.WorkspaceID != "" && o.Repository != "" && number(o.PRNumber) && o.Base != "" && commit(o.Commit) &&
		isHash(o.Fingerprint) && number(o.GitHubUserID) && o.DerivedFrom != nil && len(o.DerivedFrom) == 0 && len(o.Results) > 0 && len(o.Results) <= maxOverruledResults
	results, confirmed := map[string]bool{}, false
	for _, r := range o.Results {
		confirms := r.confirms()
		ok = ok && (len(r.Findings) > 0 || confirms && !confirmed && r.Commit == o.Commit)
		confirmed = confirmed || confirms
		ok = ok && commit(r.Commit) && number(r.VerdictSequence) && !results[r.VerdictSequence] && isHash(r.VerdictHash) && r.Undecided != nil && r.OpenPoints != nil
		results[r.VerdictSequence] = true
		seen := map[string]bool{}
		for _, f := range slices.Concat(r.Findings, r.Undecided) {
			ok = ok && ValidFinding(f.ID, f.Class, f.Path, f.Side, f.Line) && !seen[f.ID] && ValidReason(f.Reason)
			seen[f.ID] = true
		}
		for _, p := range r.OpenPoints {
			ok = ok && (confirms || slices.Contains(settledByPerson, p.Point)) && !seen[p.Point] && ValidReason(p.Reason)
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
	_, confirmed := o.confirmed()
	for _, r := range o.Results {
		at := r.sequence()
		e, ok := verdicts[at]
		v := said[at]
		verdict := "blocking"
		if at == confirmed {
			verdict = unverified
		}
		if !ok || e.Hash != r.VerdictHash || v.Commit != r.Commit || v.Verdict != verdict {
			return fmt.Errorf("the record names a %s result in event %q, and no such result is stored there", verdict, Clip(r.VerdictSequence))
		}
		if at <= last {
			return errors.New("the record does not name its results in the order they were stored")
		}
		if at == confirmed {
			if _, listed := findings[at+1]; listed || !OnlyCriterionOpen(e.Payload) {
				return fmt.Errorf("the result in event %d does not show a finished review that left only the acceptance criterion open, so nobody can confirm that one point", at)
			}
		} else if err := r.answers(findings[at+1], v); err != nil {
			return fmt.Errorf("the blocking result in event %d: %w", at, err)
		}
		last, named[at], commits = at, true, append(commits, r.Commit)
		checked = checked || v.Commit == commit && v.Version == change.Checked.Version && v.TaskHash == change.Checked.TaskHash && v.Source == change.Source && v.CheckpointRequestHash == change.Checked.CheckpointRequestHash
	}
	if confirmed > 0 && newest != confirmed {
		return fmt.Errorf("the newest result for the commit that merged is event %d, and the person confirmed a point of the one in event %d", newest, confirmed)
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
		if confirmed > 0 && e.Kind == ReviewVerdictKind && v.Commit == commit && v.Verdict != unverified {
			return fmt.Errorf("event %d says %q for the commit that merged, so more was said about it than that one point is open", e.Sequence, v.Verdict)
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
	if k.confirmed > 0 && k.report != nil {
		k.r.fail("review basis: a %s bundle holds no report of a review, and this one does", ChangeFormatV6)
		return
	}
	if b == nil || b.Kind != BasisOverrule || k.report != nil {
		k.r.fail("review basis: a %s bundle names the signed overrule its merge was decided on, and this one does not", ChangeFormatV4)
		return
	}
	kind, decided, decides := overruled, "blocking", v.EventSequence
	var said overruleRecord
	point, confirmed := k.point, k.confirmed
	if confirmed > 0 {
		kind, decided, decides = confirmation, unverified, confirmed
	}
	users, accounts, ok := k.signedRecord(merge, kind, &said, &said.reviewRecord)
	if !ok {
		return
	}
	sig, at, ok := k.recordSignature(said.reviewRecord, kind)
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
	if err := said.covers(k.reviewed(), before); err != nil && kind == confirmation {
		k.r.fail("review verdict: Forelead's review could not verify this change, and record %s is no confirmation of the only point it left open: %v", b.RecordID, phrase(err.Error()))
		return
	} else if err != nil {
		k.r.fail("review verdict: Forelead's review blocked this change, and record %s does not overrule all of it: %v", b.RecordID, phrase(err.Error()))
		return
	}
	if !v.Stored || v.Statement != "" || v.Verdict != decided || v.EventSequence != decides || !slices.Equal(v.Events, listed) || !slices.Contains(listed, v.EventSequence) || k.events[v.EventSequence].str("verdict") != decided {
		k.r.fail("review verdict: the bundle's verdict line does not show the %s result stored for this commit before %s", phrase(decided), k.moment())
		return
	}
	for _, r := range said.Results {
		result := k.events[r.sequence()]
		if result.Sequence > at {
			k.r.fail("review verdict: record %s %s the result in event %d, which was stored after the person signed (event %d)", b.RecordID, phrase(map[bool]string{true: "confirms", false: "overrules"}[result.Sequence == confirmed]), result.Sequence, at)
			return
		}
	}
	if kind == confirmation {
		switch {
		case k.unsealed:
			k.r.not("review verdict: the confirmation in record %s does not count, because the instance's signature on this file failed the check above", b.RecordID)
			return
		case k.gated == nil:
			k.r.not("review verdict: the confirmation in record %s was not compared with the check results: this file holds none that passed the check above", b.RecordID)
			return
		case !k.sameGates():
			k.r.fail("review verdict: the result in event %d is about another commit, base or list of changed files than the check results in this file", confirmed)
			return
		}
	}
	if kind == overruled {
		k.r.proved("overrule: Forelead's review did NOT pass this change. It said \"blocking\" for the pull request's final commit (event %d), and %s signed that they overrule every finding of it (signature %s on record %s); merge event %d names that record as what the merge rested on",
			v.EventSequence, k.signerName(sig), sig.SignatureID, b.RecordID, merge.Sequence)
	} else {
		k.r.proved("confirmation: Forelead's review could NOT verify this change, so it did not pass it. For the pull request's final commit it stored \"could not verify\" (event %d), with the reason %q. %s signed that they confirm themselves that the change does what its card asks (signature %s on record %s); merge event %d names that record as what the merge rested on. Their reason: %s",
			confirmed, ReasonCriterionOnly, k.signerName(sig), sig.SignatureID, b.RecordID, merge.Sequence, quotedReason(point.OpenPoints[0].Reason))
	}
	for _, r := range said.Results {
		if r.confirms() {
			continue
		}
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
	k.compared(kind, users, accounts)
}

func (k *changeCheck) overruleUnchecked() {
	var said overruleRecord
	if k.readRecord(overruled, &said, &said.reviewRecord) != nil || k.mergedAt == 0 {
		return
	}
	kind := overruled
	if _, at := said.confirmed(); at > 0 {
		kind = confirmation
		k.r.unchecked("that the change does what the card asks, and that the person's reason for confirming it is right: the record does not say which acceptance criterion the person looked at, the file does not hold what the reviewer said about it, and no check here compares the change with the card")
	}
	k.signerUnchecked(kind, said.reviewRecord)
	if kind == overruled || len(said.Results) > 1 {
		k.r.unchecked("what the findings say, and that a reason is right: the file names each finding by its ID, its class and its place, and neither the overrule nor its lists of findings hold the reviewer's words or the code")
	}
	if kind == confirmation {
		k.r.unchecked("that Forelead took back no approval of this change for another reason than its own review, that nobody else's review blocked it, and that the person who confirmed the point was still an administrator when it merged: the instance checks this before the merge, and the file does not show it")
	} else {
		k.r.unchecked("that Forelead took back its approval of this change only because of its own review, that nobody else's review blocked it, and that the person who overruled it was still an administrator when it merged: the instance checks this before the merge, and the file does not show it")
	}
	for _, e := range k.ordered {
		if e.Kind == ReviewVerdictKind && e.str("taskId") == k.c.TaskID && e.str("verdict") == "blocking" && e.Sequence < k.mergedAt &&
			!slices.ContainsFunc(said.Results, func(r overruledResult) bool { return r.sequence() == e.Sequence }) {
			k.r.unchecked("that the change blocked in event %d, commit %s of this task, is another change than the one that merged: the %s does not cover it, the instance compared the two, and the file can't show that they differ", e.Sequence, e.str("commit"), phrase(kind.name))
		}
	}
	k.passkeyUnchecked(kind)
}
