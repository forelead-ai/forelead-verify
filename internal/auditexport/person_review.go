package auditexport

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

const (
	ChangeFormatV3 = "forelead-change-bundle-v3"

	BasisPerson = "person-review"

	PersonReviewKind     = "review-override"
	PersonReviewDecision = "reviewed"
	PersonReviewMeaning  = "review-override:reviewed"

	ReportNotStored = "the report is not stored any more"
	ReportTooLarge  = "the report is too large for a bundle"
	ReportWithheld  = "the report holds something the instance does not put in a bundle, so it was left out"

	maxPersonReason = 1000
)

type ReviewReport struct {
	Text    string `json:"text,omitempty"`
	Missing string `json:"missing,omitempty"`
}

type reviewRecord struct {
	Kind     string `json:"kind"`
	Decision string `json:"decision"`
	Subject  string `json:"subject"`
	Task     struct {
		ID      string `json:"id"`
		Hash    string `json:"hash"`
		Version int    `json:"version"`
	} `json:"task"`
	WorkspaceID  string   `json:"workspaceId"`
	Repository   string   `json:"repository"`
	PRNumber     string   `json:"prNumber"`
	Base         string   `json:"base"`
	Commit       string   `json:"commit"`
	Fingerprint  string   `json:"fingerprint"`
	ProposedBy   string   `json:"proposedBy"`
	GitHubUserID string   `json:"githubUserId"`
	DerivedFrom  []string `json:"derivedFrom"`
}

type personReview struct {
	reviewRecord
	Verdict, VerdictSequence, VerdictHash, ReviewID, Report, Reason string
}

type recordKind struct{ basis, format, decision, meaning, name, counts, claim string }

var (
	ownReview = recordKind{BasisPerson, ChangeFormatV3, PersonReviewDecision, PersonReviewMeaning, "person's review", "own review", "a person reviewed this commit"}
	overruled = recordKind{BasisOverrule, ChangeFormatV4, OverruleDecision, OverruleMeaning, "overrule", "overrule", "a person overruled this review"}
)

func readReviewRecord(content string, kind recordKind, said any, record *reviewRecord) error {
	if err := exactKeys([]byte(content), nil, true); err != nil {
		return err
	}
	var head struct{ Kind, Decision string }
	if json.Unmarshal([]byte(content), &head) != nil || head.Kind != PersonReviewKind {
		return errors.New("it is not a person's review of a change")
	}
	if head.Decision != kind.decision {
		return fmt.Errorf("it holds the decision %q, which this checker does not know, so it can't say what the merge rested on; a newer checker is needed", Clip(head.Decision))
	}
	d := json.NewDecoder(strings.NewReader(content))
	d.DisallowUnknownFields()
	if d.Decode(said) != nil || record.Subject != "task" || !accountID(record.GitHubUserID) || plainID(record.ProposedBy) == "" {
		return fmt.Errorf("it does not have the fields of %s of a task", map[bool]string{true: "a person's review", false: "an overrule"}[kind == ownReview])
	}
	if o, ok := said.(*overruleRecord); ok && !(o.valid() && asWritten(content, o)) {
		return errors.New("it is not an overrule in the form an instance writes")
	}
	return nil
}

func (k *changeCheck) readRecord(kind recordKind, said any, record *reviewRecord) error {
	b := k.c.ReviewBasis
	if b == nil || b.Kind != kind.basis {
		return errors.New("the bundle names no person's review")
	}
	rec, ok := k.record(b.RecordID, 1)
	if !ok {
		return errors.New("the file does not hold it with the content its hash names")
	}
	return readReviewRecord(rec.Canonical, kind, said, record)
}

func (k *changeCheck) person(merge event, report *ReviewReport) {
	b := k.c.ReviewBasis
	if b == nil || b.Kind != BasisPerson || report == nil {
		k.r.fail("review basis: a %s bundle names the person's review its merge was decided on and the report it stood in for, and this one does not", ChangeFormatV3)
		return
	}
	var said personReview
	users, accounts, ok := k.signedRecord(merge, ownReview, &said, &said.reviewRecord)
	if !ok {
		return
	}
	result, ok := k.resultOf(said)
	if !ok {
		return
	}
	sig, at, ok := k.recordSignature(said.reviewRecord, ownReview)
	if !ok || !k.personResults(result, at) || !k.personReport(said, *report, result) {
		return
	}
	k.r.proved("review verdict: from a person, not from Forelead: %s signed that they reviewed the pull request's final commit (signature %s on record %s), and merge event %d names that record as what the merge rested on; Forelead's review of that commit stored \"could not verify\" (event %d), and its report says no reviewer answered. Reason: %s",
		k.signerName(sig), sig.SignatureID, b.RecordID, merge.Sequence, result.Sequence, quotedReason(said.Reason))
	k.compared(ownReview, users, accounts)
}

func quotedReason(said string) phrase {
	reason := []rune(said)
	if len(reason) > maxPersonReason {
		reason = append(reason[:maxPersonReason:maxPersonReason], []rune("…(cut)")...)
	}
	return phrase(strings.ReplaceAll(strconv.Quote(string(reason)), "  ", ` \x20`))
}

func (k *changeCheck) compared(kind recordKind, users, accounts map[string]bool) {
	if len(users)+len(accounts) > 0 {
		k.r.proved("the %s: its signer is none of the people this check could compare (%d who signed an answer or an approval behind the change, %d GitHub accounts that wrote, committed or pushed its earlier commits)", phrase(kind.name), len(users), len(accounts))
	}
}

func (k *changeCheck) signedRecord(merge event, kind recordKind, record any, said *reviewRecord) (users, accounts map[string]bool, ok bool) {
	c, b := k.c, k.c.ReviewBasis
	switch {
	case !k.names(merge, *b) || b.StatementSequence != 0 || b.CoordinatorCommentID != 0 || b.TakeoverBy != "":
		k.r.fail("review basis: the bundle says the merge was decided on %q, and merge event %d does not say that", b.Event(), c.Merged.EventSequence)
		return nil, nil, false
	case b.CheckpointRequestHash != c.Checked.CheckpointRequestHash || b.Source != "" && b.Source != OffrunnerSource || (b.Source == "") != (b.CheckpointRequestHash == ""):
		k.r.fail("review basis: it is not about the review of the checked version")
		return nil, nil, false
	}
	signatures := map[string]bool{}
	for _, s := range k.sigs {
		k.twice, signatures[s.SignatureID] = k.twice || signatures[s.SignatureID], true
	}
	if k.twice {
		k.r.not("review verdict: the file holds an event, a record or a signature twice, so it does not show which one the merge rested on")
		return nil, nil, false
	}
	for _, e := range k.ordered {
		if e.sound && k.attempt(e, c.Merged.Commit) && !k.names(e, *b) {
			k.r.not("review verdict: merge event %d names record %s as what the merge rested on, and merge event %d of the same commit does not, so the file does not show what the merge rested on", merge.Sequence, b.RecordID, e.Sequence)
			return nil, nil, false
		}
	}
	if err := k.readRecord(kind, record, said); err != nil {
		k.r.fail("review verdict: the merge rests on record %s: %v", b.RecordID, phrase(err.Error()))
		return nil, nil, false
	}
	if what, record, change := said.differs(k.reviewed()); what != "" {
		k.r.fail("review verdict: record %s, the %s the merge rests on, is about %s %s, and this change is about %s", b.RecordID, phrase(kind.name), phrase(what), record, change)
		return nil, nil, false
	}
	if board, answer := k.leftOut(); board != "" {
		k.r.fail("review verdict: decision board %s in the file is about this task, and the bundle's list of boards leaves it out, so the signer of record %s can't be compared with everyone who answered", board, b.RecordID)
		return nil, nil, false
	} else if answer != "" {
		k.r.fail("review verdict: record %s in the file is an answer to a decision board, and the bundle does not list it under a board it holds, so the signer of record %s can't be compared with everyone who answered", answer, b.RecordID)
		return nil, nil, false
	}
	users, accounts, readable := k.workedOn()
	if !readable {
		k.r.fail("review verdict: the list of people who worked on the change, in a task version of this file, cannot be read, so the signer of record %s can't be compared with them", b.RecordID)
		return nil, nil, false
	}
	if users[plainID(said.ProposedBy)] || accounts[said.GitHubUserID] {
		k.r.fail("review verdict: the person who signed record %s is among the people this file names as having worked on the change, so their %s can't count for it", b.RecordID, phrase(kind.counts))
		return nil, nil, false
	}
	return users, accounts, true
}

type ReviewedChange struct {
	WorkspaceID, Repository, TaskID, Source string
	PRNumber                                int
	Checked                                 CheckedVersion
	Linked                                  []string
}

func (k *changeCheck) reviewed() ReviewedChange {
	c := ReviewedChange{WorkspaceID: k.workspace, Repository: k.c.Repository, PRNumber: k.c.PRNumber, TaskID: k.c.TaskID, Source: k.c.ReviewBasis.Source, Checked: k.c.Checked}
	for _, v := range k.chain[1:] {
		c.Linked = append(c.Linked, v.Commit)
	}
	return c
}

func (r reviewRecord) differs(c ReviewedChange) (what, record, change string) {
	for _, f := range [][3]string{
		{"workspace", r.WorkspaceID, strings.ToLower(c.WorkspaceID)},
		{"repository", strings.ToLower(r.Repository), strings.ToLower(c.Repository)},
		{"pull request", r.PRNumber, strconv.Itoa(c.PRNumber)},
		{"task", r.Task.ID, c.TaskID},
		{"task version", strconv.Itoa(r.Task.Version), strconv.Itoa(c.Checked.Version)},
		{"task content hash", r.Task.Hash, c.Checked.TaskHash},
		{"commit", r.Commit, c.Checked.Commit},
	} {
		if f[1] != f[2] {
			return f[0], f[1], f[2]
		}
	}
	return "", "", ""
}

func (k *changeCheck) resultOf(said personReview) (event, bool) {
	c, b := k.c, k.c.ReviewBasis
	seq, _ := strconv.ParseUint(said.VerdictSequence, 10, 64)
	result, ok := k.events[seq]
	switch {
	case !ok || result.Kind != ReviewVerdictKind || result.Hash != said.VerdictHash || result.str("taskId") != c.TaskID || result.str("commit") != c.Checked.Commit ||
		result.num("version") != c.Checked.Version || result.str("taskHash") != c.Checked.TaskHash ||
		b.Source == OffrunnerSource && (result.str("source") != OffrunnerSource || result.str("checkpointRequestHash") != b.CheckpointRequestHash):
		k.r.fail("review verdict: record %s stands in for the result in event %s, and the file does not hold that result for the pull request's final commit", b.RecordID, said.VerdictSequence)
	case !result.sound:
		k.changed("review verdict", seq)
	case result.str("verdict") != "could not verify" || said.Verdict != "could not verify":
		k.r.fail("review verdict: event %d says %q, and a person's review can stand in only for \"could not verify\"", seq, result.str("verdict"))
	case !isHash(said.Report) || result.str("reportHash") != said.Report:
		k.r.fail("review verdict: record %s and event %d do not name the same report", b.RecordID, seq)
	case said.ReviewID != result.str("reviewId"):
		k.r.fail("review verdict: record %s and event %d do not name the same review", b.RecordID, seq)
	case !blank(result.p["calls"]):
		k.r.fail("review verdict: event %d lists answers of a reviewer, so a person's review can't stand in for it", seq)
	default:
		return result, true
	}
	return event{}, false
}

func (k *changeCheck) leftOut() (board, answer string) {
	boards := k.c.Boards
	if k.c.StartedFrom != nil {
		boards = append(slices.Clone(boards), *k.c.StartedFrom)
	}
	for _, rec := range k.sound {
		var said struct {
			Kind, TaskID, BoardRecordID, BoardHash string

			BoardVersion int
		}
		_ = json.Unmarshal([]byte(rec.Canonical), &said)
		lists := func(b ChangeBoard) bool {
			return b.RecordID == rec.RecordID || b.RecordID == said.BoardRecordID && slices.Contains(b.Answers, rec.RecordID)
		}
		if slices.ContainsFunc(boards, lists) {
			continue
		}
		if said.Kind == "decision-board" && said.TaskID == k.c.TaskID {
			return rec.RecordID, ""
		}
		if said.Kind != "decision-answer" {
			continue
		}
		var asked struct{ TaskID string }
		if from, ok := k.record(said.BoardRecordID, said.BoardVersion); !ok || from.ContentHash != said.BoardHash || json.Unmarshal([]byte(from.Canonical), &asked) != nil || asked.TaskID == k.c.TaskID {
			answer = rec.RecordID
		}
	}
	return "", answer
}

func (k *changeCheck) recordSignature(said reviewRecord, kind recordKind) (Signature, uint64, bool) {
	id := k.c.ReviewBasis.RecordID
	i := slices.IndexFunc(k.sigs, func(s Signature) bool {
		return s.RecordID == id && s.Version == 1 && s.Meaning == kind.meaning && plainID(s.SignerID) == plainID(said.ProposedBy)
	})
	if i < 0 {
		k.r.fail("review verdict: record %s has no %q signature by the person who wrote it", id, kind.meaning)
		return Signature{}, 0, false
	}
	sig := k.sigs[i]
	if !k.verified[sig.SignatureID] {
		k.r.not("review verdict: signature %s on record %s has no verified passkey proof in the file, so that %s rests on the instance alone", sig.SignatureID, id, phrase(kind.claim))
		return sig, 0, false
	}
	if signer, ok := k.listed(sig); ok && k.dated() && plainID(signer.UserID) != plainID(said.ProposedBy) {
		k.r.fail("review verdict: signature %s on record %s was made with a passkey the signer list gives to another account than the one the record names", sig.SignatureID, id)
		return sig, 0, false
	}
	at, made := k.signedAt(sig)
	if signer, ok := k.listed(sig); ok && k.dated() {
		enrolled, _ := eventTime(signer.EnrolledAt)
		revoked, _ := eventTime(signer.RevokedAt)
		if made.Before(enrolled) || signer.RevokedAt != "" && !made.Before(revoked) {
			k.r.fail("review verdict: signature %s on record %s was made at %s, when the signer list says its passkey was not in force", sig.SignatureID, id, stamp(made))
			return sig, 0, false
		}
	}
	if at == 0 || at >= k.mergedAt {
		k.r.fail("review verdict: signature %s on record %s was not stored before %s, so the merge cannot have rested on it", sig.SignatureID, id, k.moment())
		return sig, 0, false
	}
	return sig, at, true
}

func (k *changeCheck) personResults(result event, signedAt uint64) bool {
	if result.Sequence > signedAt {
		k.r.fail("review verdict: record %s stands in for the result in event %d, which was stored after the person signed (event %d)", k.c.ReviewBasis.RecordID, result.Sequence, signedAt)
		return false
	}
	v, amount := k.c.ReviewVerdict, ""
	var listed []uint64
	var newer *event
	for _, e := range k.storedVerdicts() {
		if e.str("commit") != k.c.Checked.Commit {
			continue
		}
		if !e.sound {
			k.changed("review verdict", e.Sequence)
			return false
		}
		listed, amount = append(listed, e.Sequence), stronger(amount, e.str("verdict"))
		switch {
		case e.Sequence > signedAt:
			newer = &e
		case e.Sequence > result.Sequence || e.str("verdict") != "could not verify":
			k.r.fail("review verdict: event %d, stored before the person signed (event %d), says %q for this commit, and record %s stands in for event %d", e.Sequence, signedAt, e.str("verdict"), k.c.ReviewBasis.RecordID, result.Sequence)
			return false
		}
	}
	if !v.Stored || v.Statement != "" || !slices.Equal(v.Events, listed) || v.Verdict != amount || !slices.Contains(listed, v.EventSequence) || k.events[v.EventSequence].str("verdict") != amount {
		k.r.fail("review verdict: the bundle's verdict line does not show the results stored for this commit before %s", k.moment())
		return false
	}
	if newer != nil {
		k.r.not("review verdict: Forelead's review stored a newer result, %q (event %d), after the person signed (event %d) and before %s; the person's review does not stand in for that one", newer.str("verdict"), newer.Sequence, signedAt, k.moment())
		return false
	}
	return true
}

func (k *changeCheck) personReport(said personReview, report ReviewReport, result event) bool {
	id := k.c.ReviewBasis.RecordID
	if report.Missing != "" {
		if report.Text != "" || !slices.Contains([]string{ReportNotStored, ReportTooLarge, ReportWithheld}, report.Missing) {
			k.r.fail("review verdict: the bundle's reason for leaving out the report behind record %s is not one an instance writes", id)
			return false
		}
		k.r.not("review verdict: a person signed that they reviewed the pull request's final commit (record %s), and the file can't show that Forelead's own review got no answer: %s", id, phrase(report.Missing))
		return false
	}
	if sum := sha256.Sum256([]byte(report.Text)); hex.EncodeToString(sum[:]) != said.Report {
		k.r.fail("review verdict: the report in the file is not the one record %s and the stored result name", id)
		return false
	}
	var failed struct {
		Status, Calls, CallsOmitted, Head, ReviewID string

		NoAnswer     bool
		OutputTokens float64
		Result       any

		BlockingFindings, OpenPoints any
	}
	if json.Unmarshal([]byte(report.Text), &failed) != nil || failed.Status != "review incomplete" || !failed.NoAnswer || failed.Calls+failed.CallsOmitted != "" || failed.OutputTokens != 0 || !blank(failed.Result) || !blank(failed.BlockingFindings) || !blank(failed.OpenPoints) {
		k.r.fail("review verdict: the report behind record %s does not say that no reviewer answered, so a person's review can't stand in for it", id)
		return false
	}
	if failed.ReviewID != "" && failed.ReviewID != said.ReviewID {
		k.r.fail("review verdict: record %s and the report behind it do not name the same review", id)
		return false
	}
	if failed.Head != "" && failed.Head != k.c.Checked.Commit && failed.Head != result.str("gatedCommit") {
		k.r.fail("review verdict: the report behind record %s is about commit %s, which is neither the pull request's final commit nor the one event %d says was reviewed for it", id, failed.Head, result.Sequence)
		return false
	}
	return true
}

func (k *changeCheck) workedOn() (users, accounts map[string]bool, readable bool) {
	users, accounts, readable = map[string]bool{}, map[string]bool{}, true
	own := map[string]string{}
	for _, s := range k.sigs {
		if b := k.c.ReviewBasis; b != nil && s.RecordID == b.RecordID {
			own[strings.ToLower(s.Assertion.CredentialID)], own[strings.ToLower(s.Assertion.PublicKey)] = plainID(s.SignerID), plainID(s.SignerID)
		}
	}
	var behind []Record
	counted := map[string]bool{}
	for _, rec := range k.sound {
		if rec.RecordID != k.c.TaskID {
			continue
		}
		behind = append(behind, rec)
		var task struct {
			Refresh struct {
				Contributions struct {
					Commits []struct{ AuthorID, CommitterID string }
					Pushes  []struct{ PusherID string }
				}
			}
			Contract struct {
				Intake struct {
					Board struct{ SignerID string }
				}
			}
			ScopeGrants []struct{ SignerID string }
		}
		readable = readable && json.Unmarshal([]byte(rec.Canonical), &task) == nil
		var ids []string
		for _, commit := range task.Refresh.Contributions.Commits {
			ids = append(ids, commit.AuthorID, commit.CommitterID)
		}
		for _, push := range task.Refresh.Contributions.Pushes {
			ids = append(ids, push.PusherID)
		}
		for _, id := range ids {
			accounts[id], readable = true, readable && accountID(id)
		}
		users[plainID(task.Contract.Intake.Board.SignerID)] = true
		for _, grant := range task.ScopeGrants {
			users[plainID(grant.SignerID)] = true
		}
	}
	for n := 0; n < len(behind) && n < maxSourceVersions; n++ {
		list, _, _ := Sources([]byte(behind[n].Canonical))
		for _, s := range list {
			key := fmt.Sprintf("%s/%d", s.ID, s.Version)
			if rec, ok := k.records[key]; ok && !counted[key] && !strings.HasPrefix(s.Role, "origin:") {
				counted[key] = true
				behind = append(behind, rec)
			}
		}
	}
	boards := k.c.Boards
	if k.c.StartedFrom != nil {
		boards = append(slices.Clone(boards), *k.c.StartedFrom)
	}
	for _, s := range k.sigs {
		answer := s.Meaning == "decision:answered" && slices.ContainsFunc(boards, func(b ChangeBoard) bool { return slices.Contains(b.Answers, s.RecordID) })
		if !answer && (!slices.Contains([]string{"plan:approved", "tasks:approved", "decision:answered"}, s.Meaning) || !counted[fmt.Sprintf("%s/%d", s.RecordID, s.Version)]) {
			continue
		}
		if at, _ := k.signedAt(s); at < k.mergedAt {
			users[plainID(s.SignerID)], users[own[strings.ToLower(s.Assertion.CredentialID)]], users[own[strings.ToLower(s.Assertion.PublicKey)]] = true, true, true
			if signer, ok := k.listed(s); ok {
				users[plainID(signer.UserID)] = true
			}
		}
	}
	delete(users, "")
	return users, accounts, readable
}

func (k *changeCheck) personUnchecked() {
	var said personReview
	if k.readRecord(ownReview, &said, &said.reviewRecord) != nil || k.mergedAt == 0 {
		return
	}
	k.signerUnchecked(ownReview, said.reviewRecord)
	held := phrase("the file holds the one report the person's review stood in for")
	if k.report == nil || k.report.Text == "" {
		held = "the file does not hold the report the person's review stood in for, nor any other"
	}
	k.r.unchecked("that no other review of this commit got an answer: %s", held)
	k.passkeyUnchecked(ownReview)
}

func (k *changeCheck) signerUnchecked(kind recordKind, said reviewRecord) {
	k.r.unchecked("that the person who signed the %s was a workspace administrator at that time, and that GitHub account %s, which the record names, is theirs: the instance checks both before it takes the signature, and the bundle cannot show it", phrase(strings.TrimPrefix(kind.name, "person's ")), said.GitHubUserID)
	k.r.unchecked("that base branch %q and the fingerprint of the change, which the record names, are those of the change that merged: no check here compares them, not even with the risk class statement, which can name both", said.Base)
	named := phrase("the file holds no signature and no GitHub account number of anyone who did, so nobody was compared with the signer")
	if users, accounts, _ := k.workedOn(); len(users)+len(accounts) > 0 {
		named = phrasef("the file gives only %d Forelead users and %d GitHub account numbers to compare the signer with", len(users), len(accounts))
	}
	k.r.unchecked("that the list of people who worked on the change is complete: %s; the card in this file can also name, by login, who wrote or last edited it and who commented on it, and nobody was compared with them, because the record gives the signer's GitHub account as a number; who opened the pull request is not in the file", named)
}

func (k *changeCheck) passkeyUnchecked(kind recordKind) {
	if !k.dated() {
		k.r.unchecked("that the passkey on the %s belongs to the account the record names: that needs a %s list, which names each passkey's account", phrase(kind.name), SignersFormatV3)
	}
}

func (k *changeCheck) dated() bool { return k.o.Dated && !k.o.foreign }

func (k *changeCheck) listed(s Signature) (Signer, bool) {
	i := slices.IndexFunc(k.o.Signers, func(x Signer) bool { return x.CredentialID == strings.ToLower(s.Assertion.CredentialID) })
	if i < 0 {
		return Signer{}, false
	}
	return k.o.Signers[i], true
}

func (k *changeCheck) signerName(s Signature) phrase {
	if signer, ok := k.listed(s); ok {
		return phrasef("%s", signer.Name)
	}
	return phrasef("someone the file calls %q", Clip(s.PrintedName))
}

func accountID(id string) bool {
	n, err := strconv.ParseInt(id, 10, 64)
	return err == nil && n > 0 && strconv.FormatInt(n, 10) == id
}

func blank(v any) bool {
	switch v := v.(type) {
	case map[string]any:
		for _, member := range v {
			if !blank(member) {
				return false
			}
		}
		return true
	case []any:
		return len(v) == 0
	}
	return v == nil || v == "" || v == false || v == float64(0)
}

func plainID(id string) string {
	return strings.ToLower(strings.NewReplacer("-", "", "{", "", "}", "").Replace(id))
}

func stronger(have, said string) string {
	for _, v := range []string{"blocking", "no blocking issues"} {
		if have == v || said == v {
			return v
		}
	}
	return "could not verify"
}
