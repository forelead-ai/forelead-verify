package auditexport

import (
	"cmp"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/forelead-ai/forelead-verify/internal/sigverify"
)

const (
	FormatV2 = "forelead-audit-export-v2-needs-forelead-verify-1.1-or-newer"

	ChangeFormatV5 = "forelead-change-bundle-v5-needs-forelead-verify-1.1-or-newer"

	signerRuleMeaning = "independent-signer:approved"
	signerRuleKind    = "independent-signer"
)

func FormatFor(b Bundle) string {
	if slices.ContainsFunc(b.Signatures, func(s Signature) bool { return s.Meaning == signerRuleMeaning }) || slices.ContainsFunc(b.Events, closing) || slices.ContainsFunc(b.Records, holdsSetting) || b.SettingAtStart != nil {
		return FormatV2
	}
	return Format
}

func holdsSetting(rec Record) bool {
	var c struct {
		Kind string `json:"kind"`
	}
	return strings.Contains(rec.Canonical, signerRuleKind) && json.Unmarshal([]byte(rec.Canonical), &c) == nil && c.Kind == signerRuleKind
}

func checkFormat(r *Report, name phrase, b Bundle) {
	if want := FormatFor(b); b.Format != want {
		r.fail("%s says it is a %s file, and what it holds makes it a %s file: its format or its contents were changed", name, b.Format, want)
	}
}

func closing(e Event) bool {
	var p struct {
		AfterMerge any `json:"afterMerge"`
	}
	return e.Kind == "record.signed" && json.Unmarshal([]byte(e.Payload), &p) == nil && p.AfterMerge != nil
}

func closesTask(s Signature) (closes, approves bool) {
	var t struct {
		Records []struct {
			RecordID    string `json:"recordId"`
			Version     int    `json:"version"`
			ContentHash string `json:"contentHash"`
			AfterMerge  bool   `json:"afterMerge"`
		} `json:"records"`
	}
	raw, _ := hex.DecodeString(s.Assertion.ChallengeTarget)
	if json.Unmarshal(raw, &t) != nil {
		return false, false
	}
	for _, r := range t.Records {
		if r.RecordID == s.RecordID && r.Version == s.Version && r.ContentHash == s.ContentHash {
			closes, approves = closes || r.AfterMerge, approves || !r.AfterMerge
		}
	}
	return closes, approves
}

func checkPayloads(r *Report, events []Event) (readable bool) {
	readable = true
	names := map[string]bool{}
	for _, name := range strings.Fields("afterMerge signatureId recordId userId credentialId publicKeySha256 admin taskId commit result from to signerRule signerRuleRecord signerRuleVersion checkedCommit checkedSigner requesterUnknown entries") {
		names[name] = true
	}
	for _, e := range events {
		if !slices.ContainsFunc([]string{"record.", "task.created", "task.transitioned", "task.merge", "local_user.", PasskeyRegisteredKind, PasskeyBackfilledKind}, func(kind string) bool { return strings.HasPrefix(e.Kind, kind) }) {
			continue
		}
		var row struct {
			mergeRow
			SignatureID  string `json:"signatureId"`
			RecordID     string `json:"recordId"`
			UserID       string `json:"userId"`
			CredentialID string `json:"credentialId"`
			Key          string `json:"publicKeySha256"`
			Admin        *bool  `json:"admin"`
		}
		if json.Unmarshal([]byte(e.Payload), &row) != nil || exactKeys([]byte(e.Payload), nil, true) != nil || otherCase([]byte(e.Payload), names) {
			r.fail("event %d (%s) is not written the way Forelead writes it, so this file can't show who may sign a merge", e.Sequence, Clip(e.Kind))
			readable = false
		}
	}
	return readable
}

func otherCase(raw []byte, names map[string]bool) bool {
	var fields map[string]json.RawMessage
	var list struct {
		Entries []map[string]json.RawMessage `json:"entries"`
	}
	_, _ = json.Unmarshal(raw, &fields), json.Unmarshal(raw, &list)
	for _, given := range append(list.Entries, fields) {
		for key := range given {
			for name := range names {
				if key != name && strings.EqualFold(key, name) {
					return true
				}
			}
		}
	}
	return false
}

func closingWords(finding any) phrase {
	const what = "to close the task after its pull request was merged by hand. That is no approval of the merge. Forelead recorded "
	switch finding {
	case "worked_on_change":
		return what + "that the signer worked on the change"
	case "no_sign_of_work":
		return what + "that it found no sign that the signer worked on the change"
	case "unknown":
		return what + "that it could not tell whether the signer worked on the change"
	}
	return phrasef(what+"%q about the signer", Clip(fmt.Sprint(finding)))
}

type setting struct {
	record   string
	version  int
	sequence uint64
	on, ok   bool
	by       Signature
}

func (s setting) named() phrase {
	if s.record == "" {
		return "no setting"
	}
	return phrasef("%s version %d, signed in event %d", s.record, s.version, s.sequence)
}

type mergeRow struct {
	sequence, began, unmerged uint64
	signer                    string
	proven, owned             bool

	TaskID            string     `json:"taskId"`
	Commit            string     `json:"commit"`
	Result            string     `json:"result"`
	From              string     `json:"from"`
	To                string     `json:"to"`
	SignerRule        string     `json:"signerRule"`
	SignerRuleRecord  string     `json:"signerRuleRecord"`
	SignerRuleVersion string     `json:"signerRuleVersion"`
	CheckedCommit     string     `json:"checkedCommit"`
	CheckedSigner     string     `json:"checkedSigner"`
	RequesterUnknown  bool       `json:"requesterUnknown"`
	Entries           []mergeRow `json:"entries"`
}

func checkSignerRule(r *Report, b Bundle, verified map[string]bool, parts []part, o Options) {
	unbroken := map[uint64]uint64{}
	for i, e := range b.Events {
		unbroken[e.Sequence] = cmp.Or(unbroken[e.Sequence-1], e.Sequence)
		if i == 1 && b.SettingAtStart != nil {
			unbroken[e.Sequence] = b.Events[0].Sequence
		}
	}
	settings := signedSettings(r, b, verified, unbroken)
	if b.SettingAtStart != nil || b.Contiguous && len(b.Events) > 0 && b.Events[0].Sequence > 1 {
		checkNamed(r, b, settings)
	}
	checkStarts(r, b, parts, settings)
	merges, checks := mergesOf(b)
	if len(settings) == 0 && !slices.ContainsFunc(b.Events, closing) && !slices.ContainsFunc(checks, func(c mergeRow) bool { return c.SignerRuleRecord != "" }) {
		return
	}
	if !checkPayloads(r, b.Events) {
		return
	}
	of, signed := map[change][]mergeRow{}, approvals(b, verified, ownersOf(b, o, unbroken))
	for _, c := range checks {
		of[change{c.TaskID, ""}] = append(of[change{c.TaskID, ""}], c)
		if c.Commit != "" {
			of[change{c.TaskID, c.Commit}] = append(of[change{c.TaskID, c.Commit}], c)
		}
	}
	for _, m := range merges {
		from := unbroken[m.sequence]
		if b.SettingAtStart != nil && from == b.Events[0].Sequence {
			from = b.Events[1].Sequence
		}
		checkMergeSigner(r, unbroken, settings, of[change{m.TaskID, m.Commit}], signed[m.TaskID], m, from <= max(m.began, 1), from <= max(m.unmerged, 1))
	}
	r.unchecked("who may sign a merge: what the lines on the setting say about a signer is what Forelead recorded. The file cannot show whether a signer really worked on the change, what GitHub said at the time, who asked for the work, or, where no line says so, whether whoever signed the setting was an administrator then. An approval of an older version of a task counts for the person who was checked, because Forelead can carry it over to a newer one. A merge by the merge queue or by hand is recorded when Forelead notices it, and the setting may have changed since the merge. A pull request without a card that somebody merged by hand leaves no event, so it is not listed. A setting left out together with every event that names it shows only when the trail starts at event 1 and ends at a head you kept")
}

func signedSettings(r *Report, b Bundle, verified map[string]bool, unbroken map[uint64]uint64) []setting {
	signed, content := map[string]uint64{}, map[string]string{}
	for _, e := range b.Events {
		var p struct {
			SignatureID string `json:"signatureId"`
		}
		if e.Kind == "record.signed" && json.Unmarshal([]byte(e.Payload), &p) == nil {
			signed[p.SignatureID] = e.Sequence
		}
	}
	for _, rec := range b.Records {
		content[fmt.Sprintf("%s/%d", rec.RecordID, rec.Version)] = rec.Canonical
	}
	var list []setting
	for _, s := range b.Signatures {
		if (s.Meaning == signerRuleMeaning || holdsSetting(Record{Canonical: content[fmt.Sprintf("%s/%d", s.RecordID, s.Version)]})) && signed[s.SignatureID] != 0 {
			list = append(list, setting{record: s.RecordID, version: s.Version, sequence: signed[s.SignatureID], ok: verified[s.SignatureID] && s.Meaning == signerRuleMeaning, by: s})
		}
	}
	slices.SortFunc(list, func(x, y setting) int { return cmp.Compare(x.sequence, y.sequence) })
	roles := rolesOf(b)
	newest := 0
	for i := range list {
		s := &list[i]
		var c struct {
			Kind        string `json:"kind"`
			Rule        string `json:"rule"`
			WorkspaceID string `json:"workspaceId"`
			ProposedBy  string `json:"proposedBy"`
			DerivedFrom []any  `json:"derivedFrom"`
		}
		text := content[fmt.Sprintf("%s/%d", s.record, s.version)]
		d := json.NewDecoder(strings.NewReader(text))
		d.DisallowUnknownFields()
		err := d.Decode(&c)
		_, end := d.Token()
		why := phrase("")
		switch {
		case err != nil || end != io.EOF || exactKeys([]byte(text), nil, true) != nil || c.Kind != signerRuleKind || c.Rule != "on" && c.Rule != "off" || c.ProposedBy == "":
			why = "its content is not a setting this checker can read"
		case c.WorkspaceID != strings.ToLower(b.WorkspaceID):
			why = phrasef("it is a setting of workspace %s, not of this one", c.WorkspaceID)
		case s.record != list[0].record:
			why = phrasef("a workspace has one record for this setting, and it is %s", list[0].record)
		case s.version < newest:
			why = phrasef("version %d was signed before it, so an older setting is passed off as the current one", newest)
		}
		if why != "" {
			s.ok = false
			r.fail("setting on who may sign a merge (%s): %s", s.named(), why)
			continue
		}
		newest, s.on = s.version, c.Rule == "on"
		if !s.ok {
			continue
		}
		r.proved("setting on who may sign a merge (%s): turned %s", s.named(), c.Rule)
		at, admin, known := roles.when(unbroken, s.by.Assertion, s.sequence)
		switch known = known && unbroken != nil && whole(unbroken, at, s.sequence); {
		case known && admin:
			r.proved("setting on who may sign a merge (%s): by the audit trail, whoever signed it was an administrator then (event %d)", s.named(), at)
		case known:
			r.fail("setting on who may sign a merge (%s): by the audit trail, whoever signed it was no administrator then (event %d), and only an administrator may sign it", s.named(), at)
		}
	}
	return list
}

type enrolled struct {
	user, key string
	sequence  uint64
}

type roles struct {
	first   map[string]enrolled
	changes map[string][]roleChange
}

type roleChange struct {
	sequence uint64
	admin    bool
}

func rolesOf(b Bundle) roles {
	x := roles{first: map[string]enrolled{}, changes: map[string][]roleChange{}}
	for _, e := range b.Events {
		var p struct {
			UserID       string `json:"userId"`
			CredentialID string `json:"credentialId"`
			Key          string `json:"publicKeySha256"`
			Admin        *bool  `json:"admin"`
			To           string `json:"to"`
		}
		if json.Unmarshal([]byte(e.Payload), &p) != nil || p.UserID == "" {
			continue
		}
		switch e.Kind {
		case PasskeyRegisteredKind, PasskeyBackfilledKind:
			by := x.first[p.CredentialID]
			if by.sequence == 0 {
				by.user, by.sequence = p.UserID, e.Sequence
			}
			by.key = cmp.Or(by.key, p.Key)
			x.first[p.CredentialID] = by
			continue
		case "local_user.role_changed":
			p.Admin = new(p.To == "administrator")
		case "local_user.provisioned", "local_user.invited", "local_user.admin_set":
		default:
			continue
		}
		if p.Admin != nil {
			x.changes[p.UserID] = append(x.changes[p.UserID], roleChange{e.Sequence, *p.Admin})
		}
	}
	return x
}

func (x roles) owner(unbroken map[uint64]uint64, a sigverify.Assertion, sequence uint64) string {
	by := x.first[a.CredentialID]
	key, err := hex.DecodeString(a.PublicKey)
	if by.sequence == 0 || by.sequence >= sequence || unbroken == nil || !whole(unbroken, by.sequence, sequence) || by.key != "" && (err != nil || by.key != Fingerprint(key)) {
		return ""
	}
	return by.user
}

func (x roles) when(unbroken map[uint64]uint64, a sigverify.Assertion, sequence uint64) (at uint64, admin, known bool) {
	for _, c := range x.changes[x.owner(unbroken, a, sequence)] {
		if c.sequence < sequence {
			at, admin, known = c.sequence, c.admin, true
		}
	}
	return at, admin, known
}

type change struct{ task, commit string }

func whole(unbroken map[uint64]uint64, after, upTo uint64) bool {
	return unbroken == nil || unbroken[upTo] != 0 && unbroken[upTo] <= after+1
}

type ownerOf func(a sigverify.Assertion, sequence uint64) string

func ownersOf(b Bundle, o Options, unbroken map[uint64]uint64) ownerOf {
	trail, listed := rolesOf(b), map[string]string{}
	for _, s := range o.Signers {
		if !o.foreign {
			listed[s.CredentialID] = s.UserID
		}
	}
	return func(a sigverify.Assertion, sequence uint64) string {
		return cmp.Or(listed[a.CredentialID], trail.owner(unbroken, a, sequence))
	}
}

func approvals(b Bundle, verified map[string]bool, owner ownerOf) map[string][]mergeRow {
	rows, of := map[string]mergeRow{}, map[string][]mergeRow{}
	for _, e := range b.Events {
		var row struct {
			mergeRow
			SignatureID string `json:"signatureId"`
		}
		if e.Kind == "record.signed" && !closing(e) && json.Unmarshal([]byte(e.Payload), &row) == nil {
			row.sequence = e.Sequence
			rows[row.SignatureID] = row.mergeRow
		}
	}
	for _, s := range b.Signatures {
		if row, ok := rows[s.SignatureID]; ok && (s.Meaning == "merge:approved" || !verified[s.SignatureID]) {
			row.signer, row.proven = s.SignerID, verified[s.SignatureID] && s.Meaning == "merge:approved"
			if row.proven && owner != nil {
				if user := owner(s.Assertion, row.sequence); user != "" {
					row.signer, row.owned = user, true
				}
			}
			of[s.RecordID] = append(of[s.RecordID], row)
		}
	}
	return of
}

func mergesOf(b Bundle) (merges, checks []mergeRow) {
	seen, at := map[string]bool{}, map[change]int{}
	began, unmerged := map[string]uint64{}, map[string]uint64{}
	for _, e := range b.Events {
		if e.Kind == "task.created" || e.Kind == "record.created" {
			var p struct {
				TaskID   string `json:"taskId"`
				RecordID string `json:"recordId"`
			}
			_ = json.Unmarshal([]byte(e.Payload), &p)
			id := cmp.Or(p.TaskID, p.RecordID)
			began[id], unmerged[id] = cmp.Or(began[id], e.Sequence), e.Sequence
		}
		if e.Kind != "task.transitioned" && !strings.HasPrefix(e.Kind, "task.merge") {
			continue
		}
		var row mergeRow
		if json.Unmarshal([]byte(e.Payload), &row) != nil {
			continue
		}
		for _, c := range append(row.Entries, row) {
			if c.sequence = e.Sequence; c.SignerRule != "" {
				checks = append(checks, c)
			}
		}
		moved := e.Kind == "task.transitioned" && row.To == "merged"
		if e.Kind == "task.transitioned" && row.From == "published" && row.To == "in_review" {
			unmerged[row.TaskID] = e.Sequence
		}
		if !moved && (e.Kind != "task.merge.attempted" || row.Result != "merged" && row.Result != "queue_merged") {
			continue
		}
		row.began, row.unmerged = began[row.TaskID], unmerged[row.TaskID]
		if row.sequence = e.Sequence; moved {
			row.Commit = ""
		}
		none, unnamed := at[change{row.TaskID, ""}]
		if seen[row.TaskID] && row.Commit == "" {
			continue
		} else if unnamed {
			merges[none].Commit = row.Commit
			delete(at, change{row.TaskID, ""})
			at[change{row.TaskID, row.Commit}] = none
			continue
		} else if _, known := at[change{row.TaskID, row.Commit}]; known {
			continue
		}
		seen[row.TaskID], at[change{row.TaskID, row.Commit}] = true, len(merges)
		merges = append(merges, row)
	}
	return merges, checks
}

func newestCheck(checks []mergeRow, m mergeRow) (check mergeRow) {
	for _, c := range checks {
		if c.TaskID == m.TaskID && c.sequence <= m.sequence && (m.Commit == "" || c.Commit == m.Commit) {
			check = c
		}
	}
	return check
}

func checkMergeSigner(r *Report, unbroken map[uint64]uint64, settings []setting, checks, signed []mergeRow, m mergeRow, allApprovals, first bool) {
	label := phrasef("merge of %s at commit %s (event %d)", m.TaskID, m.Commit, m.sequence)
	if m.Commit == "" {
		label = phrasef("merge of %s (event %d), which Forelead did not record as its own", m.TaskID, m.sequence)
	}
	check, missing := newestCheck(checks, m), phrase("no such setting was signed before it")
	if unbroken == nil {
		missing = "this bundle holds no such setting signed before it"
	}
	if check.SignerRuleRecord != "" {
		held := slices.ContainsFunc(settings, func(s setting) bool {
			return s.sequence < check.sequence && s.record == check.SignerRuleRecord && strconv.Itoa(s.version) == check.SignerRuleVersion && (s.on == (check.SignerRule == "on") || !s.ok)
		})
		names := phrasef("event %d names %s version %s (%q) as the setting", check.sequence, check.SignerRuleRecord, check.SignerRuleVersion, check.SignerRule)
		switch {
		case !held && whole(unbroken, 0, check.sequence):
			r.fail("%s: %s, and %s", label, names, missing)
			return
		case !held:
			r.not("%s: %s, and events before it are not in this export, so the setting could not be checked", label, names)
			return
		case check.CheckedCommit != "" && check.CheckedCommit != check.Commit:
			r.fail("%s: event %d says the signer was checked on commit %s, which is not the commit it is about", label, check.sequence, check.CheckedCommit)
			return
		}
	}
	var in setting
	for _, s := range settings {
		if s.sequence < m.sequence {
			in = s
		}
	}
	const was = "the setting on who may sign a merge was %s when Forelead recorded the merge (%s)"
	under := func(c mergeRow) bool {
		return c.SignerRule == "on" && c.CheckedCommit != "" && c.SignerRuleRecord == in.record && c.SignerRuleVersion == strconv.Itoa(in.version)
	}
	given, held, shown, approved, claimed := 0, 0, mergeRow{}, false, false
	for _, s := range signed {
		if s.sequence >= m.sequence {
			continue
		}
		if s.signer != "" && s.signer == check.CheckedSigner {
			approved, claimed = approved || s.proven && (s.owned || unbroken == nil), true
		}
		if given++; under(s) && s.proven && (s.CheckedSigner == "" || s.CheckedSigner == s.signer) && (m.Commit == "" || s.CheckedCommit == m.Commit) {
			held, shown = held+1, s
		}
	}
	atMerge := under(check) && check.CheckedSigner != ""
	if atMerge {
		held, given, shown = 1, 1, check
	}
	on, asked := phrasef(was, "on", in.named()), phrase("")
	if shown.RequesterUnknown {
		asked = "; Forelead can't tell who asked for the work"
	}
	const earlier = "The file doesn't show that the change was still unmerged before that, so it isn't clear whether Forelead recorded the merge earlier, under another setting or without a check"
	switch {
	case !whole(unbroken, in.sequence, m.sequence):
		r.not("%s: events before it are not in this export, so the setting on who may sign a merge that was in force is not shown", label)
	case in.sequence == 0:
	case !in.ok:
		r.not("%s: the setting in force (%s) could not be verified, so whether the signer had to be checked is not shown", label, in.named())
	case !in.on && !first:
		r.unchecked("%s: %s. %s", label, phrasef(was, "off", in.named()), earlier)
	case !in.on:
		r.unchecked("%s: %s", label, phrasef(was, "off", in.named()))
	case held == 0 && under(check):
		r.not("%s: %s. Event %d shows a check of a signer on that commit, and doesn't say who was checked", label, on, check.sequence)
	case held == 0:
		r.not("%s: %s. No check of the signer under it is shown for this merge", label, on)
	case m.Commit == "":
		r.not("%s: %s. Event %d shows a check of a signer on commit %s. Which commit was merged is not in the file, so it isn't clear whether that check was for this merge", label, on, shown.sequence, shown.CheckedCommit)
	case atMerge && !approved && claimed:
		r.not("%s: %s. Event %d says the signer Forelead checked was %q, and this file doesn't prove that they approved it before: the passkey proof is missing, or neither the audit trail in this file nor the signer list says whose passkey it was. The signer list that Forelead exports does", label, on, check.sequence, Clip(check.CheckedSigner))
	case atMerge && !approved && allApprovals:
		r.fail("%s: event %d says the signer Forelead checked was %q, and this file holds no approval by them from before the merge", label, check.sequence, Clip(check.CheckedSigner))
	case atMerge && !approved:
		r.not("%s: %s. Event %d says the signer Forelead checked was %q, and this file holds neither an approval by them nor every event since the change began", label, on, check.sequence, Clip(check.CheckedSigner))
	case held < given:
		r.not("%s: %s. Event %d shows a check of the signer on that commit, and another signature shows none. It isn't clear which of them the merge rests on", label, on, shown.sequence)
	case !allApprovals && !atMerge:
		r.not("%s: %s. Event %d shows a check of the signer on that commit, but the file doesn't hold every event since the change began, so which approval the merge rests on isn't clear from this file", label, on, shown.sequence)
	case !first:
		r.not("%s: %s. Event %d shows a check of the signer on that commit. %s", label, on, shown.sequence, earlier)
	default:
		r.proved("%s: %s, and event %d records that Forelead checked the signer on that commit%s", label, on, shown.sequence, asked)
	}
}

func startOf(s *SettingAtStart) setting {
	if s == nil {
		return setting{}
	}
	return setting{record: s.Record.RecordID, version: s.Record.Version, sequence: s.Event.Sequence}
}

func withStart(r *Report, b Bundle) Bundle {
	s := b.SettingAtStart
	if s == nil {
		return b
	}
	if hash, err := HashEvent(b.WorkspaceID, s.Event); err != nil || hash != s.Event.Hash || s.Event.Kind != "record.signed" || len(b.Events) == 0 || s.Event.Sequence >= b.Events[0].Sequence || !holdsSetting(s.Record) {
		r.fail("the setting given for the start of this export (%s) is not a setting on who may sign a merge with its signing event from before the first event", startOf(s).named())
		b.SettingAtStart = nil
		return b
	}
	if !b.Contiguous || b.FirstSequence != b.Events[0].Sequence {
		r.fail("the file gives a setting for its start (%s), and it doesn't say that it is an export of a date range from event %d on: its contents were changed", startOf(s).named(), b.Events[0].Sequence)
		b.SettingAtStart = nil
		return b
	}
	r.unchecked("the setting in force at the start of this export (%s) is the instance's word: the events between it and the first event are not in the file. Without the instance's signature on the file, somebody can swap it for an older one or take it out, and nothing here shows that unless an event names a newer one", startOf(s).named())
	b.Events = slices.Insert(slices.Clone(b.Events), 0, s.Event)
	if !slices.Contains(b.Records, s.Record) {
		b.Records = append(slices.Clone(b.Records), s.Record)
	}
	b.Signatures = append(slices.Clone(b.Signatures), s.Signature)
	return b
}

func checkNamed(r *Report, b Bundle, settings []setting) {
	newest := setting{}
	for _, e := range b.Events {
		for len(settings) > 0 && settings[0].sequence < e.Sequence {
			newest, settings = settings[0], settings[1:]
		}
		var row mergeRow
		if e.Kind != "record.signed" && !strings.HasPrefix(e.Kind, "task.merge") || json.Unmarshal([]byte(e.Payload), &row) != nil {
			continue
		}
		for _, c := range append(row.Entries, row) {
			if v, _ := strconv.Atoi(c.SignerRuleVersion); c.SignerRuleRecord != "" && (c.SignerRuleRecord != newest.record || v > newest.version) {
				r.fail("event %d names %s version %s as the setting, and this file holds no signature on it from before, although an export of a date range gives the setting in force at its start", e.Sequence, c.SignerRuleRecord, c.SignerRuleVersion)
				return
			}
		}
	}
}

func checkStarts(r *Report, b Bundle, parts []part, settings []setting) {
	for i, p := range parts {
		in, at := setting{}, startOf(p.b.SettingAtStart)
		for _, s := range settings {
			if s.sequence < p.b.FirstSequence {
				in = s
			}
		}
		if i > 0 && at.named() != in.named() {
			r.fail("%s gives %s as the setting in force at its start, and by the parts before it that was %s", phrase(p.name), at.named(), in.named())
		} else if s := p.b.SettingAtStart; i > 0 && s != nil && (s.Signature != in.by || s.Record.ContentHash != in.by.ContentHash || !slices.Contains(b.Records, s.Record) || !slices.Contains(b.Events, s.Event)) {
			r.fail("%s gives the setting in force at its start (%s) with another event, content or proof than the parts before it", phrase(p.name), at.named())
		}
	}
}

func ReviewFormat(b *ReviewBasis) string {
	switch {
	case b == nil:
		return ChangeFormat
	case b.Kind == BasisPerson:
		return ChangeFormatV3
	case b.Kind == BasisOverrule:
		return ChangeFormatV4
	}
	return ChangeFormatV2
}

func (k *changeCheck) signerRule(b Bundle, format string) {
	_, checks := mergesOf(b)
	if format != ChangeFormatV5 && format != ChangeFormatV6 {
		if FormatFor(b) == FormatV2 || slices.ContainsFunc(checks, func(c mergeRow) bool { return c.SignerRuleRecord != "" }) {
			k.r.fail("who may sign a merge: this file holds a signed setting on it, and a %s bundle cannot show that; it needs %s", format, ChangeFormatV5)
		}
		return
	}
	if !checkPayloads(k.r, b.Events) {
		return
	}
	settings := signedSettings(k.r, b, k.verified, nil)
	k.r.unchecked("that the setting shown on who may sign a merge is the newest one signed before Forelead recorded the merge: a bundle holds a pick of events, so that no newer one was left out is the instance's word, and an audit export of the whole trail shows it. A merge by the merge queue is recorded when Forelead notices it, and the setting may have changed since the merge. What the lines on the setting say about a signer is what Forelead recorded: the file cannot show whether a signer really worked on the change, what GitHub said at the time, who asked for the work, or whether whoever signed the setting was an administrator then")
	if k.mergedAt == 0 {
		return
	}
	m := mergeRow{sequence: k.mergedAt, TaskID: k.c.TaskID, Commit: k.c.Merged.Commit}
	check := newestCheck(checks, m)
	at := slices.IndexFunc(k.sigs, func(s Signature) bool { return s.SignatureID == k.c.Approval.SignatureID })
	named := check.CheckedCommit != "" || check.CheckedSigner != "" || check.SignerRule == "off" && check.SignerRuleRecord != ""
	if named && at >= 0 && k.sigs[at].SignerID != check.CheckedSigner {
		k.r.fail("merge approval: the bundle names signature %s by %s as the approval, and event %d says the signer Forelead checked was %q", k.sigs[at].SignatureID, k.sigs[at].SignerID, check.sequence, Clip(check.CheckedSigner))
		return
	}
	if check.SignerRuleRecord == "" && !slices.ContainsFunc(settings, func(s setting) bool { return s.sequence < m.sequence }) {
		k.r.unchecked("who may sign a merge: this bundle holds no setting that was signed before Forelead recorded the merge. That none was in force then is the instance's word")
		return
	}
	checkMergeSigner(k.r, nil, settings, checks, approvals(b, k.verified, nil)[m.TaskID], m, false, true)
}
