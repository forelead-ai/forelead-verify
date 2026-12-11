package auditexport

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

const datedWorkspace = "ws-1"

// trailEvent is one audit event to chain, at a day of October 2026 (day 0 is
// 30 September), or at when if it is set.
type trailEvent struct {
	day           int
	kind, payload string
	when          time.Time
}

func at(day int) time.Time { return time.Date(2026, 10, day, 0, 0, 0, 0, time.UTC) }

func payload(t *testing.T, v map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// datedFixture is a whole trail from event 1 in which a passkey of user u1 is
// enrolled on 30 September (the way given), signs a record on 1 October, and
// is revoked by its owner's recovery on 5 October, with the
// forelead-signers-v3 list the product would make for it on 10 October. With
// basis worked-out the trail holds an enrolment event from before key hashes
// were recorded and the fill-in event instead.
func datedFixture(t *testing.T, by, basis string) (Bundle, SignerList) {
	t.Helper()
	canonical := `{"title":"Ship it"}`
	sum := sha256.Sum256([]byte(canonical))
	hash := hex.EncodeToString(sum[:])
	a := assertion(t, "task-1", 1, hash, "release:approved")
	key, _ := hex.DecodeString(a.PublicKey)
	fp := Fingerprint(key)
	var events []trailEvent
	if basis == BasisRecorded {
		events = append(events, trailEvent{day: 0, kind: PasskeyRegisteredKind, payload: payload(t, map[string]any{"userId": "u1", "credentialId": a.CredentialID, "publicKeySha256": fp, "enrolledBy": by})})
	} else {
		events = append(events, trailEvent{day: 0, kind: PasskeyRegisteredKind, payload: payload(t, map[string]any{"userId": "u1", "credentialId": a.CredentialID})})
	}
	events = append(events,
		trailEvent{day: 1, kind: "record.signed", payload: `{"recordId":"task-1","version":1,"contentHash":"` + hash + `","signatureId":"sig-1"}`},
		trailEvent{day: 5, kind: PasskeyRecoveryKind, payload: payload(t, map[string]any{"actorId": "u1", "targetId": "u1", "revokedCredentialIds": []string{a.CredentialID}, "byEmergencyAccount": false})})
	if basis == BasisWorkedOut {
		events = append(events, trailEvent{day: 6, kind: PasskeyBackfilledKind, payload: payload(t, map[string]any{"userId": "u1", "credentialId": a.CredentialID, "publicKeySha256": fp,
			"enrolledAt": stamp(at(0)), "revokedAt": stamp(at(5)), "enrolledBy": by})})
	}
	b := Bundle{Format: Format, WorkspaceID: datedWorkspace, Contiguous: true,
		Records:    []Record{{RecordID: "task-1", Version: 1, ContentHash: hash, Canonical: canonical}},
		Signatures: []Signature{{SignatureID: "sig-1", RecordID: "task-1", Version: 1, ContentHash: hash, SignerID: "u1", PrintedName: "Ada", Meaning: "release:approved", SignedAt: "2026-10-01T00:00:00Z", Assertion: a}}}
	b.Events = chain(t, events)
	l := SignerList{Format: SignersFormatV3, WorkspaceID: datedWorkspace, ExportedAt: stamp(at(10)),
		Signers: []Signer{{Name: "Ada", UserID: "u1", CredentialID: a.CredentialID, PublicKey: a.PublicKey, EnrolledAt: stamp(at(0)), RevokedAt: stamp(at(5)), EnrolledBy: by, EnrolledByBasis: basis}}}
	return b, l
}

// chain hashes events into a trail from event 1 and sets nothing else.
func chain(t *testing.T, events []trailEvent) []Event {
	t.Helper()
	var out []Event
	var prev *Event
	for _, ev := range events {
		when := ev.when
		if when.IsZero() {
			when = at(ev.day)
		}
		e := nextEvent(t, prev, datedWorkspace, ev.kind, ev.payload, when)
		out = append(out, e)
		prev = &e
	}
	return out
}

// seal fills in the parts of b that follow from its events.
func seal(b Bundle) Bundle {
	if n := len(b.Events); n > 0 {
		b.FirstSequence, b.LastSequence = b.Events[0].Sequence, b.Events[n-1].Sequence
		b.ChainHead = Head{Sequence: b.Events[n-1].Sequence, Hash: b.Events[n-1].Hash}
	}
	return b
}

func verifyDated(t *testing.T, b Bundle, l SignerList) Outcome {
	t.Helper()
	b = seal(b)
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	list, err := json.Marshal(l)
	if err != nil {
		t.Fatal(err)
	}
	out, err := Verify(raw, Input{RPID: rp, Origin: origin, Signers: list, Head: b.ChainHead.Hash, Strict: true})
	if err != nil {
		t.Fatalf("usage error: %v", err)
	}
	return out
}

func linesOf(out Outcome) string {
	var b strings.Builder
	for _, l := range out.Lines {
		b.WriteString(l.Status + " " + l.Text + "\n")
	}
	return b.String()
}

// signAt moves the signature to when: its record.signed event and the file's
// signedAt both.
func signAt(t *testing.T, b *Bundle, when string) {
	t.Helper()
	tm, err := time.Parse(time.RFC3339Nano, when)
	if err != nil {
		t.Fatal(err)
	}
	ev := eventsOf(b.Events)
	for i := range ev {
		if ev[i].kind == "record.signed" {
			ev[i].when = tm
		}
	}
	b.Events = chain(t, ev)
	b.Signatures[0].SignedAt = when
}

// exported appends the signers.exported event of l, as verifyDated gives it,
// on day, then the events given.
func exported(t *testing.T, b *Bundle, l SignerList, day int, then ...trailEvent) {
	t.Helper()
	raw, err := json.Marshal(l)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	ev := append(eventsOf(b.Events), trailEvent{day: day, kind: SignersExportedKind, payload: payload(t, map[string]any{"actorId": "u1", "signers": len(l.Signers), "sha256": hex.EncodeToString(sum[:])})})
	b.Events = chain(t, append(ev, then...))
}

// The date rules, one row each, judged on the time of the
// signature's record.signed event.
func TestSignatureTimeAgainstThePasskeyDates(t *testing.T) {
	label := `signature sig-1: record task-1 version 1, "release:approved": `
	for _, c := range []struct {
		name   string
		by     string
		basis  string
		change func(t *testing.T, b *Bundle, l *SignerList)
		code   int
		want   []string
	}{
		{"before enrolment", EnrolledByInvitation, BasisRecorded, func(t *testing.T, b *Bundle, l *SignerList) { signAt(t, b, "2026-09-29T23:59:59Z") }, 1,
			[]string{"FAIL " + label + "made at 2026-09-29T23:59:59Z, before Ada's passkey was enrolled at 2026-09-30T00:00:00Z (signer list); a passkey cannot sign before it exists"}},
		{"between enrolment and revocation", EnrolledByInvitation, BasisRecorded, nil, 0,
			[]string{"PASS " + label + "made at 2026-10-01T00:00:00Z, while Ada's passkey was in force (enrolled at 2026-09-30T00:00:00Z, revoked at 2026-10-05T00:00:00Z)",
				"NOT CHECKED each signature's time is the time of its record.signed event, the server's clock when the signature was recorded, and the date checks above rest on it"}},
		{"at the revocation instant", EnrolledByInvitation, BasisRecorded, func(t *testing.T, b *Bundle, l *SignerList) { signAt(t, b, "2026-10-05T00:00:00Z") }, 1,
			[]string{"FAIL " + label + "made at 2026-10-05T00:00:00Z, at or after Ada's passkey was revoked at 2026-10-05T00:00:00Z (signer list)"}},
		{"after the revocation", EnrolledByInvitation, BasisRecorded, func(t *testing.T, b *Bundle, l *SignerList) { signAt(t, b, "2026-10-06T00:00:00Z") }, 1,
			[]string{"FAIL " + label + "made at 2026-10-06T00:00:00Z, at or after Ada's passkey was revoked"}},
		{"the event after the revocation, signedAt before it", EnrolledByInvitation, BasisRecorded, func(t *testing.T, b *Bundle, l *SignerList) {
			signAt(t, b, "2026-10-06T00:00:00Z")
			b.Signatures[0].SignedAt = "2026-10-01T00:00:00Z"
		}, 1, []string{
			"FAIL " + label + `the file gives its signing time as "2026-10-01T00:00:00Z", and its record.signed event 2 was recorded at 2026-10-06T00:00:00Z`,
			"FAIL " + label + "made at 2026-10-06T00:00:00Z, at or after Ada's passkey was revoked"}},
		{"a signedAt that is not a time", EnrolledByInvitation, BasisRecorded, func(t *testing.T, b *Bundle, l *SignerList) { b.Signatures[0].SignedAt = "the first of October" }, 1,
			[]string{"FAIL " + label + `the file gives its signing time as "the first of October", and its record.signed event 2 was recorded at 2026-10-01T00:00:00Z`}},
		{"no record.signed event", EnrolledByInvitation, BasisRecorded, func(t *testing.T, b *Bundle, l *SignerList) {
			var ev []trailEvent
			for _, e := range eventsOf(b.Events) {
				if e.kind != "record.signed" {
					ev = append(ev, e)
				}
			}
			b.Events = chain(t, ev)
		}, 1, []string{"FAIL " + label + "no matching record.signed event in the exported audit chain",
			"NOT PROVED " + label + `its signing time "2026-10-01T00:00:00Z" is the file's own word`}},
		{"a revocation the trail shows and the list leaves out", EnrolledByInvitation, BasisRecorded, func(t *testing.T, b *Bundle, l *SignerList) {
			signAt(t, b, "2026-10-06T00:00:00Z")
			l.Signers[0].RevokedAt, l.ExportedAt = "", stamp(at(4))
		}, 1, []string{"FAIL " + label + "made at 2026-10-06T00:00:00Z, at or after Ada's passkey was revoked at 2026-10-05T00:00:00Z (event 3 of this file), whatever the signer list says"}},
		{"another person's signature", EnrolledByInvitation, BasisRecorded, func(t *testing.T, b *Bundle, l *SignerList) { b.Signatures[0].SignerID = "u2" }, 1,
			[]string{"FAIL " + label + "the file names user u2 as the signer, and the signer list gives this passkey to user u1"}},
		{"a key the emergency account enrolled", EnrolledByEmergency, BasisRecorded, nil, 0,
			[]string{"NOT CHECKED " + label + "made with a passkey enrolled through the emergency account's recovery of Ada's passkey, not through an invitation or their own recovery"}},
		{"a key whose enrolment is not known", EnrolledByUnknown, BasisWorkedOut, nil, 0,
			[]string{"NOT CHECKED " + label + "how Ada's passkey was enrolled is not known"}},
		{"a key whose enrolment was worked out", EnrolledByOwnRecovery, BasisWorkedOut, nil, 0,
			[]string{"NOT CHECKED " + label + "Ada's passkey was enrolled by the person's own recovery (worked out later from the audit trail, not recorded at enrolment)"}},
		{"a v1 list", EnrolledByInvitation, BasisRecorded, func(t *testing.T, b *Bundle, l *SignerList) {
			signAt(t, b, "2026-10-06T00:00:00Z")
			*l = undated(*l, SignersFormat)
		}, 0, []string{"NOT CHECKED the signer list has no dates (a forelead-signers-v1 or forelead-signers-v2 list), so no signature's time was checked"}},
		{"a v2 list", EnrolledByInvitation, BasisRecorded, func(t *testing.T, b *Bundle, l *SignerList) {
			signAt(t, b, "2026-10-06T00:00:00Z")
			*l = undated(*l, SignersFormatV2)
		}, 0, []string{"NOT CHECKED the signer list has no dates (a forelead-signers-v1 or forelead-signers-v2 list), so no signature's time was checked"}},
		{"at the instant of a revocation only the trail shows", EnrolledByInvitation, BasisRecorded, func(t *testing.T, b *Bundle, l *SignerList) {
			signAt(t, b, "2026-10-05T00:00:00Z")
			l.Signers[0].RevokedAt = ""
		}, 1, []string{"FAIL " + label + "made at 2026-10-05T00:00:00Z, at or after Ada's passkey was revoked at 2026-10-05T00:00:00Z (event 3 of this file), whatever the signer list says"}},
		{"a revocation time half a microsecond later, which no hash covers", EnrolledByInvitation, BasisRecorded, func(t *testing.T, b *Bundle, l *SignerList) {
			signAt(t, b, "2026-10-05T00:00:00Z")
			l.Signers[0].RevokedAt = ""
			b.Events[2].OccurredAt = "2026-10-05T00:00:00.0000005Z" // the event's hash still re-computes
		}, 1, []string{"PASS 3 of 3 events: each hash was re-computed",
			"FAIL " + label + "made at 2026-10-05T00:00:00Z, at or after Ada's passkey was revoked at 2026-10-05T00:00:00Z (event 3 of this file), whatever the signer list says"}},
		{"made after the list, in a file without the whole trail through it", EnrolledByInvitation, BasisRecorded, func(t *testing.T, b *Bundle, l *SignerList) {
			l.Signers[0].RevokedAt, l.ExportedAt = "", stamp(at(0))
			b.Events = b.Events[1:]
		}, 1, []string{"PASS " + label + "made at 2026-10-01T00:00:00Z, after Ada's passkey was enrolled at 2026-09-30T00:00:00Z (signer list)",
			"NOT PROVED " + label + "made after the signer list was made (exportedAt 2026-09-30T00:00:00Z), so a revocation after that moment cannot be on the list, and this file does not hold the whole trail through this signature; check it with a list downloaded after the signature"}},
		{"another workspace's list", EnrolledByInvitation, BasisRecorded, func(t *testing.T, b *Bundle, l *SignerList) { l.WorkspaceID = "ws-2" }, 1,
			[]string{"FAIL the file is for workspace ws-1, and the signer list is for workspace ws-2: a list vouches only for the passkeys of its own workspace",
				"NOT CHECKED each signature's time against its passkey's dates, and the signer list against the audit trail: the list is for another workspace"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			b, l := datedFixture(t, c.by, c.basis)
			if c.change != nil {
				c.change(t, &b, &l)
			}
			out := verifyDated(t, b, l)
			got := linesOf(out)
			if out.Code != c.code {
				t.Fatalf("exit %d, want %d (strict):\n%s", out.Code, c.code, got)
			}
			for _, w := range c.want {
				if !strings.Contains(got, w) {
					t.Fatalf("want line %q in:\n%s", w, got)
				}
			}
			if strings.Count(got, "the signer list has no dates")+strings.Count(got, "the server's clock")+strings.Count(got, "the list is for another workspace") != 1 {
				t.Fatalf("want exactly one line on the dates' basis:\n%s", got)
			}
			// After a workspace failure no date or trail line is made with the other workspace's list.
			if l.WorkspaceID == "ws-2" && (strings.Contains(got, "in force") || strings.Contains(got, "match the audit trail") || strings.Contains(got, "matches the audit trail")) {
				t.Fatalf("checks made with another workspace's list:\n%s", got)
			}
		})
	}
}

// A signature made after the list, in a file that holds every event up to it,
// keeps its PASS: a revocation before it would be in the file.
func TestASignatureAfterTheListInAWholeTrail(t *testing.T) {
	b, l := datedFixture(t, EnrolledByInvitation, BasisRecorded)
	l.Signers[0].RevokedAt, l.ExportedAt = "", stamp(at(0))
	got := linesOf(verifyDated(t, b, l))
	if !strings.Contains(got, "made at 2026-10-01T00:00:00Z, while Ada's passkey was in force") || strings.Contains(got, "made after the signer list was made") {
		t.Fatal(got)
	}
}

// undated is the list as an owner would have typed it in an older format.
func undated(l SignerList, format string) SignerList {
	out := SignerList{Format: format}
	for _, s := range l.Signers {
		out.Signers = append(out.Signers, Signer{Name: s.Name, CredentialID: s.CredentialID, PublicKey: s.PublicKey})
	}
	return out
}

func TestSignerListMatchesTheTrail(t *testing.T) {
	for _, basis := range []string{BasisRecorded, BasisWorkedOut} {
		b, l := datedFixture(t, EnrolledByInvitation, basis)
		exported(t, &b, l, 10)
		out := verifyDated(t, b, l)
		got := linesOf(out)
		if out.Code != 0 || out.Fail+out.NotProved+out.NotAnchored != 0 {
			t.Fatalf("%s: exit %d:\n%s", basis, out.Code, got)
		}
		if !strings.Contains(got, "PASS the list's entry for Ada (passkey 63726564656e7469616c2d31) matches the audit trail: user u1, key hash ") || !strings.Contains(got, "revoked at 2026-10-05T00:00:00Z (event 3)") ||
			!strings.Contains(got, "records the export of this signer list") || strings.Contains(got, "the list's own word") {
			t.Fatalf("%s:\n%s", basis, got)
		}
	}
}

// Tampering with the list, or a list that does not fit the trail, fails the
// comparison with the reason; a part the file cannot show is NOT PROVED.
func TestSignerListAgainstTheTrailTampering(t *testing.T) {
	other := assertion(t, "task-1", 1, strings.Repeat("0", 64), "release:approved")
	mallory := func(day int) Signer {
		return Signer{Name: "Mallory", UserID: "u7", CredentialID: "0b0b", PublicKey: other.PublicKey, EnrolledAt: stamp(at(day)), EnrolledBy: EnrolledByInvitation, EnrolledByBasis: BasisRecorded}
	}
	enrolsU2 := func(t *testing.T, day int) trailEvent {
		return trailEvent{day: day, kind: PasskeyRegisteredKind, payload: payload(t, map[string]any{"userId": "u2", "credentialId": "0c0c", "publicKeySha256": strings.Repeat("ab", 32), "enrolledBy": EnrolledByInvitation})}
	}
	for _, c := range []struct {
		name   string
		basis  string
		change func(t *testing.T, b *Bundle, l *SignerList)
		status string
		want   string
	}{
		{"a changed key", BasisRecorded, func(t *testing.T, b *Bundle, l *SignerList) { l.Signers[0].PublicKey = other.PublicKey }, "FAIL",
			"the list's entry for Ada (passkey 63726564656e7469616c2d31) does not match the audit trail: event 1 gives key hash"},
		{"a changed enrolment date", BasisRecorded, func(t *testing.T, b *Bundle, l *SignerList) { l.Signers[0].EnrolledAt = stamp(at(0).Add(-time.Hour)) }, "FAIL",
			"event 1 says it was enrolled at 2026-09-30T00:00:00Z, and the list says 2026-09-29T23:00:00Z"},
		{"a changed revocation date", BasisRecorded, func(t *testing.T, b *Bundle, l *SignerList) { l.Signers[0].RevokedAt = stamp(at(7)) }, "FAIL",
			"event 3 revokes it at 2026-10-05T00:00:00Z, and the list says 2026-10-07T00:00:00Z"},
		{"a removed revocation", BasisRecorded, func(t *testing.T, b *Bundle, l *SignerList) { l.Signers[0].RevokedAt = "" }, "FAIL",
			"event 3 revokes it at 2026-10-05T00:00:00Z, and the list does not say it was revoked"},
		{"a changed way of enrolment", BasisRecorded, func(t *testing.T, b *Bundle, l *SignerList) { l.Signers[0].EnrolledBy = EnrolledByOwnRecovery }, "FAIL",
			"event 1 says it was enrolled by invitation (recorded), and the list says own-recovery (recorded)"},
		{"a changed basis", BasisRecorded, func(t *testing.T, b *Bundle, l *SignerList) { l.Signers[0].EnrolledByBasis = BasisWorkedOut }, "FAIL",
			"event 1 says it was enrolled by invitation (recorded), and the list says invitation (worked-out)"},
		{"another user ID", BasisRecorded, func(t *testing.T, b *Bundle, l *SignerList) { l.Signers[0].UserID = "u2" }, "FAIL",
			"event 1 enrols it for user u1, and the list gives user u2"},
		{"the emergency account's passkey under a person's name", BasisRecorded, func(t *testing.T, b *Bundle, l *SignerList) {
			ev := eventsOf(b.Events)
			key, _ := hex.DecodeString(l.Signers[0].PublicKey)
			ev[0].payload = payload(t, map[string]any{"userId": "u1", "credentialId": l.Signers[0].CredentialID, "publicKeySha256": Fingerprint(key), "enrolledBy": EnrolledByInvitation, "emergencyAccount": true})
			b.Events = chain(t, ev)
		}, "FAIL", "event 1 enrols it as the emergency account's own passkey, which never signs and is never on the list"},
		{"an added signer with no event", BasisRecorded, func(t *testing.T, b *Bundle, l *SignerList) { l.Signers = append(l.Signers, mallory(2)) }, "FAIL",
			"the list's entry for Mallory (passkey 0b0b) does not match the audit trail: no event enrols it, yet this file holds the whole trail up to 2026-10-05T00:00:00Z"},
		{"an added signer, in a file that says it is not contiguous", BasisRecorded, func(t *testing.T, b *Bundle, l *SignerList) {
			l.Signers = append(l.Signers, mallory(2))
			b.Contiguous = false
		}, "FAIL", "the list's entry for Mallory (passkey 0b0b) does not match the audit trail: no event enrols it, yet this file holds the whole trail"},
		{"an added signer, in an export that starts after event 1", BasisRecorded, func(t *testing.T, b *Bundle, l *SignerList) {
			l.Signers = append(l.Signers, mallory(2))
			b.Events = b.Events[1:]
		}, "NOT PROVED", "the list's entry for Mallory (passkey 0b0b) could not be compared with the audit trail in full: no event in this file enrols it"},
		{"an added signer enrolled after the file's last event", BasisRecorded, func(t *testing.T, b *Bundle, l *SignerList) { l.Signers = append(l.Signers, mallory(9)) }, "NOT PROVED",
			"the list's entry for Mallory (passkey 0b0b) could not be compared with the audit trail in full: no event in this file enrols it"},
		{"a passkey the list leaves out", BasisRecorded, func(t *testing.T, b *Bundle, l *SignerList) {
			b.Events = chain(t, append(eventsOf(b.Events), enrolsU2(t, 4)))
		}, "FAIL", "event 4 enrols passkey 0c0c (key hash " + strings.Repeat("ab", 32) + ") for user u2, and the signer list leaves it out"},
		{"a passkey enrolled after the list's exportedAt", BasisRecorded, func(t *testing.T, b *Bundle, l *SignerList) {
			b.Events = chain(t, append(eventsOf(b.Events), enrolsU2(t, 11)))
		}, "NOT PROVED", "event 4 enrols passkey 0c0c for user u2 at 2026-10-11T00:00:00Z, after the signer list was made (exportedAt 2026-10-10T00:00:00Z), so the list cannot hold it"},
		{"a passkey whose event comes after the list's export event, timed before it", BasisRecorded, func(t *testing.T, b *Bundle, l *SignerList) {
			exported(t, b, *l, 10, enrolsU2(t, 9))
		}, "NOT PROVED", "event 5 enrols passkey 0c0c for user u2 at 2026-10-09T00:00:00Z, after the signer list was made (event 4), so the list cannot hold it"},
		{"a passkey whose event comes before the list's export event, timed after it", BasisRecorded, func(t *testing.T, b *Bundle, l *SignerList) {
			b.Events = chain(t, append(eventsOf(b.Events), enrolsU2(t, 11)))
			exported(t, b, *l, 10)
		}, "FAIL", "event 4 enrols passkey 0c0c (key hash " + strings.Repeat("ab", 32) + ") for user u2, and the signer list leaves it out"},
		{"a revocation whose event comes after the list's export event", BasisRecorded, func(t *testing.T, b *Bundle, l *SignerList) {
			ev := eventsOf(b.Events)
			recovery := ev[2]
			b.Events = chain(t, ev[:2])
			l.Signers[0].RevokedAt = ""
			exported(t, b, *l, 4, recovery)
		}, "NOT PROVED", "event 4 revokes it at 2026-10-05T00:00:00Z, after the list was made (event 3)"},
		{"a passkey enrolled on the instance a copy came from", BasisRecorded, func(t *testing.T, b *Bundle, l *SignerList) {
			b.Events = chain(t, append(eventsOf(b.Events), enrolsU2(t, 4)))
			l.CopiedThrough = 4
		}, "NOT PROVED", "event 4 enrols passkey 0c0c for user u2 before this copy was made, on the instance it was copied from, the signer list says, so the list cannot hold it"},
		{"a passkey enrolled on the copy after it was made", BasisRecorded, func(t *testing.T, b *Bundle, l *SignerList) {
			b.Events = chain(t, append(eventsOf(b.Events), enrolsU2(t, 4)))
			l.CopiedThrough = 3
		}, "FAIL", "event 4 enrols passkey 0c0c (key hash " + strings.Repeat("ab", 32) + ") for user u2, and the signer list leaves it out"},
		{"a changed key, worked out", BasisWorkedOut, func(t *testing.T, b *Bundle, l *SignerList) { l.Signers[0].PublicKey = other.PublicKey }, "FAIL",
			"does not match the audit trail: event 4 gives key hash"},
		{"another user ID, worked out", BasisWorkedOut, func(t *testing.T, b *Bundle, l *SignerList) { l.Signers[0].UserID = "u2" }, "FAIL",
			"event 4 enrols it for user u1, and the list gives user u2"},
		{"the emergency account's passkey under a person's name, worked out", BasisWorkedOut, func(t *testing.T, b *Bundle, l *SignerList) {
			ev := eventsOf(b.Events)
			ev[3].payload = patched(t, ev[3].payload, "emergencyAccount", true)
			b.Events = chain(t, ev)
		}, "FAIL", "event 4 enrols it as the emergency account's own passkey"},
		{"a fill-in with no enrolment event, in a whole trail", BasisWorkedOut, func(t *testing.T, b *Bundle, l *SignerList) {
			b.Events = chain(t, eventsOf(b.Events)[1:])
		}, "FAIL", "no passkey.registered event enrols it, yet this file holds the whole trail up to 2026-10-06T00:00:00Z; only the fill-in of event 3, written later, says it exists"},
		// The whole trail ends before the listed enrolment, so the missing
		// enrolment event could come later: no FAIL for it (the signature, made
		// before that date, fails on its own).
		{"a fill-in with no enrolment event, enrolled after the file's last event", BasisWorkedOut, func(t *testing.T, b *Bundle, l *SignerList) {
			ev := eventsOf(b.Events)
			fill := patched(t, patched(t, ev[3].payload, "enrolledAt", stamp(at(7))), "revokedAt", "")
			b.Events = chain(t, []trailEvent{ev[1], {day: 6, kind: PasskeyBackfilledKind, payload: fill}})
			l.Signers[0].EnrolledAt, l.Signers[0].RevokedAt, l.ExportedAt = stamp(at(7)), "", stamp(at(8))
		}, "PASS", "the list's entry for Ada (passkey 63726564656e7469616c2d31) matches the audit trail"},
		{"a fill-in with no enrolment event, in an export that starts after event 1", BasisWorkedOut, func(t *testing.T, b *Bundle, l *SignerList) {
			b.Events = b.Events[1:]
		}, "PASS", "the list's entry for Ada (passkey 63726564656e7469616c2d31) matches the audit trail"},
		{"an event timed before the one it follows", BasisRecorded, func(t *testing.T, b *Bundle, l *SignerList) {
			b.Events = chain(t, append(eventsOf(b.Events), trailEvent{day: 2, kind: "record.viewed", payload: `{"recordId":"task-1"}`}))
			l.Signers = append(l.Signers, mallory(3))
		}, "FAIL", "the list's entry for Mallory (passkey 0b0b) does not match the audit trail: no event enrols it, yet this file holds the whole trail up to 2026-10-05T00:00:00Z"},
		{"an added signer enrolled at the instant of the file's last event", BasisRecorded, func(t *testing.T, b *Bundle, l *SignerList) { l.Signers = append(l.Signers, mallory(5)) }, "FAIL",
			"the list's entry for Mallory (passkey 0b0b) does not match the audit trail: no event enrols it, yet this file holds the whole trail up to 2026-10-05T00:00:00Z"},
		{"the emergency account's own passkey", BasisRecorded, func(t *testing.T, b *Bundle, l *SignerList) {
			b.Events = chain(t, append(eventsOf(b.Events), trailEvent{day: 4, kind: PasskeyRegisteredKind, payload: payload(t, map[string]any{"userId": "u9", "credentialId": "0d0d", "publicKeySha256": strings.Repeat("cd", 32), "enrolledBy": EnrolledByInvitation, "emergencyAccount": true})}))
		}, "", ""},
		{"an enrolment from before key hashes, not filled in", BasisRecorded, func(t *testing.T, b *Bundle, l *SignerList) {
			ev := eventsOf(b.Events)
			ev[0].payload = payload(t, map[string]any{"userId": "u1", "credentialId": l.Signers[0].CredentialID})
			b.Events = chain(t, ev)
		}, "NOT PROVED", "event 1 enrols it, but from before key hashes were recorded, and no passkey.enrollment.backfilled event for it is in this file"},
		{"an older key revoked by an old-shape recovery, the revocation removed", BasisWorkedOut, func(t *testing.T, b *Bundle, l *SignerList) {
			oldShape(t, b)
			l.Signers[0].RevokedAt = ""
		}, "FAIL", "event 4 revokes it at 2026-10-05T00:00:00Z, and the list does not say it was revoked"},
		{"an older key revoked by an old-shape recovery, the revocation moved", BasisWorkedOut, func(t *testing.T, b *Bundle, l *SignerList) {
			oldShape(t, b)
			l.Signers[0].RevokedAt = stamp(at(6))
		}, "FAIL", "event 4 revokes it at 2026-10-05T00:00:00Z, and the list says 2026-10-06T00:00:00Z"},
		{"two recoveries name the passkey: the first revoked it", BasisRecorded, func(t *testing.T, b *Bundle, l *SignerList) {
			secondRecovery(t, b, l)
			l.Signers[0].RevokedAt = stamp(at(7))
		}, "FAIL", "event 3 revokes it at 2026-10-05T00:00:00Z, and the list says 2026-10-07T00:00:00Z"},
	} {
		t.Run(c.name, func(t *testing.T) {
			b, l := datedFixture(t, EnrolledByInvitation, c.basis)
			c.change(t, &b, &l)
			out := verifyDated(t, b, l)
			got := linesOf(out)
			if c.status == "" {
				if out.Code != 0 {
					t.Fatalf("exit %d:\n%s", out.Code, got)
				}
				return
			}
			found := false
			for _, l := range out.Lines {
				found = found || l.Status == c.status && strings.Contains(l.Text, c.want)
			}
			if !found || out.Code != 1 {
				t.Fatalf("exit %d, want %s line %q in:\n%s", out.Code, c.status, c.want, got)
			}
		})
	}
}

// patched is payload with one more field.
func patched(t *testing.T, raw, key string, value any) string {
	t.Helper()
	var p map[string]any
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		t.Fatal(err)
	}
	p[key] = value
	return payload(t, p)
}

// The first enrolment event and the first fill-in of a credential are the
// ones compared; a later one naming it again changes nothing. A passkey the
// list leaves out gets one line, however many events name it.
func TestTheFirstEventOfAPasskeyCounts(t *testing.T) {
	b, l := datedFixture(t, EnrolledByInvitation, BasisRecorded)
	b.Events = chain(t, append(eventsOf(b.Events), trailEvent{day: 6, kind: PasskeyRegisteredKind,
		payload: payload(t, map[string]any{"userId": "u9", "credentialId": l.Signers[0].CredentialID, "publicKeySha256": strings.Repeat("ef", 32), "enrolledBy": EnrolledByEmergency})}))
	if out := verifyDated(t, b, l); out.Code != 0 {
		t.Fatalf("a second enrolment event was compared:\n%s", linesOf(out))
	}
	b, l = datedFixture(t, EnrolledByInvitation, BasisWorkedOut)
	ev := eventsOf(b.Events)
	b.Events = chain(t, append(ev, trailEvent{day: 7, kind: PasskeyBackfilledKind, payload: patched(t, ev[3].payload, "enrolledBy", EnrolledByEmergency)}))
	if out := verifyDated(t, b, l); out.Code != 0 {
		t.Fatalf("a second fill-in was compared:\n%s", linesOf(out))
	}
	b, l = datedFixture(t, EnrolledByInvitation, BasisRecorded)
	left := payload(t, map[string]any{"userId": "u2", "credentialId": "0c0c", "publicKeySha256": strings.Repeat("ab", 32), "enrolledBy": EnrolledByInvitation})
	b.Events = chain(t, append(eventsOf(b.Events), trailEvent{day: 4, kind: PasskeyRegisteredKind, payload: left},
		trailEvent{day: 4, kind: PasskeyBackfilledKind, payload: patched(t, left, "enrolledAt", stamp(at(4)))}))
	if got := linesOf(verifyDated(t, b, l)); strings.Count(got, "enrols passkey 0c0c") != 1 {
		t.Fatalf("want one line for the left-out passkey:\n%s", got)
	}
}

// copiedThrough: the result says it is the product's figure from the import,
// and a value at or beyond the list's own export event is a FAIL.
func TestCopiedThrough(t *testing.T) {
	b, l := datedFixture(t, EnrolledByInvitation, BasisRecorded)
	l.CopiedThrough = 2
	exported(t, &b, l, 10)
	got := linesOf(verifyDated(t, b, l))
	if !strings.Contains(got, "NOT CHECKED the signer list says this workspace is a copy whose trail up to event 2 came from the instance it was copied from, a value the product worked out from the time of the export the copy was made from") {
		t.Fatal(got)
	}
	b, l = datedFixture(t, EnrolledByInvitation, BasisRecorded)
	l.CopiedThrough = 4
	exported(t, &b, l, 10)
	if got := linesOf(verifyDated(t, b, l)); !strings.Contains(got, "FAIL the signer list says this workspace is a copy whose trail up to event 4 came from the instance it was copied from, yet the list's own export is event 4 of that trail") {
		t.Fatal(got)
	}
}

// oldShape makes the fixture's recovery one from before recoveries named what
// they revoked, so only the fill-in event (event 4) says when the passkey was
// revoked.
func oldShape(t *testing.T, b *Bundle) {
	t.Helper()
	ev := eventsOf(b.Events)
	ev[2].payload = payload(t, map[string]any{"actorId": "u1", "targetId": "u1"})
	b.Events = chain(t, ev)
}

// secondRecovery adds a later recovery that names the fixture's passkey again.
func secondRecovery(t *testing.T, b *Bundle, l *SignerList) {
	t.Helper()
	b.Events = chain(t, append(eventsOf(b.Events), trailEvent{day: 7, kind: PasskeyRecoveryKind,
		payload: payload(t, map[string]any{"actorId": "u1", "targetId": "u1", "revokedCredentialIds": []string{l.Signers[0].CredentialID}})}))
}

// The first recovery that names a passkey is the one that revoked it; a later
// one naming it again does not move the revocation.
func TestTheFirstRecoveryRevokes(t *testing.T) {
	b, l := datedFixture(t, EnrolledByInvitation, BasisRecorded)
	secondRecovery(t, &b, &l)
	out := verifyDated(t, b, l)
	if got := linesOf(out); out.Code != 0 || !strings.Contains(got, "revoked at 2026-10-05T00:00:00Z (event 3)") {
		t.Fatalf("exit %d:\n%s", out.Code, got)
	}
}

// Without the list's own export event in the file, its exportedAt is the
// moment, and the result says once that this is the list's own word; a list
// changed after it was downloaded has another SHA-256 and is not found.
func TestTheListsMomentWithoutItsExportEvent(t *testing.T) {
	b, l := datedFixture(t, EnrolledByInvitation, BasisRecorded)
	exported(t, &b, l, 10)
	l.Signers[0].Name = "Ada Example" // another list than the one the event records
	got := linesOf(verifyDated(t, b, l))
	if strings.Count(got, "NOT CHECKED when the signer list was made is the list's own word (exportedAt 2026-10-10T00:00:00Z): no signers.exported event in this file has its SHA-256") != 1 ||
		strings.Contains(got, "records the export of this signer list") {
		t.Fatal(got)
	}
}

// eventsOf turns a chained trail back into events to chain again.
func eventsOf(list []Event) []trailEvent {
	var out []trailEvent
	for _, e := range list {
		t, _ := time.Parse(time.RFC3339Nano, e.OccurredAt)
		out = append(out, trailEvent{kind: e.Kind, payload: e.Payload, when: t})
	}
	return out
}

func TestParseSignersV3(t *testing.T) {
	_, l := datedFixture(t, EnrolledByInvitation, BasisRecorded)
	good, _ := json.Marshal(l)
	if got, err := ParseSigners(good); err != nil || got.WorkspaceID != datedWorkspace || got.Signers[0].RevokedAt == "" {
		t.Fatalf("good list: %+v %v", got, err)
	}
	v1 := `{"format":"forelead-signers-v1","signers":[{"name":"A","credentialId":"0a","publicKey":"0b"}]}`
	for name, c := range map[string]struct{ in, want string }{
		"no workspace":                 {strings.Replace(string(good), `"workspaceId":"ws-1",`, ``, 1), "names its workspace"},
		"no list time":                 {strings.Replace(string(good), `"exportedAt":"2026-10-10T00:00:00Z",`, ``, 1), "exportedAt must be an RFC 3339 time"},
		"no enrolment time":            {strings.Replace(string(good), `"enrolledAt":"2026-09-30T00:00:00Z",`, ``, 1), "enrolledAt must be an RFC 3339 time"},
		"revoked before enrolled":      {strings.Replace(string(good), `"revokedAt":"2026-10-05T00:00:00Z"`, `"revokedAt":"2026-09-01T00:00:00Z"`, 1), "revokedAt must be an RFC 3339 time no earlier than enrolledAt"},
		"a way not in the list":        {strings.Replace(string(good), `"enrolledBy":"invitation"`, `"enrolledBy":"by-hand"`, 1), "enrolledBy must be"},
		"a basis not in the list":      {strings.Replace(string(good), `"enrolledByBasis":"recorded"`, `"enrolledByBasis":"guessed"`, 1), "enrolledByBasis must be"},
		"not known, but recorded":      {strings.Replace(string(good), `"enrolledBy":"invitation"`, `"enrolledBy":"unknown"`, 1), "cannot be recorded"},
		"a workspace in a v1 list":     {strings.Replace(v1, `"signers"`, `"workspaceId":"ws-1","signers"`, 1), "need format forelead-signers-v3"},
		"a null list time in a v1":     {strings.Replace(v1, `"signers"`, `"exportedAt":null,"signers"`, 1), "need format forelead-signers-v3"},
		"a date in a v2 list":          {strings.Replace(strings.Replace(v1, "v1", "v2", 1), `"publicKey":"0b"`, `"publicKey":"0b","enrolledAt":""`, 1), "need format forelead-signers-v3"},
		"a date in other case in a v1": {strings.Replace(v1, `"publicKey":"0b"`, `"publicKey":"0b","REVOKEDAT":"x"`, 1), "need format forelead-signers-v3"},
		"a copy's end in a v1 list":    {strings.Replace(v1, `"signers"`, `"copiedThrough":4,"signers"`, 1), "need format forelead-signers-v3"},
		"a user ID in a v1 list":       {strings.Replace(v1, `"publicKey":"0b"`, `"publicKey":"0b","userId":"u1"`, 1), "need format forelead-signers-v3"},
		"no user ID":                   {strings.Replace(string(good), `"userId":"u1",`, ``, 1), "gives each passkey's user ID"},
		"made before its own dates":    {strings.Replace(string(good), `"exportedAt":"2026-10-10T00:00:00Z"`, `"exportedAt":"1970-01-01T00:00:00Z"`, 1), "a date after exportedAt"},
		"made before a revocation":     {strings.Replace(string(good), `"exportedAt":"2026-10-10T00:00:00Z"`, `"exportedAt":"2026-10-04T00:00:00Z"`, 1), "a date after exportedAt"},
	} {
		if _, err := ParseSigners([]byte(c.in)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: want error containing %q, got %v", name, c.want, err)
		}
	}
}

func TestFingerprintIsTheHashOfTheListedKey(t *testing.T) {
	key, _ := hex.DecodeString("a50102032620012158")
	sum := sha256.Sum256(key)
	if Fingerprint(key) != hex.EncodeToString(sum[:]) || len(Fingerprint(nil)) != 64 {
		t.Fatal(Fingerprint(key))
	}
}

// A change bundle of another workspace checked against a v3 list fails with
// a line that names both workspaces; with its own workspace the
// bundle passes, and the list is not compared with a trail it does not hold.
func TestChangeBundleHeldToTheListsWorkspace(t *testing.T) {
	f := completeChange(t)
	raw := f.seal()
	o := f.options()
	o.Dated, o.ListMadeAt = true, time.Now()
	for i := range o.Signers {
		o.Signers[i].UserID, o.Signers[i].EnrolledAt, o.Signers[i].EnrolledBy, o.Signers[i].EnrolledByBasis = f.p.Signatures[0].SignerID, "2000-01-01T00:00:00Z", EnrolledByInvitation, BasisRecorded
	}
	o.Workspace = "ws-other"
	r := CheckWith(raw, o)
	got := strings.Join(r.Failures, "\n")
	if !strings.Contains(got, "the file is for workspace "+f.p.WorkspaceID+", and the signer list is for workspace ws-other") {
		t.Fatalf("failures: %s", got)
	}
	// No date or trail line is made with another workspace's list; one line says so.
	unchecked := strings.Join(r.NotChecked, "\n")
	if strings.Contains(strings.Join(r.Proved, "\n"), "in force") || strings.Contains(unchecked, "a change bundle holds no enrolment events") ||
		!strings.Contains(unchecked, "the list is for another workspace") {
		t.Fatalf("another workspace's list: %v / %v", r.Proved, r.NotChecked)
	}
	o.Workspace = f.p.WorkspaceID
	r = CheckWith(raw, o)
	if len(r.Failures) != 0 || !strings.Contains(strings.Join(r.NotChecked, "\n"), "that the signer list matches the passkey enrolments in the audit trail: a change bundle holds no enrolment events") ||
		!strings.Contains(strings.Join(r.Proved, "\n"), "while Example Approver's passkey was in force") {
		t.Fatalf("own workspace: %v / %v", r.Failures, r.NotChecked)
	}
	// A list made before the signatures. This bundle holds every event from the
	// first through each signature, so a revocation would be in it: the PASS stays.
	o.ListMadeAt = time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)
	if r = CheckWith(raw, o); len(r.NotProved) != 0 || !strings.Contains(strings.Join(r.Proved, "\n"), "in force") {
		t.Fatalf("a whole trail through the signatures: %v / %v", r.Proved, r.NotProved)
	}
	// A bundle without the trail's first event cannot rule out a later revocation.
	f = newChange(t)
	f.skip()
	f = completeChangeOf(t, f)
	raw, made := f.seal(), o.ListMadeAt
	o = f.options()
	o.Dated, o.ListMadeAt, o.Workspace = true, made, f.p.WorkspaceID
	for i := range o.Signers {
		o.Signers[i].UserID, o.Signers[i].EnrolledAt, o.Signers[i].EnrolledBy, o.Signers[i].EnrolledByBasis = f.p.Signatures[0].SignerID, "2000-01-01T00:00:00Z", EnrolledByInvitation, BasisRecorded
	}
	r = CheckWith(raw, o)
	if len(r.Failures) != 0 || strings.Contains(strings.Join(r.Proved, "\n"), "in force") ||
		!strings.Contains(strings.Join(r.NotProved, "\n"), "made after the signer list was made (exportedAt 2001-01-01T00:00:00Z), so a revocation after that moment cannot be on the list") {
		t.Fatalf("a list older than the signatures: %v / %v / %v", r.Failures, r.Proved, r.NotProved)
	}
}

func TestARemovalRevokesLikeARecovery(t *testing.T) {
	removed := func(t *testing.T, b *Bundle, l SignerList) {
		ev := eventsOf(b.Events)
		ev[2] = trailEvent{day: 5, kind: PersonRemovedKind, payload: payload(t, map[string]any{"userId": "u1", "removedBy": "u2",
			"revokedCredentialIds": []string{l.Signers[0].CredentialID}, "endedSessionIds": []string{}, "waiting": []any{}})}
		b.Events = chain(t, ev)
	}
	b, l := datedFixture(t, EnrolledByInvitation, BasisRecorded)
	removed(t, &b, l)
	exported(t, &b, l, 10)
	out := verifyDated(t, b, l)
	if got := linesOf(out); out.Code != 0 || out.Fail+out.NotProved+out.NotAnchored != 0 || !strings.Contains(got, "revoked at 2026-10-05T00:00:00Z (event 3)") {
		t.Fatalf("signed before the removal: exit %d:\n%s", out.Code, got)
	}
	b, l = datedFixture(t, EnrolledByInvitation, BasisRecorded)
	removed(t, &b, l)
	signAt(t, &b, "2026-10-06T00:00:00Z")
	l.Signers[0].RevokedAt, l.ExportedAt = "", stamp(at(4))
	out = verifyDated(t, b, l)
	if got := linesOf(out); out.Code != 1 || !strings.Contains(got, "at or after Ada's passkey was revoked at 2026-10-05T00:00:00Z (event 3 of this file)") {
		t.Fatalf("signed after the removal: exit %d:\n%s", out.Code, got)
	}
}
