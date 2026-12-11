package auditexport

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// How a passkey came to be enrolled, as a forelead-signers-v3 list and the
// enrolment audit events say it. The enrolment secret a person spends is
// issued by an invitation (provisioning, an invite or a first single sign-on),
// by their own recovery, or by the emergency account's recovery of their
// passkey. Unknown is only for a passkey enrolled before this was recorded,
// when the audit trail could not settle it.
const (
	EnrolledByInvitation  = "invitation"
	EnrolledByOwnRecovery = "own-recovery"
	EnrolledByEmergency   = "emergency-account"
	EnrolledByUnknown     = "unknown"
)

// Whether a signer's EnrolledBy was recorded when the passkey was enrolled,
// or worked out later from the audit trail for a passkey that is older.
const (
	BasisRecorded  = "recorded"
	BasisWorkedOut = "worked-out"
)

// The audit events of passkey enrolment. PasskeyRegisteredKind records an
// enrolment (since this list version with the key's hash and how it was
// enrolled), PasskeyRecoveryKind a recovery (since then with the credentials
// it revoked), and PasskeyBackfilledKind the hash, dates and way of enrolment
// worked out later for a passkey enrolled before they were recorded.
const (
	PasskeyRegisteredKind = "passkey.registered"
	PasskeyRecoveryKind   = "passkey.recovery"
	PasskeyBackfilledKind = "passkey.enrollment.backfilled"
	PersonRemovedKind     = "local_user.removed"
	// SignersExportedKind records each signer list the product exports, with
	// the SHA-256 of the file as sent (sha256).
	SignersExportedKind = "signers.exported"
)

// Fingerprint is a passkey's fingerprint: the SHA-256 of its public key bytes,
// exactly as a signer list's publicKey holds them (hex-decoded), in lowercase
// hex. The enrolment events record it and each person sees their own.
func Fingerprint(publicKey []byte) string {
	sum := sha256.Sum256(publicKey)
	return hex.EncodeToString(sum[:])
}

var enrolledByText = map[string]string{
	EnrolledByInvitation:  "invitation",
	EnrolledByOwnRecovery: "the person's own recovery",
	EnrolledByEmergency:   "the emergency account's recovery of their passkey",
	EnrolledByUnknown:     "a way that is not known",
}

// validDated holds a forelead-signers-v3 list to its shape: a workspace, and
// for each signer a user ID, an enrolment time, a revocation time no earlier
// than it if any, a known way of enrolment and its basis. Unknown is never
// recorded.
func validDated(workspace string, list []Signer) error {
	if strings.TrimSpace(workspace) == "" {
		return fmt.Errorf("signer list: a %s list names its workspace (workspaceId)", SignersFormatV3)
	}
	for i, s := range list {
		if strings.TrimSpace(s.UserID) == "" {
			return fmt.Errorf("signer list: signer %d (%q): a %s list gives each passkey's user ID (userId)", i+1, Clip(s.Name), SignersFormatV3)
		}
		enrolled, err := time.Parse(time.RFC3339Nano, s.EnrolledAt)
		if err != nil {
			return fmt.Errorf("signer list: signer %d (%q): enrolledAt must be an RFC 3339 time", i+1, Clip(s.Name))
		}
		if s.RevokedAt != "" {
			if revoked, err := time.Parse(time.RFC3339Nano, s.RevokedAt); err != nil || revoked.Before(enrolled) {
				return fmt.Errorf("signer list: signer %d (%q): revokedAt must be an RFC 3339 time no earlier than enrolledAt", i+1, Clip(s.Name))
			}
		}
		switch {
		case enrolledByText[s.EnrolledBy] == "":
			return fmt.Errorf("signer list: signer %d (%q): enrolledBy must be %s, %s, %s or %s", i+1, Clip(s.Name), EnrolledByInvitation, EnrolledByOwnRecovery, EnrolledByEmergency, EnrolledByUnknown)
		case s.EnrolledByBasis != BasisRecorded && s.EnrolledByBasis != BasisWorkedOut:
			return fmt.Errorf("signer list: signer %d (%q): enrolledByBasis must be %s or %s", i+1, Clip(s.Name), BasisRecorded, BasisWorkedOut)
		case s.EnrolledBy == EnrolledByUnknown && s.EnrolledByBasis != BasisWorkedOut:
			return fmt.Errorf("signer list: signer %d (%q): a way of enrolment that is not known cannot be recorded", i+1, Clip(s.Name))
		}
	}
	return nil
}

// hasV3Fields reports whether a list names any field only forelead-signers-v3
// has, even empty or null. The strict decode has passed, so the list is an
// object; like that decode, keys match whatever their case.
func hasV3Fields(raw []byte) bool {
	var probe map[string]json.RawMessage
	if json.Unmarshal(raw, &probe) != nil {
		return false
	}
	var signers []map[string]json.RawMessage
	for k, v := range probe {
		switch {
		case strings.EqualFold(k, "workspaceId"), strings.EqualFold(k, "exportedAt"), strings.EqualFold(k, "copiedThrough"):
			return true
		case strings.EqualFold(k, "signers"):
			_ = json.Unmarshal(v, &signers)
		}
	}
	for _, s := range signers {
		for k := range s {
			for _, v3 := range []string{"userId", "enrolledAt", "revokedAt", "enrolledBy", "enrolledByBasis"} {
				if strings.EqualFold(k, v3) {
					return true
				}
			}
		}
	}
	return false
}

// checkWorkspace holds the file to the workspace a forelead-signers-v3 list
// names. It is false when the list is for another workspace.
func checkWorkspace(r *Report, workspace string, o Options) bool {
	if !o.Dated {
		return true
	}
	if workspace != o.Workspace {
		r.fail("the file is for workspace %s, and the signer list is for workspace %s: a list vouches only for the passkeys of its own workspace", workspace, o.Workspace)
		return false
	}
	r.proved("the signer list is for workspace %s, the workspace of this file", workspace)
	return true
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// eventTime reads a time for the date and trail checks at the precision the
// audit chain hashes it: to the microsecond. A finer part is not covered by any
// hash, so it must not decide a comparison.
func eventTime(s string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339Nano, s)
	return t.Truncate(time.Microsecond), err
}

// enrolment is one enrolment, fill-in or recovery event of the file.
type enrolment struct {
	seq                  uint64
	at                   time.Time
	UserID               string   `json:"userId"`
	CredentialID         string   `json:"credentialId"`
	PublicKeySHA256      string   `json:"publicKeySha256"`
	EnrolledBy           string   `json:"enrolledBy"`
	EnrolledAt           string   `json:"enrolledAt"`
	RevokedAt            string   `json:"revokedAt"`
	EmergencyAccount     bool     `json:"emergencyAccount"`
	RevokedCredentialIDs []string `json:"revokedCredentialIds"`
	SHA256               string   `json:"sha256"` // a signers.exported event's list hash
}

// enrolledAt is when the event says the passkey was enrolled: a fill-in names
// it, an enrolment event is it.
func (e *enrolment) enrolledAt() time.Time {
	if e.EnrolledAt != "" {
		t, _ := eventTime(e.EnrolledAt)
		return t
	}
	return e.at
}

// trail is what the file's events say about passkeys: the first enrolment
// event, fill-in and revoking recovery of each credential, the enrolment and
// fill-in events that carry a key hash in trail order, the signer lists
// exported (by SHA-256, the first event), whether the file holds every event
// from the first, and the latest event time. Events whose hash does not
// re-compute are left out: the chain check fails them.
type trail struct {
	reg, back, revoked map[string]*enrolment
	hashed             []*enrolment
	exported           map[string]uint64
	whole              bool
	last               time.Time
	through            uint64 // the file holds every event from the first up to this one
}

func readTrail(b Bundle) *trail {
	t := &trail{reg: map[string]*enrolment{}, back: map[string]*enrolment{}, revoked: map[string]*enrolment{}, exported: map[string]uint64{}}
	t.whole = len(b.Events) > 0
	for i, x := range b.Events {
		at, err := eventTime(x.OccurredAt)
		// Worked out from the events, not from what the file says about itself.
		t.whole = t.whole && x.Sequence == uint64(i+1)
		if t.whole {
			t.through = x.Sequence
		}
		if err == nil && at.After(t.last) {
			t.last = at
		}
		if x.Kind != PasskeyRegisteredKind && x.Kind != PasskeyBackfilledKind && x.Kind != PasskeyRecoveryKind && x.Kind != PersonRemovedKind && x.Kind != SignersExportedKind {
			continue
		}
		e := &enrolment{seq: x.Sequence, at: at}
		if want, herr := HashEvent(b.WorkspaceID, x); herr != nil || want != x.Hash || err != nil || json.Unmarshal([]byte(x.Payload), e) != nil {
			continue
		}
		switch x.Kind {
		case PasskeyRegisteredKind:
			if t.reg[e.CredentialID] == nil {
				t.reg[e.CredentialID] = e
				if e.PublicKeySHA256 != "" {
					t.hashed = append(t.hashed, e)
				}
			}
		case PasskeyBackfilledKind:
			if t.back[e.CredentialID] == nil {
				t.back[e.CredentialID] = e
				t.hashed = append(t.hashed, e)
			}
		case SignersExportedKind:
			if t.exported[e.SHA256] == 0 {
				t.exported[e.SHA256] = e.seq
			}
		default:
			// The first recovery that names a credential is the one that revoked it.
			for _, c := range e.RevokedCredentialIDs {
				if t.revoked[c] == nil {
					t.revoked[c] = e
				}
			}
		}
	}
	return t
}

// revocation is when the trail says the credential was revoked, and by which
// event: the recovery that revoked it, or else its fill-in's date.
func (t *trail) revocation(credential string) (uint64, time.Time) {
	if rev := t.revoked[credential]; rev != nil {
		return rev.seq, rev.at
	}
	if back := t.back[credential]; back != nil && back.RevokedAt != "" {
		at, _ := eventTime(back.RevokedAt)
		return back.seq, at
	}
	return 0, time.Time{}
}

// checkDates checks one verified signature against its passkey's entry in a
// forelead-signers-v3 list: the time of its record.signed event (which the
// chain covers, unlike the signature's own signedAt) against the passkey's
// dates in the list and against a revocation the trail shows, and its signer
// against the entry's user ID. It says, never as a failure, when the passkey
// was enrolled by the emergency account or its way of enrolment was worked
// out later or is not known.
func checkDates(r *Report, label phrase, s Signature, k Signer, ev Event, t *trail, m moment) {
	at, err := eventTime(ev.OccurredAt)
	if err != nil {
		r.fail("%s: the time of its record.signed event %d is not a time, so it cannot be checked against when %s's passkey was enrolled", label, ev.Sequence, k.Name)
		return
	}
	if signed, err := eventTime(s.SignedAt); err != nil || !signed.Equal(at) {
		r.fail("%s: the file gives its signing time as %q, and its record.signed event %d was recorded at %s; the event's time is the one the chain covers and the one checked below", label, Clip(s.SignedAt), ev.Sequence, stamp(at))
	}
	if s.SignerID != k.UserID {
		r.fail("%s: the file names user %s as the signer, and the signer list gives this passkey to user %s", label, Clip(s.SignerID), k.UserID)
	}
	enrolled, _ := eventTime(k.EnrolledAt) // validDated checked both
	revoked, _ := eventTime(k.RevokedAt)
	revSeq, revAt := t.revocation(s.Assertion.CredentialID)
	switch {
	case at.Before(enrolled):
		r.fail("%s: made at %s, before %s's passkey was enrolled at %s (signer list); a passkey cannot sign before it exists", label, stamp(at), k.Name, k.EnrolledAt)
	case k.RevokedAt != "" && !at.Before(revoked):
		r.fail("%s: made at %s, at or after %s's passkey was revoked at %s (signer list)", label, stamp(at), k.Name, k.RevokedAt)
	case revSeq != 0 && !at.Before(revAt):
		r.fail("%s: made at %s, at or after %s's passkey was revoked at %s (event %d of this file), whatever the signer list says", label, stamp(at), k.Name, stamp(revAt), revSeq)
	case k.RevokedAt != "":
		r.proved("%s: made at %s, while %s's passkey was in force (enrolled at %s, revoked at %s)", label, stamp(at), k.Name, k.EnrolledAt, k.RevokedAt)
	case m.after(ev.Sequence, at) && ev.Sequence > t.through:
		// A revocation between the list and the signature could be in neither.
		r.proved("%s: made at %s, after %s's passkey was enrolled at %s (signer list)", label, stamp(at), k.Name, k.EnrolledAt)
		r.not("%s: made after the signer list was made (%s), so a revocation after that moment cannot be on the list, and this file does not hold the whole trail through this signature; check it with a list downloaded after the signature", label, m)
	default:
		r.proved("%s: made at %s, while %s's passkey was in force (enrolled at %s, not revoked when the list was made)", label, stamp(at), k.Name, k.EnrolledAt)
	}
	later := phrase("")
	if k.EnrolledByBasis == BasisWorkedOut {
		later = " (worked out later from the audit trail, not recorded at enrolment)"
	}
	switch {
	case k.EnrolledBy == EnrolledByEmergency:
		r.unchecked("%s: made with a passkey enrolled through the emergency account's recovery of %s's passkey%s, not through an invitation or their own recovery; whoever held the emergency account chose when it was enrolled, so ask %s to read out its fingerprint", label, k.Name, later, k.Name)
	case k.EnrolledBy == EnrolledByUnknown:
		r.unchecked("%s: how %s's passkey was enrolled is not known: the audit trail could not settle it (its %s event says why)", label, k.Name, PasskeyBackfilledKind)
	case later != "":
		r.unchecked("%s: %s's passkey was enrolled by %s%s", label, k.Name, phrase(enrolledByText[k.EnrolledBy]), later)
	}
}

// checkEnrolment compares a forelead-signers-v3 list with the enrolment,
// recovery and fill-in events an audit export holds: each listed passkey's
// user, key hash, dates and way of enrolment, the credentials each recovery
// revoked, and every enrolled passkey the list leaves out. What came after
// the list was made cannot be on it: when the file holds the list's own
// signers.exported event that is decided by sequence number, otherwise by the
// exportedAt the list gives.
func checkEnrolment(r *Report, b Bundle, o Options) {
	t := readTrail(b)
	m := listMoment(t, o)
	if m.seq != 0 {
		r.proved("event %d records the export of this signer list (SHA-256 %s): what the trail shows after that event cannot be on it", m.seq, o.ListSHA256)
	} else {
		r.unchecked("when the signer list was made is the list's own word (exportedAt %s): no %s event in this file has its SHA-256; download the list first, make the audit export after it, and give the list as downloaded (a list that was reformatted or edited has another SHA-256)", stamp(o.ListMadeAt), SignersExportedKind)
	}
	switch {
	case o.CopiedThrough == 0:
	case m.seq != 0 && o.CopiedThrough >= m.seq:
		r.fail("the signer list says this workspace is a copy whose trail up to event %d came from the instance it was copied from, yet the list's own export is event %d of that trail: the product cannot make such a list", o.CopiedThrough, m.seq)
	default:
		r.unchecked("the signer list says this workspace is a copy whose trail up to event %d came from the instance it was copied from, a value the product worked out from the time of the export the copy was made from: the passkeys those events enrol stayed there, so this list cannot hold them", o.CopiedThrough)
	}
	listed := map[string]bool{}
	for _, s := range o.Signers {
		listed[s.CredentialID] = true
		compareSigner(r, s, t, m)
	}
	for _, e := range t.hashed {
		if listed[e.CredentialID] || e.EmergencyAccount {
			continue
		}
		listed[e.CredentialID] = true // one line per passkey
		if e.seq <= o.CopiedThrough {
			r.not("event %d enrols passkey %s for user %s before this copy was made, on the instance it was copied from, the signer list says, so the list cannot hold it", e.seq, e.CredentialID, e.UserID)
			continue
		}
		if m.after(e.seq, e.enrolledAt()) {
			r.not("event %d enrols passkey %s for user %s at %s, after the signer list was made (%s), so the list cannot hold it", e.seq, e.CredentialID, e.UserID, stamp(e.enrolledAt()), m)
			continue
		}
		r.fail("event %d enrols passkey %s (key hash %s) for user %s, and the signer list leaves it out", e.seq, e.CredentialID, e.PublicKeySHA256, e.UserID)
	}
}

// listMoment finds the list's own export event in the file by the list's
// SHA-256; without it the moment is the exportedAt the list gives.
func listMoment(t *trail, o Options) moment {
	m := moment{at: o.ListMadeAt}
	if o.ListSHA256 != "" {
		m.seq = t.exported[o.ListSHA256]
	}
	return m
}

// moment is when the signer list was made: its own export event when the
// file holds it (seq), otherwise the exportedAt it gives (at).
type moment struct {
	seq uint64
	at  time.Time
}

// after reports whether an event (its sequence number and the time it gives)
// comes after the list was made.
func (m moment) after(seq uint64, at time.Time) bool {
	if m.seq != 0 {
		return seq > m.seq
	}
	return !m.at.IsZero() && at.After(m.at)
}

func (m moment) String() string {
	if m.seq != 0 {
		return fmt.Sprintf("event %d", m.seq)
	}
	return "exportedAt " + stamp(m.at)
}

// compareSigner compares one listed passkey with its events in the file: its
// enrolment event, its fill-in and the recovery that revoked it.
func compareSigner(r *Report, s Signer, t *trail, m moment) {
	reg, back := t.reg[s.CredentialID], t.back[s.CredentialID]
	who := phrasef("the list's entry for %s (passkey %s)", s.Name, s.CredentialID)
	key, _ := hex.DecodeString(s.PublicKey)
	fp := Fingerprint(key)
	enrolled, _ := eventTime(s.EnrolledAt)
	var wrong, gaps []string
	for _, e := range []*enrolment{reg, back} {
		switch {
		case e == nil:
		case e.EmergencyAccount:
			wrong = append(wrong, string(phrasef("event %d enrols it as the emergency account's own passkey, which never signs and is never on the list", e.seq)))
		case e.UserID != s.UserID:
			wrong = append(wrong, string(phrasef("event %d enrols it for user %s, and the list gives user %s", e.seq, e.UserID, s.UserID)))
		}
		if e != nil && e.PublicKeySHA256 != "" && e.PublicKeySHA256 != fp {
			wrong = append(wrong, string(phrasef("event %d gives key hash %s, and the listed key's hash is %s", e.seq, e.PublicKeySHA256, fp)))
		}
	}
	// What the trail says about the enrolment: a fill-in, or an enrolment event that carries the key hash.
	var from uint64
	var by, basis string
	var at time.Time
	switch {
	case back != nil:
		from, by, basis, at = back.seq, back.EnrolledBy, BasisWorkedOut, back.enrolledAt()
	case reg != nil && reg.PublicKeySHA256 != "":
		from, by, basis, at = reg.seq, reg.EnrolledBy, BasisRecorded, reg.at
	}
	switch {
	case from == 0 && reg != nil:
		gaps = append(gaps, string(phrasef("event %d enrols it, but from before key hashes were recorded, and no %s event for it is in this file", reg.seq, PasskeyBackfilledKind)))
	case from == 0 && t.whole && !enrolled.After(t.last):
		wrong = append(wrong, string(phrasef("no event enrols it, yet this file holds the whole trail up to %s, after the list says it was enrolled (%s)", stamp(t.last), s.EnrolledAt)))
	case from == 0:
		gaps = append(gaps, "no event in this file enrols it")
	default:
		// Every enrolment the product records writes passkey.registered: a
		// fill-in alone, in a trail that would hold that event, is all that
		// says the passkey exists.
		if reg == nil && t.whole && !enrolled.After(t.last) {
			wrong = append(wrong, string(phrasef("no %s event enrols it, yet this file holds the whole trail up to %s; only the fill-in of event %d, written later, says it exists", PasskeyRegisteredKind, stamp(t.last), from)))
		}
		if !at.Equal(enrolled) {
			wrong = append(wrong, string(phrasef("event %d says it was enrolled at %s, and the list says %s", from, stamp(at), s.EnrolledAt)))
		}
		switch {
		case by == "":
			gaps = append(gaps, string(phrasef("event %d does not say how it was enrolled", from)))
		case by != s.EnrolledBy || basis != s.EnrolledByBasis:
			wrong = append(wrong, string(phrasef("event %d says it was enrolled by %s (%s), and the list says %s (%s)", from, by, basis, s.EnrolledBy, s.EnrolledByBasis)))
		}
	}
	// What the trail says about the revocation.
	revFrom, revAt := t.revocation(s.CredentialID)
	listRevoked, _ := eventTime(s.RevokedAt)
	switch {
	case revFrom != 0 && s.RevokedAt == "" && m.after(revFrom, revAt):
		gaps = append(gaps, string(phrasef("event %d revokes it at %s, after the list was made (%s): the list cannot say so, and a signature made with it from then on fails above", revFrom, stamp(revAt), m)))
	case revFrom != 0 && s.RevokedAt == "":
		wrong = append(wrong, string(phrasef("event %d revokes it at %s, and the list does not say it was revoked", revFrom, stamp(revAt))))
	case revFrom != 0 && !revAt.Equal(listRevoked):
		wrong = append(wrong, string(phrasef("event %d revokes it at %s, and the list says %s", revFrom, stamp(revAt), s.RevokedAt)))
	case revFrom == 0 && s.RevokedAt != "":
		gaps = append(gaps, "nothing in this file says when it was revoked")
	}
	switch {
	case len(wrong) > 0:
		r.fail("%s does not match the audit trail: %s", who, phrase(strings.Join(wrong, "; ")))
	case len(gaps) > 0:
		r.not("%s could not be compared with the audit trail in full: %s", who, phrase(strings.Join(gaps, "; ")))
	default:
		revoked := phrase("")
		if s.RevokedAt != "" {
			revoked = phrasef(", revoked at %s (event %d)", s.RevokedAt, revFrom)
		}
		r.proved("%s matches the audit trail: user %s, key hash %s, enrolled at %s by %s (%s, event %d)%s", who, s.UserID, fp, s.EnrolledAt, phrase(enrolledByText[s.EnrolledBy]), s.EnrolledByBasis, from, revoked)
	}
}
