// Package auditexport defines the signed audit export bundle and the offline
// check that re-computes it. CheckWith needs nothing but the bundle and what the
// checker supplies.
//
// It imports nothing but the standard library and sigverify: cmd/forelead-verify
// is built from it for people outside Forelead, and that command's tests keep
// the import list and check that no network entry point is reachable.
package auditexport

import (
	"bytes"
	"cmp"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"

	"github.com/forelead-ai/forelead-verify/internal/sigverify"
)

const Format = "forelead-audit-export-v1"

// SignersFormat names the trusted signer list a checker brings from outside the export.
// SignersFormatV2 is the same list with the instance keys that sign change
// bundles; a checker from before it refuses a v2 list.
// SignersFormatV3 is v2 made by the product from passkey enrolment, with the
// workspace and each passkey's dates (signers.go).
const (
	SignersFormat   = "forelead-signers-v1"
	SignersFormatV2 = "forelead-signers-v2"
	SignersFormatV3 = "forelead-signers-v3"
)

type Selection struct {
	From *time.Time `json:"from,omitempty"` // inclusive
	To   *time.Time `json:"to,omitempty"`   // exclusive
	IDs  []string   `json:"ids,omitempty"`  // task or record ids
}

type Event struct {
	Sequence   uint64 `json:"sequence"`
	OccurredAt string `json:"occurredAt"`
	Kind       string `json:"kind"`
	Payload    string `json:"payload"` // the exact text that was hashed
	PrevHash   string `json:"prevHash"`
	Hash       string `json:"hash"`
}

type Record struct {
	RecordID    string `json:"recordId"`
	Version     int    `json:"version"`
	ContentHash string `json:"contentHash"`
	Canonical   string `json:"canonicalJson"`
}

type Signature struct {
	SignatureID string              `json:"signatureId"`
	RecordID    string              `json:"recordId"`
	Version     int                 `json:"version"`
	ContentHash string              `json:"contentHash"`
	SignerID    string              `json:"signerId"`
	PrintedName string              `json:"printedName"`
	Meaning     string              `json:"meaning"`
	SignedAt    string              `json:"signedAt"`
	Assertion   sigverify.Assertion `json:"assertion"`
}

type Head struct {
	Sequence uint64 `json:"sequence"`
	Hash     string `json:"hash"`
}

type Bundle struct {
	Format        string      `json:"format"`
	WorkspaceID   string      `json:"workspaceId"`
	ExportedAt    string      `json:"exportedAt"`
	Selection     Selection   `json:"selection"`
	Contiguous    bool        `json:"contiguous"` // true: every sequence from firstSequence to lastSequence is present
	FirstSequence uint64      `json:"firstSequence"`
	LastSequence  uint64      `json:"lastSequence"`
	ChainHead     Head        `json:"chainHead"` // the workspace chain head when the export was made
	Events        []Event     `json:"events"`
	Records       []Record    `json:"records"`
	Signatures    []Signature `json:"signatures"`

	SettingAtStart *SettingAtStart `json:"settingAtStart,omitempty"`
}

type SettingAtStart struct {
	Event     Event     `json:"event"`
	Record    Record    `json:"record"`
	Signature Signature `json:"signature"`
}

// Signer is one trusted passkey. CredentialID and PublicKey are lowercase hex,
// as in an export's signature assertion. The other fields are set in a
// forelead-signers-v3 list only: the user ID of the person the passkey belongs
// to (an opaque ID, never an e-mail address), when the passkey was enrolled
// and revoked (RFC 3339, UTC), how it was enrolled (EnrolledBy*), and whether
// that was recorded at enrolment or worked out later from the audit trail
// (Basis*).
type Signer struct {
	Name            string `json:"name"`
	UserID          string `json:"userId,omitempty"`
	CredentialID    string `json:"credentialId"`
	PublicKey       string `json:"publicKey"`
	EnrolledAt      string `json:"enrolledAt,omitempty"`
	RevokedAt       string `json:"revokedAt,omitempty"`
	EnrolledBy      string `json:"enrolledBy,omitempty"`
	EnrolledByBasis string `json:"enrolledByBasis,omitempty"`
}

// SignerList is the -signers file. Unverified is set only on a list printed from
// an export; ParseSigners refuses it until the owner has reviewed the list and
// deleted that line. WorkspaceID, ExportedAt and CopiedThrough are set in a
// forelead-signers-v3 list only; CopiedThrough, on a list made on a workspace
// copy, is the last event of the trail the copy brought from its source.
type SignerList struct {
	Format        string        `json:"format"`
	Unverified    string        `json:"unverified,omitempty"`
	WorkspaceID   string        `json:"workspaceId,omitempty"`
	ExportedAt    string        `json:"exportedAt,omitempty"`
	CopiedThrough uint64        `json:"copiedThrough,omitempty"`
	Signers       []Signer      `json:"signers"`
	InstanceKeys  []InstanceKey `json:"instanceKeys,omitempty"` // forelead-signers-v2 and v3 only
}

// InstanceKey is the public half of a key an instance signs change bundles
// with. It is a role, never a person: it has no name field, so no report line
// can print it as one. Origin is the address of the instance the key belongs
// to; PublicKey is 32 bytes of Ed25519 key in lowercase hex.
type InstanceKey struct {
	Role      string `json:"role"`
	Origin    string `json:"origin"`
	PublicKey string `json:"publicKey"`
}

// Options are what the checker brings from outside the file.
type Options struct {
	RPID, Origin string
	Signers      []Signer // nil: signer keys are taken from the file
	InstanceKeys []InstanceKey
	// Dated is a forelead-signers-v3 list: the file must be of Workspace,
	// each signature's time is checked against its passkey's dates, and an
	// audit export's enrolment events are compared with the list. The list's
	// moment is its own signers.exported event, found by ListSHA256 (the
	// SHA-256 of the list's bytes as given, lowercase hex), when the file holds
	// it; otherwise ListMadeAt, the list's own word.
	Dated      bool
	Workspace  string
	ListMadeAt time.Time
	ListSHA256 string
	// CopiedThrough: the list says the workspace is a copy whose trail up to
	// this event came from its source, which kept those passkeys.
	CopiedThrough uint64
	Head          *Head       // nil: the end of the trail is not anchored; Sequence 0 matches the hash alone
	Heads         []SavedHead // the heads the owner saved over time (-heads); nil when none were given
	// foreign: the list is for another workspace, so its dates are not used.
	foreign bool
}

// Report says what the check proved and what it could not. Failures mean the
// bundle is not what Forelead recorded; NotProved (which includes everything
// not anchored) is not a failure. NotChecked says what no check here covers; it
// is never a failure and strict checking does not count it. Lines holds every
// result in report order.
type Report struct {
	Proved, NotProved, Failures, NotChecked []string
	Lines                                   []Line
	group                                   string
}

// Line is one check. Status is PASS, FAIL, NOT PROVED (data missing), NOT
// ANCHORED (nothing outside the file to compare with) or NOT CHECKED (something
// this kind of file cannot show at all). Text is Printable.
type Line struct{ Group, Status, Text string }

// add formats one line. Every argument goes through Clip unless it is a phrase
// (text this package composed from clipped values) or a number, and the whole
// line has its whitespace runs collapsed, so padding in a value from the file
// cannot wrap into what looks like a report line of its own.
func (r *Report) add(status string, list *[]string, f string, a ...any) {
	t := strings.Join(strings.Fields(Printable(string(phrasef(f, a...)))), " ")
	*list = append(*list, t)
	r.Lines = append(r.Lines, Line{r.group, status, t})
}
func (r *Report) fail(f string, a ...any)       { r.add("FAIL", &r.Failures, f, a...) }
func (r *Report) proved(f string, a ...any)     { r.add("PASS", &r.Proved, f, a...) }
func (r *Report) not(f string, a ...any)        { r.add("NOT PROVED", &r.NotProved, f, a...) }
func (r *Report) unanchored(f string, a ...any) { r.add("NOT ANCHORED", &r.NotProved, f, a...) }
func (r *Report) unchecked(f string, a ...any)  { r.add("NOT CHECKED", &r.NotChecked, f, a...) }

// phrase is text composed by phrasef; add and phrasef do not clip it again.
type phrase string

func phrasef(f string, a ...any) phrase {
	v := make([]any, len(a))
	for i, x := range a {
		switch x := x.(type) {
		case phrase:
			v[i] = string(x)
		case int, uint64, float64, bool:
			v[i] = x
		case error:
			v[i] = Clip(x.Error())
		default:
			v[i] = Clip(fmt.Sprint(x))
		}
	}
	return phrase(fmt.Sprintf(f, v...))
}

const maxValue = 120

// maxHex is longer than any real hex value: a passkey credential id, the
// longest, is at most 1023 bytes.
const maxHex = 2048

// Clip makes a value from an untrusted file fit for one report line: Printable,
// whitespace runs collapsed to one space, trimmed, and cut to maxValue runes with
// a visible marker. Hex (hashes, keys, credential ids) is kept whole up to
// maxHex: it cannot hold spaces or words, and the reader may need it whole to
// compare. Longer hex is no real value and is cut like any other text.
func Clip(s string) string {
	s = strings.Join(strings.Fields(Printable(s)), " ")
	if _, err := hex.DecodeString(s); err == nil && len(s) <= maxHex {
		return s
	}
	if r := []rune(s); len(r) > maxValue {
		return string(r[:maxValue]) + "…(cut)"
	}
	return s
}

// Printable escapes control, format and line-separator characters (terminal
// escape sequences, newlines, bidi overrides) as \uXXXX, so text taken from an
// untrusted file cannot drive the terminal or forge report lines. The escapes
// are valid JSON, so a JSON document stays the same document line by line.
func Printable(s string) string {
	var b strings.Builder
	for _, c := range strings.ToValidUTF8(s, "�") {
		if !unicode.In(c, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) {
			b.WriteRune(c)
			continue
		}
		for _, u := range utf16.Encode([]rune{c}) {
			fmt.Fprintf(&b, `\u%04x`, u)
		}
	}
	return b.String()
}

// CheckWith re-computes the chain and verifies every signature assertion using only
// the bundle and o. The relying party and origin come from the verifier, not the
// bundle; a signer list and a chain head published by the owner mean keys and the
// end of the trail are not taken on trust.
func CheckWith(raw []byte, o Options) Report {
	r := Report{group: "signer list"}
	if !validOptions(&r, o) {
		return r
	}
	r.group = "file format"
	if isChange(raw) {
		checkChange(&r, raw, o)
		return r
	}
	b, env, err := readExport(raw)
	if err != nil {
		r.fail("%v", phrase(err.Error()))
		return r
	}
	checkExport(&r, b, o, nil, env)
	return r
}

// validOptions fails the check when the signer list given is not one.
func validOptions(r *Report, o Options) bool {
	err := validSigners(o.Signers)
	if err == nil {
		err = validInstanceKeys(o.InstanceKeys)
	}
	if err == nil && o.Dated {
		err = validDated(o.Workspace, o.Signers)
	}
	if err != nil {
		r.fail("%v", phrase(err.Error()))
	}
	return err == nil
}

// checkExport checks an audit export read from one file, with env its envelope
// when signed, or joined from the files of an export made in parts.
func checkExport(r *Report, b Bundle, o Options, parts []part, env *ChangeEnvelope) {
	r.proved("a %s file for workspace %s: %d events, %d record versions, %d signatures", b.Format, b.WorkspaceID, len(b.Events), len(b.Records), len(b.Signatures))
	if parts == nil {
		checkFormat(r, "the file", b)
	}
	for _, p := range parts {
		checkFormat(r, phrase(p.name), p.b)
	}
	o.foreign = !checkWorkspace(r, b.WorkspaceID, o)
	r.group = "instance signature"
	signed := env != nil || slices.ContainsFunc(parts, func(p part) bool { return p.env != nil })
	if !signed || parts == nil {
		checkSeal(r, "", env, o, false)
	} else {
		for _, p := range parts {
			checkSeal(r, phrase(p.name), p.env, o, true)
		}
	}
	if signed {
		operatorLine(r)
	}
	r.group = "audit trail"
	checkChain(r, b, o.Head, o.Heads, false)
	if parts != nil {
		checkParts(r, b, parts)
	}
	b = withStart(r, b)
	r.group = "records"
	content := checkRecords(r, b)
	r.group = "signatures"
	verified := checkSignatures(r, b, content, o)
	r.group = "who may sign a merge"
	checkSignerRule(r, b, verified, parts, o)
	if o.Dated && !o.foreign {
		r.group = "signer list and trail"
		checkEnrolment(r, b, o)
	}
}

func parse(raw []byte) (Bundle, error) {
	var b Bundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return b, fmt.Errorf("the file is not a valid audit export: %s", Clip(err.Error()))
	}
	if err := newerFormat(raw); err != nil {
		return b, err
	}
	if b.Format != Format && b.Format != FormatV2 {
		return b, fmt.Errorf("unknown export format %q (this checker reads %s)", Clip(b.Format), Format)
	}
	return b, nil
}

// HashEvent is the hash of one audit event of workspace's chain: SHA-256 over
// length-prefixed fields, so distinct events cannot run together into the same
// bytes, with the time at the microsecond the product stores. It must give the
// hash the product wrote when it recorded the event; the product's tests keep
// its own copy equal to this one.
func HashEvent(workspace string, x Event) (string, error) {
	at, err := time.Parse(time.RFC3339Nano, x.OccurredAt)
	if err != nil || workspace == "" || x.Sequence == 0 || x.Kind == "" || at.IsZero() {
		return "", errors.New("incomplete audit event")
	}
	h := sha256.New()
	var n [8]byte
	for _, v := range []string{"forelead-audit-v1", workspace, at.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano), x.Kind, x.Payload, x.PrevHash} {
		binary.BigEndian.PutUint64(n[:], uint64(len(v)))
		h.Write(n[:])
		io.WriteString(h, v)
	}
	binary.BigEndian.PutUint64(n[:], x.Sequence)
	h.Write(n[:])
	return hex.EncodeToString(h.Sum(nil)), nil
}

// checkChain re-computes the events. pick is a change bundle's trail: a pick of
// events with gaps by design, so nothing is said about gaps, the start or the
// end, and only an event past the reported chain head is wrong.
func checkChain(r *Report, b Bundle, head *Head, heads []SavedHead, pick bool) {
	if len(b.Events) == 0 {
		r.not("the export holds no events, so no chain was checked")
		if head != nil {
			r.fail("the export holds no events, so it cannot reach the head you gave")
		}
		checkSavedHeads(r, b, heads, false)
		return
	}
	hashed, links, broken := 0, 0, false
	var prevSeq uint64
	var prevHash string
	for i, x := range b.Events {
		if want, err := HashEvent(b.WorkspaceID, x); err != nil || want != x.Hash {
			r.fail("event %d (%s): its contents do not match its hash, so it was changed after it was recorded", x.Sequence, x.Kind)
		} else {
			hashed++
		}
		if i > 0 {
			switch {
			case x.Sequence <= prevSeq:
				r.fail("event %d is out of order after event %d", x.Sequence, prevSeq)
			case x.Sequence == prevSeq+1:
				if x.PrevHash != prevHash {
					r.fail("event %d does not link to event %d: the chain is broken between them", x.Sequence, prevSeq)
					broken = true
				} else {
					links++
				}
			case b.Contiguous:
				r.fail("events %d to %d are missing from the middle of the export", prevSeq+1, x.Sequence-1)
			case pick:
			default:
				r.not("events %d to %d are not in this export, so the chain between %d and %d is not shown", prevSeq+1, x.Sequence-1, prevSeq, x.Sequence)
			}
		}
		prevSeq, prevHash = x.Sequence, x.Hash
	}
	if hashed == len(b.Events) {
		r.proved("%d of %d events: each hash was re-computed from the event's own contents", hashed, len(b.Events))
	}
	if !broken {
		r.proved("%d links between neighbouring events checked", links)
	}
	if pick {
		for _, x := range b.Events {
			if x.Sequence > b.ChainHead.Sequence || x.Sequence == b.ChainHead.Sequence && x.Hash != b.ChainHead.Hash {
				r.fail("event %d does not fit the end of the trail the bundle reports (event %d, hash %s)", x.Sequence, b.ChainHead.Sequence, b.ChainHead.Hash)
			}
		}
		return
	}

	first, last := b.Events[0], b.Events[len(b.Events)-1]
	switch {
	case first.Sequence == 1 && first.PrevHash == "":
		r.proved("the export starts at the first event of the workspace chain")
	case first.Sequence == 1:
		r.fail("event 1 claims an earlier event, but a chain starts empty")
	default:
		r.unanchored("chain start not anchored: the export begins at event %d and nothing here proves what came before it", first.Sequence)
	}
	switch {
	case last.Sequence > b.ChainHead.Sequence:
		r.fail("the export holds event %d but says the chain ended at %d", last.Sequence, b.ChainHead.Sequence)
	case last.Sequence == b.ChainHead.Sequence && last.Hash != b.ChainHead.Hash:
		r.fail("the last event does not match the chain head hash in the export")
	case last.Sequence == b.ChainHead.Sequence:
		r.proved("the export ends at the chain head it reports (event %d)", last.Sequence)
	default:
		r.not("events after %d (up to %d) are not in this export", last.Sequence, b.ChainHead.Sequence)
	}
	if b.Contiguous && b.FirstSequence != 0 && (first.Sequence != b.FirstSequence || last.Sequence != b.LastSequence) {
		r.fail("the export says it covers events %d to %d but holds %d to %d", b.FirstSequence, b.LastSequence, first.Sequence, last.Sequence)
	}
	if head != nil || len(heads) == 0 {
		checkHead(r, b.Events, head)
	}
	checkSavedHeads(r, b, heads, head == nil)
}

// checkSavedHeads compares the trail with each head the owner saved, each on
// its own and reported in sequence order. end (no -head was given) adds the
// line on the end of the trail that checkHead gives otherwise.
func checkSavedHeads(r *Report, b Bundle, heads []SavedHead, end bool) {
	if len(heads) == 0 {
		return
	}
	heads = slices.Clone(heads)
	slices.SortStableFunc(heads, func(x, y SavedHead) int { return cmp.Compare(x.Sequence, y.Sequence) })
	bySeq := map[uint64][]string{}
	for _, x := range b.Events {
		bySeq[x.Sequence] = append(bySeq[x.Sequence], x.Hash)
	}
	var newest, matched uint64
	for i := 0; i < len(heads); {
		h, same := heads[i], i
		for i < len(heads) && heads[i].Sequence == h.Sequence {
			i++
		}
		newest = h.Sequence
		// The same head twice is one head (the first line's note); two hashes for one event cannot both be on a chain.
		if k := slices.IndexFunc(heads[same:i], func(x SavedHead) bool { return x.Hash != h.Hash }); k >= 0 {
			r.fail("the list of saved heads gives event %d two different hashes, %s and %s: one chain cannot hold both, so at least one of them is not a head of this workspace's trail", h.Sequence, savedText(h), savedText(heads[same+k]))
			continue
		}
		hashes := bySeq[h.Sequence]
		other := slices.IndexFunc(hashes, func(x string) bool { return x != h.Hash })
		switch {
		case other >= 0:
			r.fail("event %d has hash %s, but you saved %s as a head: the trail was rewritten after that head was saved, or this list is for another workspace", h.Sequence, hashes[other], savedText(h))
		case len(hashes) > 0:
			r.proved("event %d matches the head you saved, %s", h.Sequence, savedText(h))
			matched = h.Sequence
		case h.Sequence > b.ChainHead.Sequence:
			r.fail("you saved %s as a head, but this export says the trail ended at event %d, before it: the trail was cut or rewritten, or this export is older than that head; make a new export", savedText(h), b.ChainHead.Sequence)
		case h.Sequence == b.ChainHead.Sequence && h.Hash != b.ChainHead.Hash:
			r.fail("this export says the trail ended at event %d with hash %s, but you saved %s as a head: the trail was rewritten after that head was saved, or this list is for another workspace", h.Sequence, b.ChainHead.Hash, savedText(h))
		case len(b.Events) == 0:
			r.not("the head you saved, %s, is not in this export, so the trail could not be compared with it", savedText(h))
		case h.Sequence < b.Events[0].Sequence:
			r.not("the head you saved, %s, comes before this export's first event (event %d), so the trail could not be compared with it", savedText(h), b.Events[0].Sequence)
		case h.Sequence < b.Events[len(b.Events)-1].Sequence:
			r.not("the head you saved, %s, falls in a gap of this export, so the trail could not be compared with it", savedText(h))
		default:
			r.not("the head you saved, %s, comes after this export's last event (event %d) and not after the end of the trail it reports (event %d), so the trail could not be compared with it", savedText(h), b.Events[len(b.Events)-1].Sequence, b.ChainHead.Sequence)
		}
	}
	if !end || len(b.Events) == 0 {
		return
	}
	last := b.Events[len(b.Events)-1]
	switch {
	case matched == 0:
		r.unanchored("end of the trail not anchored: no head you saved is an event in this export, so newer events could have been cut off")
	case matched < last.Sequence:
		r.unanchored("events %d to %d come after the newest head you saved that this export holds (event %d), so nothing outside the file vouches for them", matched+1, last.Sequence, matched)
	// Otherwise the file's last event is a saved head. The trail ends there only when
	// the export says so itself and no newer head was saved; the other lines say the rest.
	case matched == newest && last.Sequence == b.ChainHead.Sequence && last.Hash == b.ChainHead.Hash:
		r.proved("the trail ends at the newest head you saved (event %d)", last.Sequence)
	}
}

// savedText names a saved head the way the owner wrote it, with the rest of
// its line: the list's own words, repeated and never trusted.
func savedText(h SavedHead) phrase {
	if h.Note == "" {
		return phrasef("%d:%s", h.Sequence, h.Hash)
	}
	return phrasef("%d:%s (the list's note: %q)", h.Sequence, h.Hash, h.Note)
}

// checkHead compares the trail with a head reference from outside the file.
func checkHead(r *Report, events []Event, head *Head) {
	last := events[len(events)-1]
	if head == nil {
		r.unanchored("end of the trail not anchored: the export's own chain head is all there is, so newer events could have been cut off; give -head with the head the owner published")
		return
	}
	for _, x := range events {
		switch {
		case head.Sequence != 0 && x.Sequence == head.Sequence && x.Hash != head.Hash:
			r.fail("event %d has hash %s, but the head you gave says %s: the trail was rewritten", x.Sequence, x.Hash, head.Hash)
		case x.Hash != head.Hash || head.Sequence != 0 && x.Sequence != head.Sequence:
			continue
		case x.Sequence == last.Sequence:
			r.proved("the trail ends at the head you gave (event %d, hash %s)", x.Sequence, x.Hash)
		default:
			r.proved("event %d matches the head you gave", x.Sequence)
			r.unanchored("events %d to %d come after the head you gave, so nothing outside the file vouches for them", x.Sequence+1, last.Sequence)
		}
		return
	}
	if head.Sequence != 0 && head.Sequence < last.Sequence {
		r.not("event %d, the head you gave, is not in this export, so the trail could not be compared with it", head.Sequence)
		return
	}
	r.fail("the trail ends at event %d (hash %s), but the head you gave is %s: events were cut off the end or the trail was rewritten", last.Sequence, last.Hash, headText(*head))
}

func headText(h Head) phrase {
	if h.Sequence == 0 {
		return phrasef("hash %s", h.Hash)
	}
	return phrasef("event %d (hash %s)", h.Sequence, h.Hash)
}

// checkRecords verifies each record's content hash. It returns, for each
// "recordId/version/contentHash" in the export, whether the content has that hash.
func checkRecords(r *Report, b Bundle) map[string]bool {
	content, seen, ok := map[string]bool{}, map[string]bool{}, 0
	for _, rec := range b.Records {
		v := fmt.Sprintf("%s/%d", rec.RecordID, rec.Version)
		if seen[v] {
			r.fail("record %s version %d appears more than once in the export", rec.RecordID, rec.Version)
			continue
		}
		seen[v] = true
		sum := sha256.Sum256([]byte(rec.Canonical))
		match := hex.EncodeToString(sum[:]) == rec.ContentHash
		content[v+"/"+rec.ContentHash] = match
		if !match {
			r.fail("record %s version %d: its content does not match its content hash", rec.RecordID, rec.Version)
		} else {
			ok++
		}
	}
	if ok > 0 && ok == len(b.Records) {
		r.proved("%d record versions: content hash re-computed from the content", ok)
	}
	return content
}

// checkSignatures returns the ids of the signatures whose passkey proof verified.
func checkSignatures(r *Report, b Bundle, content map[string]bool, o Options) map[string]bool {
	verified := map[string]bool{}
	events := map[string]map[string]any{}
	times := map[string]Event{} // each signature's record.signed event, whose time the date rules judge
	var signed []map[string]any
	for _, e := range b.Events {
		var p map[string]any
		if e.Kind != "record.signed" || json.Unmarshal([]byte(e.Payload), &p) != nil {
			continue
		}
		id, _ := p["signatureId"].(string)
		switch {
		case id == "":
		case events[id] != nil:
			r.fail("signature %s is named by more than one record.signed event (again in event %d)", id, e.Sequence)
		default:
			events[id] = p
			times[id] = e
			signed = append(signed, p)
		}
	}
	dated := o.Dated && !o.foreign
	var t *trail
	var m moment
	if dated {
		t = readTrail(b)
		m = listMoment(t, o)
	}
	listed := map[string]Signer{}
	for _, s := range o.Signers {
		listed[s.CredentialID] = s
	}
	approved, bundled := map[string]bool{}, map[string]bool{}
	for _, s := range b.Signatures {
		label := phrasef("signature %s: record %s version %d, %q", s.SignatureID, s.RecordID, s.Version, Clip(s.Meaning))
		if bundled[s.SignatureID] {
			r.fail("%s: another signature in the export has the same id", label)
			continue
		}
		bundled[s.SignatureID] = true
		key := fmt.Sprintf("%s/%d/%s", s.RecordID, s.Version, s.ContentHash)
		approved[key] = true
		matches, have := content[key]
		if !have {
			r.fail("%s: the record version it signs is not in the export", label)
			continue
		}
		p := events[s.SignatureID]
		if p == nil || p["recordId"] != s.RecordID || p["contentHash"] != s.ContentHash || p["version"] != float64(s.Version) {
			r.fail("%s: no matching record.signed event in the exported audit chain", label)
			if dated {
				r.not("%s: its signing time %q is the file's own word: no record.signed event in the chain carries it, so it was not checked against the passkey's dates", label, Clip(s.SignedAt))
			}
			continue
		}
		if !matches {
			r.fail("%s: it signs content hash %s, and the record content in this file does not have that hash, so the signed content is not the content in this file", label, s.ContentHash)
			continue
		}
		meaning, closes := phrase("with this meaning"), p["afterMerge"] != nil
		if closes {
			label += ", closed after the merge"
			meaning = closingWords(p["afterMerge"])
		}
		var signer Signer
		ok := false
		if s.Assertion.CredentialID != "" {
			signer, ok = listed[s.Assertion.CredentialID]
		}
		if o.Signers != nil && !ok && s.Assertion.Assertion != "" {
			r.fail("%s: signed with credential %s, which is not in the signer list", label, s.Assertion.CredentialID)
			continue
		}
		// Only a PASS names a person from the list: anything else proves nothing about who signed.
		called, pinned := phrasef("the export calls the signer %q", Clip(s.PrintedName)), ""
		if ok {
			pinned = signer.PublicKey
		}
		x := sigverify.Export{Event: s.Assertion}
		x.Signature.SignatureID, x.Signature.RecordID, x.Signature.Version, x.Signature.ContentHash, x.Signature.Meaning = s.SignatureID, s.RecordID, s.Version, s.ContentHash, s.Meaning
		err := sigverify.Verify(x, o.RPID, o.Origin, pinned)
		if signs, approves := closesTask(s); err == nil && (signs != closes || closes == approves || closes && s.Meaning != "merge:approved") {
			if signs && !closes {
				r.fail("%s: the passkey signed that it closes the task after the merge, and the trail says it approves the merge", label)
			} else {
				r.fail("%s: the trail says it closes the task after the merge, and the passkey did not sign that", label)
			}
			continue
		}
		switch {
		case err == nil && ok:
			verified[s.SignatureID] = !closes
			who := phrasef("signed by %s (signer list)", signer.Name)
			if s.PrintedName != signer.Name {
				who += "; " + phrase(strings.Replace(string(called), "the signer", "this signer", 1))
			}
			r.proved("%s, %s: the passkey assertion signs content hash %s of this record version %s, for relying party %s at %s", label, who, s.ContentHash, meaning, o.RPID, o.Origin)
			if dated {
				checkDates(r, label, s, signer, times[s.SignatureID], t, m)
			}
		case err == nil:
			verified[s.SignatureID] = !closes
			r.proved("%s, %s: the passkey assertion signs content hash %s of this record version %s, for relying party %s at %s", label, called, s.ContentHash, meaning, o.RPID, o.Origin)
		case errors.Is(err, sigverify.ErrNotVerifiable):
			if ok {
				called = phrasef("the credential id is the one the signer list gives for %s, but nothing could be checked", signer.Name)
			}
			r.not("%s, %s: the passkey proof is missing from the file (expected for signatures made before assertions were stored, and also what a file looks like after someone removed it), so the record, version, meaning and signer on this line come from the file alone", label, called)
		case errors.Is(err, sigverify.ErrKeyNotPinned):
			r.fail("%s: signed with a different key from the one the signer list gives for %s", label, signer.Name)
		default:
			if ok {
				called = phrasef("credential listed for %s", signer.Name)
			}
			r.fail("%s, %s: %v", label, called, err)
		}
	}
	for _, p := range signed {
		if id := p["signatureId"].(string); !bundled[id] {
			r.fail("the audit trail records signature %s on record %v version %v, but the export leaves that signature out", id, p["recordId"], p["version"])
		}
	}
	for _, rec := range b.Records {
		if !approved[fmt.Sprintf("%s/%d/%s", rec.RecordID, rec.Version, rec.ContentHash)] {
			r.fail("record %s version %d: no signature in the export signs it, yet records are exported only for their signatures", rec.RecordID, rec.Version)
		}
	}
	if len(b.Signatures) > 0 && o.Signers == nil {
		r.unanchored("signer keys and names were taken from the file: a forged file can carry its own keys and any name; give -signers with the list the owner published")
	}
	switch {
	case len(b.Signatures) == 0 || o.Signers == nil:
	case o.foreign:
		r.unchecked("each signature's time against its passkey's dates, and the signer list against the audit trail: the list is for another workspace (the FAIL above), so its dates say nothing about this file")
	case o.Dated:
		r.unchecked("each signature's time is the time of its record.signed event, the server's clock when the signature was recorded, and the date checks above rest on it: nothing in the file proves that time from outside the instance")
	default:
		r.unchecked("the signer list has no dates (a %s or %s list), so no signature's time was checked against when its passkey was enrolled or revoked; a %s list from the product has them", SignersFormat, SignersFormatV2, SignersFormatV3)
	}
	return verified
}

// ParseSigners reads a -signers file. It refuses unknown fields, duplicate
// credentials, empty names, keys that are not lowercase hex, a list still
// marked unverified, instance keys in a forelead-signers-v1 list, and the
// workspace or any date in a list that is not forelead-signers-v3. Signers
// must not be empty in any format, so a list of instance keys alone cannot
// switch passkey pinning off.
func ParseSigners(raw []byte) (SignerList, error) {
	var l SignerList
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&l); err != nil {
		return SignerList{}, fmt.Errorf("signer list: %s", Clip(err.Error()))
	}
	if _, err := d.Token(); err != io.EOF {
		return SignerList{}, errors.New("signer list: extra data after the list")
	}
	switch {
	case l.Format != SignersFormat && l.Format != SignersFormatV2 && l.Format != SignersFormatV3:
		return SignerList{}, fmt.Errorf("signer list: format is %q, want %s, %s or %s", Clip(l.Format), SignersFormat, SignersFormatV2, SignersFormatV3)
	case l.Unverified != "":
		return SignerList{}, errors.New(`signer list: it was copied from an export and is still marked "unverified"; the owner must check each key and delete that line first`)
	case len(l.Signers) == 0:
		return SignerList{}, errors.New("signer list: no signers")
	case l.Format == SignersFormat && l.InstanceKeys != nil:
		return SignerList{}, fmt.Errorf("signer list: instanceKeys need format %s or %s", SignersFormatV2, SignersFormatV3)
	case l.Format != SignersFormatV3 && hasV3Fields(raw):
		return SignerList{}, fmt.Errorf("signer list: workspaceId, exportedAt, copiedThrough, the user IDs and the enrolment dates need format %s", SignersFormatV3)
	}
	if l.Format == SignersFormatV3 {
		made, err := time.Parse(time.RFC3339Nano, l.ExportedAt)
		if err != nil {
			return SignerList{}, errors.New("signer list: exportedAt must be an RFC 3339 time")
		}
		if err := validDated(l.WorkspaceID, l.Signers); err != nil {
			return SignerList{}, err
		}
		for i, s := range l.Signers {
			for _, d := range []string{s.EnrolledAt, s.RevokedAt} {
				if at, _ := time.Parse(time.RFC3339Nano, d); at.After(made) {
					return SignerList{}, fmt.Errorf("signer list: signer %d (%q): a date after exportedAt, when the list says it was made", i+1, Clip(s.Name))
				}
			}
		}
	}
	if err := validSigners(l.Signers); err != nil {
		return SignerList{}, err
	}
	if err := validInstanceKeys(l.InstanceKeys); err != nil {
		return SignerList{}, err
	}
	return l, nil
}

// validInstanceKeys holds each entry to its shape: the one role, an origin, and
// 32 bytes of key in lowercase hex, listed once.
func validInstanceKeys(list []InstanceKey) error {
	seen := map[string]bool{}
	for i, k := range list {
		v, err := hex.DecodeString(k.PublicKey)
		switch {
		case k.Role != InstanceRole:
			return fmt.Errorf("signer list: instance key %d has role %q, and the only role is %q", i+1, Clip(k.Role), InstanceRole)
		case strings.TrimSpace(k.Origin) == "":
			return fmt.Errorf("signer list: instance key %d has no origin", i+1)
		case err != nil || len(v) != ed25519.PublicKeySize || k.PublicKey != strings.ToLower(k.PublicKey):
			return fmt.Errorf("signer list: instance key %d: publicKey must be 64 lowercase hex characters", i+1)
		case seen[k.PublicKey]:
			return fmt.Errorf("signer list: instance key %s is listed twice", k.PublicKey)
		}
		seen[k.PublicKey] = true
	}
	return nil
}

// validSigners refuses entries that could switch key pinning off: empty or
// non-hex credential ids and keys, duplicates, and empty names.
func validSigners(list []Signer) error {
	seen := map[string]bool{}
	for i, s := range list {
		if strings.TrimSpace(s.Name) == "" {
			return fmt.Errorf("signer list: signer %d has no name", i+1)
		}
		for _, h := range []string{s.CredentialID, s.PublicKey} {
			if v, err := hex.DecodeString(h); err != nil || len(v) == 0 || h != strings.ToLower(h) {
				return fmt.Errorf("signer list: signer %d (%q): credentialId and publicKey must be lowercase hex", i+1, Clip(s.Name))
			}
		}
		if seen[s.CredentialID] {
			return fmt.Errorf("signer list: credential %s is listed twice", s.CredentialID)
		}
		seen[s.CredentialID] = true
	}
	return nil
}

// ExportSigners lists the passkeys an export's signatures name, in the -signers
// format, marked unverified: the names and keys come from the export itself.
//
// For a change bundle the list is a forelead-signers-v2 one that also names
// the key the bundle says signed it, as the instance role; the owner compares
// that key with the one the instance logs when it starts.
func ExportSigners(raw []byte) (SignerList, error) {
	l := SignerList{Format: SignersFormat, Signers: []Signer{},
		Unverified: "UNVERIFIED: copied from an export, so it proves nothing yet. The owner checks each key against the enrolled passkeys, then deletes this line and publishes the list."}
	var signatures []Signature
	if isChange(raw) {
		env, p, err := parseChange(raw)
		if err != nil {
			return SignerList{}, err
		}
		if !instanceSigned(env) {
			return SignerList{}, errors.New("the bundle is not what the instance key in it signed, so no list is made from it")
		}
		l.Format, l.InstanceKeys, signatures = SignersFormatV2, []InstanceKey{{Role: InstanceRole, Origin: p.Origin, PublicKey: env.InstanceSignature.PublicKey}}, p.Signatures
	} else {
		b, env, err := readExport(raw)
		if err != nil {
			return SignerList{}, err
		}
		if env != nil && !instanceSigned(*env) {
			return SignerList{}, errors.New("the export is not what the instance key in it signed, so no list is made from it")
		}
		signatures = b.Signatures
		if b.SettingAtStart != nil {
			signatures = append(signatures, b.SettingAtStart.Signature)
		}
	}
	keys := map[string]string{}
	for _, s := range signatures {
		a := s.Assertion
		if a.CredentialID == "" || a.PublicKey == "" {
			continue
		}
		if k, ok := keys[a.CredentialID]; ok {
			if k != a.PublicKey {
				return SignerList{}, fmt.Errorf("credential %s appears with two different public keys in this export", Clip(a.CredentialID))
			}
			continue
		}
		keys[a.CredentialID] = a.PublicKey
		l.Signers = append(l.Signers, Signer{Name: s.PrintedName, CredentialID: a.CredentialID, PublicKey: a.PublicKey})
	}
	return l, nil
}

// ParseHead reads "<sequence>:<hash>" or the bare hash (Sequence 0).
func ParseHead(s string) (Head, error) {
	var h Head
	s = strings.TrimSpace(s)
	if seq, hash, ok := strings.Cut(s, ":"); ok {
		n, err := strconv.ParseUint(seq, 10, 64)
		if err != nil || n == 0 {
			return Head{}, errors.New("head: want <sequence>:<hash> or the hash alone")
		}
		h.Sequence, s = n, hash
	}
	if v, err := hex.DecodeString(s); err != nil || len(v) != sha256.Size {
		return Head{}, errors.New("head: the hash must be 64 hex characters")
	}
	h.Hash = strings.ToLower(s)
	return h, nil
}

// SavedHead is one head on the owner's list of saved heads, with the rest of
// its line (the date it was noted, say) as Note.
type SavedHead struct {
	Head
	Note string
}

// maxSavedHeads is the most heads a list may hold: years of one a day.
const maxSavedHeads = 10000

// lineEnds turns every line end a text editor or a paste may leave (CR LF, CR,
// and the Unicode line, paragraph and next-line separators) into LF. CR LF is
// listed first, so it stays one line end and line numbers stay right.
var lineEnds = strings.NewReplacer("\r\n", "\n", "\r", "\n", "\u2028", "\n", "\u2029", "\n", "\u0085", "\n")

// headLike finds what could be a second head or a hash in a note: a sequence, a
// colon and at least 8 hex characters; a head shortened the way the docs show
// one (a sequence, a colon, at least 4 hex characters, then an ellipsis or
// three dots); or 64 hex characters in a row. A time such as 10:30 is not one.
var headLike = regexp.MustCompile(`[0-9]+:[0-9A-Fa-f]{8}|[0-9]+:[0-9A-Fa-f]{4,}(?:\x{2026}|\.\.\.)|[0-9A-Fa-f]{64}`)

// ParseHeads reads a -heads file: one head per line, SEQUENCE:HASH as the
// product shows it, and anything after the first white space a note. Blank
// lines and lines starting with # are skipped. Any other line that is not
// SEQUENCE:HASH (a bare hash among them), and a line whose note looks like
// another head, are refused with the line number: a second head on a line
// would otherwise go unchecked.
func ParseHeads(raw []byte) ([]SavedHead, error) {
	var list []SavedHead
	for i, line := range strings.Split(lineEnds.Replace(strings.TrimPrefix(string(raw), "\ufeff")), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		field, note := line, ""
		if k := strings.IndexFunc(line, unicode.IsSpace); k >= 0 {
			field, note = line[:k], strings.TrimSpace(line[k:])
		}
		seq, hash, ok := strings.Cut(field, ":")
		n, err := strconv.ParseUint(seq, 10, 64)
		v, herr := hex.DecodeString(hash)
		if !ok || err != nil || n == 0 || herr != nil || len(v) != sha256.Size {
			return nil, fmt.Errorf("saved heads: line %d is not SEQUENCE:HASH (a sequence from 1, a colon, then the hash in 64 hex characters)", i+1)
		}
		if headLike.MatchString(note) {
			return nil, fmt.Errorf("saved heads: line %d holds more than one head, or a hash in its note: put each head on a line of its own and keep hashes out of notes", i+1)
		}
		if len(list) == maxSavedHeads {
			return nil, fmt.Errorf("saved heads: the list holds more than %d heads", maxSavedHeads)
		}
		list = append(list, SavedHead{Head{n, strings.ToLower(hash)}, note})
	}
	if len(list) == 0 {
		return nil, errors.New("saved heads: the list holds no heads")
	}
	return list, nil
}
