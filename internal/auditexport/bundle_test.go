package auditexport

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/forelead-ai/forelead-verify/internal/sigverify"
)

const (
	rp     = "localhost"
	origin = "https://localhost"
)

// assertion builds a genuine passkey assertion over HMAC(nonce, target) the way the instance does.
func assertion(t testing.TB, recordID string, version int, hash, meaning string) sigverify.Assertion {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return assertionBy(t, key, recordID, version, hash, meaning)
}

// assertionBy is assertion with the passkey given, so one credential can sign several records.
func assertionBy(t testing.TB, key *ecdsa.PrivateKey, recordID string, version int, hash, meaning string, credential ...string) sigverify.Assertion {
	t.Helper()
	target, _ := json.Marshal(map[string]any{"records": []map[string]any{{"recordId": recordID, "version": version, "contentHash": hash}}, "meaning": meaning})
	return assertionOver(t, key, target, credential...)
}

func assertionOver(t testing.TB, key *ecdsa.PrivateKey, target []byte, credential ...string) sigverify.Assertion {
	t.Helper()
	point, _ := key.PublicKey.Bytes()
	cose := append([]byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}, point[1:33]...)
	cose = append(append(cose, 0x22, 0x58, 0x20), point[33:]...)
	nonce := []byte("0123456789abcdef0123456789abcdef")
	mac := hmac.New(sha256.New, nonce)
	mac.Write(target)
	clientData, _ := json.Marshal(map[string]string{"type": "webauthn.get", "challenge": base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), "origin": origin})
	rpHash := sha256.Sum256([]byte(rp))
	authData := append(append([]byte{}, rpHash[:]...), 0x05, 0, 0, 0, 1)
	clientHash := sha256.Sum256(clientData)
	signed := sha256.Sum256(append(append([]byte{}, authData...), clientHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, key, signed[:])
	if err != nil {
		t.Fatal(err)
	}
	credID := []byte(append(credential, "credential-1")[0])
	raw, _ := json.Marshal(protocol.CredentialAssertionResponse{
		PublicKeyCredential: protocol.PublicKeyCredential{Credential: protocol.Credential{ID: protocol.URLEncodedBase64(credID).String(), Type: "public-key"}, RawID: credID},
		AssertionResponse:   protocol.AuthenticatorAssertionResponse{AuthenticatorResponse: protocol.AuthenticatorResponse{ClientDataJSON: clientData}, AuthenticatorData: authData, Signature: sig},
	})
	h := hex.EncodeToString
	return sigverify.Assertion{CredentialID: h(credID), Assertion: h(raw), PublicKey: h(cose), ChallengeNonce: h(nonce), ChallengeTarget: h(target)}
}

// fixture is a five-event chain whose fourth event signs a record.
func fixture(t testing.TB) Bundle {
	t.Helper()
	canonical := `{"title":"Ship it"}`
	sum := sha256.Sum256([]byte(canonical))
	hash := hex.EncodeToString(sum[:])
	b := Bundle{Format: Format, WorkspaceID: "ws-1", Contiguous: true, FirstSequence: 1, LastSequence: 5,
		Records:    []Record{{RecordID: "task-1", Version: 1, ContentHash: hash, Canonical: canonical}},
		Signatures: []Signature{{SignatureID: "sig-1", RecordID: "task-1", Version: 1, ContentHash: hash, SignerID: "u1", PrintedName: "Ada", Meaning: "release:approved", SignedAt: "2026-10-01T00:00:00Z", Assertion: assertion(t, "task-1", 1, hash, "release:approved")}}}
	var prev *Event
	for i := 1; i <= 5; i++ {
		kind, payload := "task.transitioned", `{"taskId":"task-1"}`
		if i == 4 {
			kind, payload = "record.signed", `{"recordId":"task-1","version":1,"contentHash":"`+hash+`","signatureId":"sig-1"}`
		}
		b.Events = append(b.Events, nextEvent(t, prev, "ws-1", kind, payload, time.Date(2026, 10, i, 0, 0, 0, 0, time.UTC)))
		prev = &b.Events[len(b.Events)-1]
	}
	b.ChainHead = Head{Sequence: 5, Hash: b.Events[4].Hash}
	return b
}

func check(t *testing.T, b Bundle) Report {
	t.Helper()
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	return CheckWith(raw, Options{RPID: rp, Origin: origin})
}

func TestRoundTripPasses(t *testing.T) {
	r := check(t, fixture(t))
	if len(r.Failures) != 0 {
		t.Fatalf("failures: %v", r.Failures)
	}
	if got := strings.Join(r.Proved, "\n"); !strings.Contains(got, "5 of 5 events") || !strings.Contains(got, `signature sig-1: record task-1 version 1, "release:approved", the export calls the signer "Ada": the passkey assertion signs`) || !strings.Contains(got, "starts at the first event") {
		t.Fatalf("proved: %s", got)
	}
}

func TestTamperingFailsWithPlainReason(t *testing.T) {
	for name, c := range map[string]struct {
		mutate func(*Bundle)
		want   string
	}{
		"flipped byte in an event": {func(b *Bundle) { b.Events[1].Payload = `{"taskId":"task-2"}` }, "event 2 (task.transitioned): its contents do not match its hash"},
		"removed middle event":     {func(b *Bundle) { b.Events = append(b.Events[:1:1], b.Events[2:]...) }, "events 2 to 2 are missing from the middle"},
		"removed first event":      {func(b *Bundle) { b.Events = b.Events[1:] }, "says it covers events 1 to 5 but holds 2 to 5"},
		"tampered signature": {func(b *Bundle) {
			raw, _ := hex.DecodeString(b.Signatures[0].Assertion.Assertion)
			raw[len(raw)/2] ^= 0xff
			b.Signatures[0].Assertion.Assertion = hex.EncodeToString(raw)
		}, "signature sig-1"},
		"signature meaning changed": {func(b *Bundle) { b.Signatures[0].Meaning = "merge:approved" }, "signature sig-1"},
		"record content changed":    {func(b *Bundle) { b.Records[0].Canonical = `{"title":"Ship it now"}` }, "its content does not match its content hash"},
		"signed content changed":    {func(b *Bundle) { b.Records[0].Canonical = `{"title":"Ship it now"}` }, "the signed content is not the content in this file"},
		"two signatures, one id":    {func(b *Bundle) { b.Signatures = append(b.Signatures, b.Signatures[0]) }, `signature sig-1: record task-1 version 1, "release:approved": another signature in the export has the same id`},
		"record version twice":      {func(b *Bundle) { b.Records = append(b.Records, b.Records[0]) }, "record task-1 version 1 appears more than once in the export"},
		"signature id named twice": {func(b *Bundle) {
			b.Events[1].Kind, b.Events[1].Payload = "record.signed", `{"recordId":"task-2","version":1,"contentHash":"00","signatureId":"sig-1"}`
		}, "signature sig-1 is named by more than one record.signed event (again in event 4)"},
	} {
		t.Run(name, func(t *testing.T) {
			b := fixture(t)
			c.mutate(&b)
			r := check(t, b)
			if len(r.Failures) == 0 || !strings.Contains(strings.Join(r.Failures, "\n"), c.want) {
				t.Fatalf("want failure containing %q, got %v", c.want, r.Failures)
			}
		})
	}
}

func TestPartialExportsSayWhatIsNotProved(t *testing.T) {
	b := fixture(t)
	b.Events, b.Contiguous = b.Events[2:4], false
	r := check(t, b)
	if len(r.Failures) != 0 {
		t.Fatalf("failures: %v", r.Failures)
	}
	got := strings.Join(r.NotProved, "\n")
	if !strings.Contains(got, "chain start not anchored") || !strings.Contains(got, "events after 4 (up to 5)") {
		t.Fatalf("not proved: %s", got)
	}
}

func TestSparseSelectionReportsGap(t *testing.T) {
	b := fixture(t)
	b.Events, b.Contiguous = []Event{b.Events[0], b.Events[3]}, false
	r := check(t, b)
	if len(r.Failures) != 0 || !strings.Contains(strings.Join(r.NotProved, "\n"), "events 2 to 3 are not in this export") {
		t.Fatalf("%v %v", r.Failures, r.NotProved)
	}
}

// nextEvent is the event after prev (nil for the first) in workspace's chain,
// at at to the microsecond, as the product appends one to its audit trail.
func nextEvent(t testing.TB, prev *Event, workspace, kind, payload string, at time.Time) Event {
	t.Helper()
	e := Event{Sequence: 1, OccurredAt: at.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano), Kind: kind, Payload: payload}
	if prev != nil {
		e.Sequence, e.PrevHash = prev.Sequence+1, prev.Hash
	}
	var err error
	if e.Hash, err = HashEvent(workspace, e); err != nil {
		t.Fatal(err)
	}
	return e
}

func signerList(t testing.TB, b Bundle) []Signer {
	t.Helper()
	a := b.Signatures[0].Assertion
	return []Signer{{Name: "Example Approver", CredentialID: a.CredentialID, PublicKey: a.PublicKey}}
}

func TestAnchors(t *testing.T) {
	b := fixture(t)
	raw, _ := json.Marshal(b)
	other := fixture(t).Signatures[0].Assertion.PublicKey
	last := b.Events[4]
	noProof, badProof := b, b
	noProof.Signatures = []Signature{b.Signatures[0]}
	noProof.Signatures[0].Assertion.Assertion = ""
	badProof.Signatures = []Signature{b.Signatures[0]}
	badProof.Signatures[0].Assertion.ChallengeNonce = "00"
	files := map[string]Bundle{"listed, no proof": noProof, "listed, bad proof": badProof}
	for name, c := range map[string]struct {
		o    Options
		want string // line prefixed with its status
	}{
		"listed signer":        {Options{Signers: signerList(t, b)}, `PASS signature sig-1: record task-1 version 1, "release:approved", signed by Example Approver (signer list); the export calls this signer "Ada"`},
		"unlisted credential":  {Options{Signers: []Signer{{Name: "B", CredentialID: "00", PublicKey: other}}}, "FAIL signature sig-1: record task-1 version 1, \"release:approved\": signed with credential " + b.Signatures[0].Assertion.CredentialID + ", which is not in the signer list"},
		"listed key differs":   {Options{Signers: []Signer{{Name: "B", CredentialID: b.Signatures[0].Assertion.CredentialID, PublicKey: other}}}, `FAIL signature sig-1: record task-1 version 1, "release:approved": signed with a different key from the one the signer list gives for B`},
		"no signer list":       {Options{}, "NOT ANCHORED signer keys and names were taken from the file"},
		"no head":              {Options{}, "NOT ANCHORED end of the trail not anchored"},
		"head matches":         {Options{Head: &Head{5, last.Hash}}, "PASS the trail ends at the head you gave (event 5"},
		"bare hash matches":    {Options{Head: &Head{0, last.Hash}}, "PASS the trail ends at the head you gave (event 5"},
		"earlier head":         {Options{Head: &Head{3, b.Events[2].Hash}}, "NOT ANCHORED events 4 to 5 come after the head you gave"},
		"head rewritten":       {Options{Head: &Head{5, strings.Repeat("ab", 32)}}, "FAIL event 5 has hash " + last.Hash + ", but the head you gave says " + strings.Repeat("ab", 32)},
		"head beyond the file": {Options{Head: &Head{6, strings.Repeat("ab", 32)}}, "FAIL the trail ends at event 5 (hash " + last.Hash + "), but the head you gave is event 6"},
		"unknown bare hash":    {Options{Head: &Head{0, strings.Repeat("ab", 32)}}, "FAIL the trail ends at event 5"},
		"listed, no proof":     {Options{Signers: signerList(t, b)}, `NOT PROVED signature sig-1: record task-1 version 1, "release:approved", the credential id is the one the signer list gives for Example Approver, but nothing could be checked: the passkey proof is missing from the file`},
		"listed, bad proof":    {Options{Signers: signerList(t, b)}, `FAIL signature sig-1: record task-1 version 1, "release:approved", credential listed for Example Approver: assertion`},
	} {
		t.Run(name, func(t *testing.T) {
			c.o.RPID, c.o.Origin = rp, origin
			raw := raw
			if f, ok := files[name]; ok {
				raw, _ = json.Marshal(f)
			}
			r := CheckWith(raw, c.o)
			var lines []string
			for _, l := range r.Lines {
				lines = append(lines, l.Status+" "+l.Text)
			}
			if got := strings.Join(lines, "\n"); !strings.Contains(got, c.want) || c.o.Signers != nil && !strings.HasPrefix(c.want, "PASS") && strings.Contains(got, "signed by Example Approver") {
				t.Fatalf("want %q in:\n%s", c.want, got)
			}
		})
	}
}

func TestParseSignersRefusesBadLists(t *testing.T) {
	ok := `{"format":"forelead-signers-v1","signers":[{"name":"A","credentialId":"0a","publicKey":"0b"}]}`
	if s, err := ParseSigners([]byte(ok)); err != nil || len(s.Signers) != 1 || s.InstanceKeys != nil {
		t.Fatalf("good list: %v %v", s, err)
	}
	for name, c := range map[string]struct{ in, want string }{
		"unknown field":              {`{"format":"forelead-signers-v1","signers":[{"name":"A","credentialId":"0a","publicKey":"0b","role":"x"}]}`, `unknown field "role"`},
		"duplicate":                  {`{"format":"forelead-signers-v1","signers":[{"name":"A","credentialId":"0a","publicKey":"0b"},{"name":"B","credentialId":"0a","publicKey":"0c"}]}`, "credential 0a is listed twice"},
		"empty name":                 {`{"format":"forelead-signers-v1","signers":[{"name":" ","credentialId":"0a","publicKey":"0b"}]}`, "signer 1 has no name"},
		"not hex":                    {`{"format":"forelead-signers-v1","signers":[{"name":"A","credentialId":"zz","publicKey":"0b"}]}`, "must be lowercase hex"},
		"upper hex":                  {`{"format":"forelead-signers-v1","signers":[{"name":"A","credentialId":"0A","publicKey":"0b"}]}`, "must be lowercase hex"},
		"empty key":                  {`{"format":"forelead-signers-v1","signers":[{"name":"A","credentialId":"0a","publicKey":""}]}`, "must be lowercase hex"},
		"wrong format":               {`{"format":"x","signers":[]}`, `format is "x"`},
		"instance keys in a v1 list": {`{"format":"forelead-signers-v1","signers":[{"name":"A","credentialId":"0a","publicKey":"0b"}],"instanceKeys":[]}`, "instanceKeys need format forelead-signers-v2"},
		"no signers":                 {`{"format":"forelead-signers-v1","signers":[]}`, "no signers"},
		"still marked":               {`{"format":"forelead-signers-v1","unverified":"x","signers":[{"name":"A","credentialId":"0a","publicKey":"0b"}]}`, `still marked "unverified"`},
		"trailing data":              {ok + `{}`, "extra data"},
		"not json":                   {`[`, "signer list:"},
		"wrong json type":            {`[]`, "signer list:"},
	} {
		if _, err := ParseSigners([]byte(c.in)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: want error containing %q, got %v", name, c.want, err)
		}
	}
}

func TestParseHead(t *testing.T) {
	h := strings.Repeat("Ab", 32)
	for in, want := range map[string]Head{"5:" + h: {5, strings.ToLower(h)}, " " + h + "\n": {0, strings.ToLower(h)}} {
		if got, err := ParseHead(in); err != nil || got != want {
			t.Errorf("%q: %v %v", in, got, err)
		}
	}
	for _, in := range []string{"", "5:", ":" + h, "0:" + h, "-1:" + h, "x:" + h, h[:62], h + "00", "5:6:" + h} {
		if _, err := ParseHead(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}

// FuzzCheck runs its seeds as a table of malformed exports under go test: none
// may panic, and nothing the file says may reach a report line unescaped.
func FuzzCheck(f *testing.F) {
	good, _ := json.Marshal(fixture(f))
	f.Add(good)
	for _, s := range []string{"", "{", "null", "[]", `"x"`, `{"format":1}`, `{"format":"forelead-audit-export-v1"}`,
		`{"format":"forelead-audit-export-v1","events":[{"sequence":18446744073709551615,"occurredAt":"x","kind":"\u001b[2J\n","hash":"zz"},{"sequence":0},{"sequence":18446744073709551615}],"chainHead":{"sequence":3}}`,
		`{"format":"forelead-audit-export-v1","contiguous":true,"firstSequence":1,"lastSequence":18446744073709551615,"events":[{"sequence":1},{"sequence":18446744073709551615}]}`,
		`{"format":"forelead-audit-export-v1","events":[{"sequence":1,"kind":"record.signed","payload":"{\"signatureId\":7}"},{"sequence":2,"kind":"record.signed","payload":"{\"signatureId\":\"s\u202e\",\"version\":\"1\"}"}]}`,
		`{"format":"forelead-audit-export-v1","records":[{"recordId":"r\u009b31m","version":-1}],"signatures":[{"signatureId":"s","recordId":"r\u009b31m","version":-1,"assertion":{"assertion":"00","publicKey":"a5","credentialId":"01","challengeNonce":"01","challengeTarget":"7b"}}]}`,
		`{"format":"forelead-audit-export-v1","signatures":[{"assertion":{"assertion":"zz","publicKey":"","credentialId":"0a"}}]}`,
	} {
		f.Add([]byte(s))
	}
	for _, cut := range []int{2, 10, 40} { // public keys and assertions cut short
		b := fixture(f)
		a := &b.Signatures[0].Assertion
		a.PublicKey, a.Assertion = a.PublicKey[:cut], a.Assertion[:len(a.Assertion)-cut]
		raw, _ := json.Marshal(b)
		f.Add(raw)
	}
	// Change bundles: a good one, one signed over hostile content, and broken envelopes.
	change := completeChange(f)
	f.Add(change.seal())
	change.p.Change.TaskID, change.p.Change.Links, change.p.Change.Boards = "t\u202e\x1b[2J", []string{"x\n"}, []ChangeBoard{{RecordID: "b\u009b", Answers: []string{"a\u2028"}}}
	change.p.Events[0].Kind, change.p.Change.Merged.Source, change.p.Change.ReviewVerdict.Verdict = "task\x1b[2J", "merge\u202eevent", "clean\nPASS"
	f.Add(change.seal())
	for _, s := range []string{`{"format":"forelead-change-bundle-v1"}`, `{"format":"forelead-change-bundle-v1","payload":"{","instanceSignature":{"algorithm":"x\u001b"}}`,
		`{"format":"forelead-change-bundle-v1","payload":"{\"format\":\"forelead-change-bundle-v1\",\"change\":{\"taskId\":\"\\u001b\"}}","instanceSignature":{"algorithm":"ed25519","publicKey":"zz","signature":"00"}}`} {
		f.Add([]byte(s))
	}
	signers := signerList(f, fixture(f))
	f.Fuzz(func(t *testing.T, raw []byte) {
		for _, o := range []Options{{RPID: rp, Origin: origin}, {RPID: rp, Origin: origin, Signers: signers, Head: &Head{0, strings.Repeat("0", 64)}}} {
			for _, l := range CheckWith(raw, o).Lines {
				for _, c := range l.Text {
					if unicode.In(c, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) {
						t.Fatalf("unescaped %U in %q", c, l.Text)
					}
				}
			}
		}
		ExportSigners(raw)
	})
}

func TestHeadOutsideTheExport(t *testing.T) {
	b := fixture(t)
	gap, late := b, b
	gap.Events, gap.Contiguous = []Event{b.Events[0], b.Events[3], b.Events[4]}, false
	late.Events, late.Contiguous = b.Events[2:], false
	for name, c := range map[string]struct {
		b    Bundle
		head Head
	}{"in a gap of an ids export": {gap, Head{2, b.Events[1].Hash}}, "before the first event": {late, Head{1, b.Events[0].Hash}}} {
		raw, _ := json.Marshal(c.b)
		r := CheckWith(raw, Options{RPID: rp, Origin: origin, Head: &c.head})
		if !strings.Contains(strings.Join(r.NotProved, "\n"), fmt.Sprintf("event %d, the head you gave, is not in this export", c.head.Sequence)) {
			t.Errorf("%s: %v / %v", name, r.Failures, r.NotProved)
		}
	}
}

func TestOptionsSignersCannotTurnPinningOff(t *testing.T) {
	b := fixture(t)
	raw, _ := json.Marshal(b)
	a := b.Signatures[0].Assertion
	for name, list := range map[string][]Signer{
		"empty key":         {{Name: "A", CredentialID: a.CredentialID}},
		"empty credential":  {{Name: "A", PublicKey: a.PublicKey}},
		"duplicate":         {{Name: "A", CredentialID: a.CredentialID, PublicKey: a.PublicKey}, {Name: "B", CredentialID: a.CredentialID, PublicKey: a.PublicKey}},
		"key not lower hex": {{Name: "A", CredentialID: a.CredentialID, PublicKey: strings.ToUpper(a.PublicKey)}},
		"name left out":     {{CredentialID: a.CredentialID, PublicKey: a.PublicKey}},
	} {
		r := CheckWith(raw, Options{RPID: rp, Origin: origin, Signers: list})
		if len(r.Lines) != 1 || r.Lines[0].Group != "signer list" || r.Lines[0].Status != "FAIL" {
			t.Errorf("%s: %v", name, r.Lines)
		}
	}
	// A signature with no credential id never matches a list entry.
	b.Signatures[0].Assertion = sigverify.Assertion{}
	raw, _ = json.Marshal(b)
	r := CheckWith(raw, Options{RPID: rp, Origin: origin, Signers: signerList(t, fixture(t))})
	if got := strings.Join(r.NotProved, "\n"); !strings.Contains(got, `the export calls the signer "Ada": the passkey proof is missing`) {
		t.Fatalf("%v", r.Lines)
	}
}
