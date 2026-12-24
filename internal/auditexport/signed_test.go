package auditexport

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

func exportInstance(label string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("audit export test instance, not a real key: " + label))
	return ed25519.NewKeyFromSeed(seed[:])
}

func publicHex(key ed25519.PrivateKey) string {
	return hex.EncodeToString(key.Public().(ed25519.PublicKey))
}

func sealExport(t *testing.T, b Bundle, key ed25519.PrivateKey) []byte {
	t.Helper()
	env, err := SignExport(string(marshal(t, b)), key)
	if err != nil {
		t.Fatal(err)
	}
	return marshal(t, env)
}

func envelopeOf(t *testing.T, raw []byte) ChangeEnvelope {
	t.Helper()
	var env ChangeEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	return env
}

func signedInput(t *testing.T, b Bundle) Input {
	t.Helper()
	list := SignerList{Format: SignersFormatV2, Signers: signerList(t, b),
		InstanceKeys: []InstanceKey{{Role: InstanceRole, Origin: origin, PublicKey: publicHex(exportInstance("example"))}}}
	return Input{RPID: rp, Origin: origin, Signers: marshal(t, list), Head: "5:" + b.ChainHead.Hash, Strict: true}
}

func outside(lines []Line) []Line {
	return slices.DeleteFunc(slices.Clone(lines), func(l Line) bool { return l.Group == "instance signature" })
}

const operatorText = "the operator's honesty: the instance signature proves the export came from the holder of the instance key and was not changed since; it proves nothing against a dishonest operator of that instance, who could have rewritten the trail before signing: the chain heads you kept outside the instance and the passkey proofs are what cover that"

func TestSignedExportVerifies(t *testing.T) {
	b := fixture(t)
	in := signedInput(t, b)
	unsigned, err := Verify(marshal(t, b), in)
	if err != nil || unsigned.Code != 0 {
		t.Fatalf("%v %+v", err, unsigned)
	}
	got, err := Verify(sealExport(t, b, exportInstance("example")), in)
	if err != nil || got.Code != 0 || got.Fail+got.NotProved+got.NotAnchored != 0 || got.ChangeBundle {
		t.Fatalf("%v\n%s", err, linesOf(got))
	}
	wantLines(t, linesOf(got),
		"PASS signed by this instance: yes: this export is exactly what instance key "+publicHex(exportInstance("example"))+" signed (signer list, role: instance at https://localhost)",
		"NOT CHECKED "+operatorText)
	if !slices.Equal(outside(got.Lines), outside(unsigned.Lines)) || got.Pass != unsigned.Pass+1 {
		t.Fatalf("the other checks changed:\n%s\nwant\n%s", linesOf(got), linesOf(unsigned))
	}
	l, err := ExportSigners(sealExport(t, b, exportInstance("example")))
	if err != nil || len(l.Signers) != 1 || l.Signers[0].CredentialID != b.Signatures[0].Assertion.CredentialID {
		t.Fatalf("%v %+v", err, l)
	}
}

func TestSignedExportRefusals(t *testing.T) {
	b := fixture(t)
	good := sealExport(t, b, exportInstance("example"))
	other := publicHex(exportInstance("someone else"))
	edit := func(f func(*ChangeEnvelope)) []byte {
		env := envelopeOf(t, good)
		f(&env)
		return marshal(t, env)
	}
	for name, c := range map[string]struct {
		raw  []byte
		in   func(Input) Input
		code int
		want string
	}{
		"payload changed": {edit(func(e *ChangeEnvelope) {
			e.Payload = strings.Replace(e.Payload, `"exportedAt":""`, `"exportedAt":"2026-12-01T00:00:00Z"`, 1)
		}), nil, 1, "FAIL signed by this instance: no: this export is not what the instance key signed: it was changed after signing, or its signature was"},
		"wrong key": {sealExport(t, b, exportInstance("someone else")), nil, 1,
			"FAIL signed by this instance: no: this export is signed with instance key " + other + ", which is not in the signer list"},
		"no signature": {edit(func(e *ChangeEnvelope) { e.InstanceSignature = InstanceSignature{} }), nil, 1,
			"FAIL signed by this instance: no: this export has no instance signature"},
		"no signature key at all": {[]byte(`{"format":"` + SignedFormat + `","payload":` + string(marshal(t, envelopeOf(t, good).Payload)) + `}`), nil, 1,
			"FAIL signed by this instance: no: this export has no instance signature"},
		"malformed": {edit(func(e *ChangeEnvelope) { e.InstanceSignature.Algorithm = "rsa" }), nil, 1,
			`FAIL signed by this instance: no: the instance signature on this export is malformed, or its algorithm "rsa" is not one this checker knows`},
		"key listed for another instance": {good, func(in Input) Input {
			in.Origin = "https://other.example"
			return in
		}, 1, "FAIL signed by this instance: no: the signer list gives instance key " + publicHex(exportInstance("example")) + ", which signed this export, for the instance at https://localhost, and you are checking for https://other.example"},
		"a list with no instance keys": {good, func(in Input) Input {
			in.Signers = marshal(t, SignerList{Format: SignersFormat, Signers: signerList(t, b)})
			return in
		}, 1, "FAIL signed by this instance: no: the signer list names no instance keys, so it cannot show which instance signed this export; use a forelead-signers-v2 or forelead-signers-v3 list that names the instance key"},
		"no list": {good, func(in Input) Input {
			in.Signers, in.Strict = nil, false
			return in
		}, 0, "NOT ANCHORED signed by this instance: not anchored: the signature on this export matches the key in the file, and a forged file can carry its own key; give -signers with a list that names the instance key (forelead-signers-v2 or forelead-signers-v3)"},
		"a change bundle's signature": {func() []byte {
			env, err := sign(ChangeFormat, envelopeOf(t, good).Payload, exportInstance("example"))
			if err != nil {
				t.Fatal(err)
			}
			env.Format = SignedFormat
			return marshal(t, env)
		}(), nil, 1, "FAIL signed by this instance: no: this export is not what the instance key signed: it was changed after signing, or its signature was"},
	} {
		in := signedInput(t, b)
		if c.in != nil {
			in = c.in(in)
		}
		got, err := Verify(c.raw, in)
		if err != nil || got.Code != c.code {
			t.Errorf("%s: exit %d (want %d) %v\n%s", name, got.Code, c.code, err, linesOf(got))
			continue
		}
		if !strings.Contains(linesOf(got), "\n"+c.want+"\n") {
			t.Errorf("%s: want line %q in\n%s", name, c.want, linesOf(got))
		}
		if strings.Contains(linesOf(got), "signed by this instance: yes") {
			t.Errorf("%s: says yes:\n%s", name, linesOf(got))
		}
	}
	if _, err := ExportSigners(edit(func(e *ChangeEnvelope) { e.Payload = strings.Replace(e.Payload, `"Ada"`, `"Eve"`, 1) })); err == nil {
		t.Fatal("a list was made from a changed export")
	}
}

func TestSignedExportEnvelopeIsStrict(t *testing.T) {
	b := fixture(t)
	good := sealExport(t, b, exportInstance("example"))
	if _, err := parse(good); err == nil || !strings.Contains(err.Error(), `unknown export format "`+SignedFormat+`"`) {
		t.Fatalf("the reader of unsigned exports: %v", err)
	}
	payload := string(marshal(t, envelopeOf(t, good).Payload))
	for name, raw := range map[string]string{
		"an unknown key":       `{"format":"` + SignedFormat + `","payload":` + payload + `,"note":"unsigned words"}`,
		"a key in capitals":    `{"format":"` + SignedFormat + `","Payload":` + payload + `}`,
		"a key twice":          `{"format":"` + SignedFormat + `","payload":"{}","payload":` + payload + `}`,
		"text after the end":   string(good) + `{}`,
		"a payload of no JSON": `{"format":"` + SignedFormat + `","payload":"not json"}`,
	} {
		got, err := Verify([]byte(raw), signedInput(t, b))
		if err != nil || got.Code != 1 || got.Fail != 1 || len(got.Lines) != 1 {
			t.Errorf("%s: %v\n%s", name, err, linesOf(got))
		}
	}
}

func TestUnsignedExportSaysItIsNotSigned(t *testing.T) {
	b := fixture(t)
	got, err := Verify(marshal(t, b), signedInput(t, b))
	if err != nil || got.Code != 0 || got.Fail+got.NotProved+got.NotAnchored != 0 {
		t.Fatalf("%v\n%s", err, linesOf(got))
	}
	wantLines(t, linesOf(got), "NOT CHECKED signed by this instance: no: this export is not in a signed envelope, so it has no instance signature: it was made before exports were signed, or taken out of its envelope since, and nothing in it shows that it came from the instance unchanged; the chain heads you kept outside the instance and the passkey proofs are what make a rewritten file fail")
	stripped, err := Verify([]byte(envelopeOf(t, sealExport(t, b, exportInstance("example"))).Payload), signedInput(t, b))
	if err != nil || !slices.Equal(stripped.Lines, got.Lines) || stripped.Code != 0 {
		t.Fatalf("a signed export taken out of its envelope: %v\n%s", err, linesOf(stripped))
	}
	if strings.Contains(linesOf(got), "operator's honesty") {
		t.Fatalf("an unsigned export speaks of a signature:\n%s", linesOf(got))
	}
}

func TestSignedParts(t *testing.T) {
	b := fixture(t)
	b.Selection.From = new(time.Time)
	*b.Selection.From = time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	in := signedInput(t, b)
	unsignedParts := split(t, b, []uint64{4, 5}, [2]uint64{1, 2}, [2]uint64{3, 5})
	unsigned, err := VerifyParts(unsignedParts, in)
	if err != nil || unsigned.Code != 0 {
		t.Fatalf("%v\n%s", err, linesOf(unsigned))
	}
	signed := func(parts []Part) []Part {
		out := slices.Clone(parts)
		for i := range out {
			env, err := SignExport(string(parts[i].Raw), exportInstance("example"))
			if err != nil {
				t.Fatal(err)
			}
			out[i].Raw = marshal(t, env)
		}
		return out
	}
	parts := signed(unsignedParts)
	slices.Reverse(parts)
	got, err := VerifyParts(parts, in)
	if err != nil || got.Code != 0 || got.Joined != unsigned.Joined || !slices.Equal(outside(got.Lines), outside(unsigned.Lines)) {
		t.Fatalf("%v\n%s\nwant\n%s", err, linesOf(got), linesOf(unsigned))
	}
	key := publicHex(exportInstance("example"))
	wantLines(t, linesOf(got),
		"PASS signed by this instance: yes: part-a.json is exactly what instance key "+key+" signed (signer list, role: instance at https://localhost)",
		"PASS signed by this instance: yes: part-b.json is exactly what instance key "+key+" signed (signer list, role: instance at https://localhost)",
		"NOT CHECKED "+operatorText)

	changed := signed(unsignedParts)
	env := envelopeOf(t, changed[1].Raw)
	env.Payload = strings.Replace(env.Payload, `"exportedAt":""`, `"exportedAt":"2026-12-01T00:00:00Z"`, 1)
	changed[1].Raw = marshal(t, env)
	if got, err := VerifyParts(changed, in); err != nil || got.Code != 1 || got.Fail != 1 ||
		!strings.Contains(linesOf(got), "FAIL signed by this instance: no: part-b.json is not what the instance key signed") {
		t.Fatalf("a changed part: %v\n%s", err, linesOf(got))
	}

	mixed := signed(unsignedParts)
	mixed[0] = unsignedParts[0]
	for _, strict := range []bool{true, false} {
		in.Strict = strict
		got, err := VerifyParts(mixed, in)
		if err != nil || got.Code != 1 || got.Fail != 1 ||
			!strings.Contains(linesOf(got), "\nFAIL signed by this instance: no: part-a.json has no instance signature while other parts are signed; ask the instance for this part again\n") ||
			!strings.Contains(linesOf(got), "PASS signed by this instance: yes: part-b.json") {
			t.Fatalf("an unsigned part among signed ones (strict %v): %v\n%s", strict, err, linesOf(got))
		}
	}
	in.Strict = true
	if again, err := VerifyParts(unsignedParts, in); err != nil || !slices.Equal(again.Lines, unsigned.Lines) ||
		strings.Count(linesOf(again), "signed by this instance") != 1 || !strings.Contains(linesOf(again), "NOT CHECKED signed by this instance: no: this export is not in a signed envelope") {
		t.Fatalf("parts all unsigned: %v\n%s", err, linesOf(again))
	}
}

func TestSignedPartsEventsAreCounted(t *testing.T) {
	many := "[" + strings.Repeat("{},", MaxJoinedEvents/2) + "{}]"
	text := `{"format":"` + Format + `","workspaceId":"ws-1","selection":{"from":"2026-10-01T00:00:00Z"},"contiguous":true,"events":` + many + `}`
	raw := marshal(t, ChangeEnvelope{Format: SignedFormat, Payload: text})
	_, err := VerifyParts([]Part{{"a.json", raw}, {"b.json", raw}}, Input{RPID: rp, Origin: origin})
	if err == nil || err.Error() != "the files hold more than 3200000 events together" {
		t.Fatal(err)
	}
}
