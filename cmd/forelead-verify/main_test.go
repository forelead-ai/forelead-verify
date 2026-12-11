package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/forelead-ai/forelead-verify/internal/auditexport"
	"github.com/forelead-ai/forelead-verify/internal/sigverify"
)

// go test ./cmd/forelead-verify -run TestWorkedExample -args -example-dir DIR
// leaves the worked example in DIR for a person to run the tool on.
var exampleDir = flag.String("example-dir", "", "write the worked example files into this directory (an absolute path: go test runs in the package directory)")

const (
	exampleRP     = "forelead.example"
	exampleOrigin = "https://forelead.example"
	exampleRecord = "task-example-1"
	exampleSig    = "sig-example-1"
	exampleCred   = "example-credential-1"
)

// exampleKey derives an EXAMPLE P-256 key from a public label. Anyone can
// re-derive it from this file, so it proves nothing outside the worked example;
// it is not used anywhere else.
func exampleKey(t *testing.T, label string) *ecdsa.PrivateKey {
	t.Helper()
	d := sha256.Sum256([]byte("forelead audit-verify worked example, NOT A REAL KEY: " + label))
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d[:])
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// exampleAssertion is a passkey assertion over HMAC(nonce, target), made the way
// the instance checks it, with a deterministic (RFC 6979) signature.
func exampleAssertion(t *testing.T, key *ecdsa.PrivateKey, hash string) sigverify.Assertion {
	t.Helper()
	return exampleAssertionFor(t, key, exampleRecord, hash, "merge:approved")
}

// exampleAssertionFor is exampleAssertion for any record and meaning (version 1).
func exampleAssertionFor(t *testing.T, key *ecdsa.PrivateKey, record, hash, meaning string) sigverify.Assertion {
	t.Helper()
	point, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	cose := append([]byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}, point[1:33]...)
	cose = append(append(cose, 0x22, 0x58, 0x20), point[33:]...)
	target, _ := json.Marshal(map[string]any{"records": []map[string]any{{"recordId": record, "version": 1, "contentHash": hash}}, "meaning": meaning})
	nonce := sha256.Sum256([]byte("example challenge nonce"))
	mac := hmac.New(sha256.New, nonce[:])
	mac.Write(target)
	clientData, _ := json.Marshal(map[string]string{"type": "webauthn.get", "challenge": base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), "origin": exampleOrigin})
	rpHash := sha256.Sum256([]byte(exampleRP))
	authData := append(append([]byte{}, rpHash[:]...), 0x05, 0, 0, 0, 1)
	clientHash := sha256.Sum256(clientData)
	signed := sha256.Sum256(append(append([]byte{}, authData...), clientHash[:]...))
	sig, err := key.Sign(nil, signed[:], crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	credID := []byte(exampleCred)
	raw, _ := json.Marshal(protocol.CredentialAssertionResponse{
		PublicKeyCredential: protocol.PublicKeyCredential{Credential: protocol.Credential{ID: protocol.URLEncodedBase64(credID).String(), Type: "public-key"}, RawID: credID},
		AssertionResponse:   protocol.AuthenticatorAssertionResponse{AuthenticatorResponse: protocol.AuthenticatorResponse{ClientDataJSON: clientData}, AuthenticatorData: authData, Signature: sig},
	})
	h := hex.EncodeToString
	return sigverify.Assertion{CredentialID: h(credID), Assertion: h(raw), PublicKey: h(cose), ChallengeNonce: h(nonce[:]), ChallengeTarget: h(target)}
}

// exampleBundle is a made-up workspace: a task moved to review, approved by
// passkey, then marked done.
func exampleBundle(t *testing.T) auditexport.Bundle {
	t.Helper()
	canonical := `{"summary":"Made-up change for the audit-verify worked example","title":"Example change"}`
	sum := sha256.Sum256([]byte(canonical))
	hash := hex.EncodeToString(sum[:])
	from := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	b := auditexport.Bundle{Format: auditexport.Format, WorkspaceID: "ws-example", ExportedAt: "2026-10-02T12:00:00Z", Selection: auditexport.Selection{From: &from},
		Contiguous: true, FirstSequence: 1, LastSequence: 5,
		Records:    []auditexport.Record{{RecordID: exampleRecord, Version: 1, ContentHash: hash, Canonical: canonical}},
		Signatures: []auditexport.Signature{{SignatureID: exampleSig, RecordID: exampleRecord, Version: 1, ContentHash: hash, SignerID: "user-example-approver", PrintedName: "Example Approver", Meaning: "merge:approved", SignedAt: "2026-10-01T10:00:00Z", Assertion: exampleAssertion(t, exampleKey(t, "approver"), hash)}}}
	signed, _ := json.Marshal(map[string]any{"recordId": exampleRecord, "version": 1, "contentHash": hash, "signatureId": exampleSig})
	var prev *auditexport.Event
	for i, ev := range []struct{ kind, payload string }{
		{"task.created", `{"taskId":"task-example-1"}`},
		{"task.transitioned", `{"taskId":"task-example-1","to":"review"}`},
		{"record.versioned", `{"recordId":"task-example-1","version":1}`},
		{"record.signed", string(signed)},
		{"task.transitioned", `{"taskId":"task-example-1","to":"done"}`},
	} {
		e := nextEvent(t, prev, b.WorkspaceID, ev.kind, ev.payload, time.Date(2026, 10, 1, 8+i, 0, 0, 0, time.UTC))
		b.Events = append(b.Events, e)
		prev = &e
	}
	b.ChainHead = auditexport.Head{Sequence: 5, Hash: b.Events[4].Hash}
	return b
}

// nextEvent is the event after prev (nil for the first) in workspace's chain,
// at at to the microsecond, as the product appends one to its audit trail.
func nextEvent(t testing.TB, prev *auditexport.Event, workspace, kind, payload string, at time.Time) auditexport.Event {
	t.Helper()
	e := auditexport.Event{Sequence: 1, OccurredAt: at.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano), Kind: kind, Payload: payload}
	if prev != nil {
		e.Sequence, e.PrevHash = prev.Sequence+1, prev.Hash
	}
	var err error
	if e.Hash, err = auditexport.HashEvent(workspace, e); err != nil {
		t.Fatal(err)
	}
	return e
}

func indent(t *testing.T, v any) []byte {
	t.Helper()
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(out, '\n')
}

// examples builds every file of the worked example, by name. They are generated
// and not stored: secret scanners read a stored example assertion as an API
// key.
func examples(t *testing.T) map[string][]byte {
	t.Helper()
	good := exampleBundle(t)
	a := good.Signatures[0].Assertion
	files := map[string][]byte{
		"example-export.json":  indent(t, good),
		"example-signers.json": indent(t, auditexport.SignerList{Format: auditexport.SignersFormat, Signers: []auditexport.Signer{{Name: "Example Approver", CredentialID: a.CredentialID, PublicKey: a.PublicKey}}}),
		"example-head.txt":     []byte(fmt.Sprintf("%d:%s\n", good.ChainHead.Sequence, good.ChainHead.Hash)),
	}
	for name, mutate := range map[string]func(*auditexport.Bundle){
		"broken-record-changed.json": func(b *auditexport.Bundle) {
			b.Records[0].Canonical = strings.Replace(b.Records[0].Canonical, "Example change", "Example change, edited later", 1)
		},
		"broken-other-key.json": func(b *auditexport.Bundle) {
			b.Signatures[0].Assertion = exampleAssertion(t, exampleKey(t, "someone else"), b.Records[0].ContentHash)
		},
		"broken-approval-missing.json": func(b *auditexport.Bundle) { b.Signatures = []auditexport.Signature{} },
		"broken-trail-cut.json": func(b *auditexport.Bundle) {
			b.Events = b.Events[:4]
			b.LastSequence, b.ChainHead = 4, auditexport.Head{Sequence: 4, Hash: b.Events[3].Hash}
		},
	} {
		b := exampleBundle(t)
		mutate(&b)
		files[name] = indent(t, b)
	}
	for name, data := range changeExamples(t) {
		files[name] = data
	}
	for name, data := range datedExamples(t) {
		files[name] = data
	}
	for name, data := range partsExamples(t) {
		files[name] = data
	}
	for name, data := range signedExamples(t) {
		files[name] = data
	}
	return files
}

// exampleFiles writes the worked example and returns its directory: -example-dir
// when given, a temporary one otherwise.
func exampleFiles(t *testing.T) string {
	t.Helper()
	dir := *exampleDir
	if dir == "" {
		dir = t.TempDir()
	} else if !filepath.IsAbs(dir) {
		t.Fatalf("-example-dir %q must be an absolute path, or the files land in the source tree", dir)
	} else if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, data := range examples(t) {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func runTool(t *testing.T, args ...string) (int, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := run(args, &out, &errOut)
	return code, out.String() + errOut.String()
}

func anchoredArgs(t *testing.T, dir string) []string {
	t.Helper()
	head, err := os.ReadFile(filepath.Join(dir, "example-head.txt"))
	if err != nil {
		t.Fatal(err)
	}
	return []string{"-rp-id", exampleRP, "-origin", exampleOrigin, "-signers", filepath.Join(dir, "example-signers.json"), "-head", string(head), "-strict"}
}

func TestWorkedExample(t *testing.T) {
	dir := exampleFiles(t)
	// The example is the only fixed export in the repository, so its head and its
	// bytes pin the event hash and the export's JSON shape: exports people already
	// hold must keep checking the same way.
	files := examples(t)
	if got, want := string(files["example-head.txt"]), "5:cd203692c0422cccd89826200daaf854ff7ff604fdfb4520ca83809795cae3c1\n"; got != want {
		t.Fatalf("example head is %q, want %q: the event hash changed", got, want)
	}
	if got, want := fmt.Sprintf("%x", sha256.Sum256(files["example-export.json"])), "b01fde2b1aa83a5238f9218d513fb13d3ac3eaf6aaaf63b04208580e5f49d845"; got != want {
		t.Fatalf("example-export.json has sha256 %s, want %s: the export format or the example changed", got, want)
	}
	failed := ": FAILED: this export does not match what Forelead recorded"
	for _, c := range []struct {
		file   string
		code   int
		lines  []string // whole report lines
		result string
	}{
		{"example-export.json", 0, []string{`PASS          signature sig-example-1: record task-example-1 version 1, "merge:approved", signed by Example Approver (signer list): the passkey assertion signs content hash 3d34539b093965f2a3bdaf01fb3dfa2c7a7253eb42a446c31033696883f82b24 of this record version with this meaning, for relying party forelead.example at https://forelead.example`},
			"RESULT: 8 PASS, 0 FAIL, 0 NOT PROVED, 0 NOT ANCHORED: nothing failed, and nothing was left unproved or unanchored; the NOT CHECKED lines say what no check here covers"},
		{"broken-record-changed.json", 1, []string{`FAIL          record task-example-1 version 1: its content does not match its content hash`,
			`FAIL          signature sig-example-1: record task-example-1 version 1, "merge:approved": it signs content hash 3d34539b093965f2a3bdaf01fb3dfa2c7a7253eb42a446c31033696883f82b24, and the record content in this file does not have that hash, so the signed content is not the content in this file`},
			"RESULT: 6 PASS, 2 FAIL, 0 NOT PROVED, 0 NOT ANCHORED" + failed},
		{"broken-other-key.json", 1, []string{`FAIL          signature sig-example-1: record task-example-1 version 1, "merge:approved": signed with a different key from the one the signer list gives for Example Approver`},
			"RESULT: 7 PASS, 1 FAIL, 0 NOT PROVED, 0 NOT ANCHORED" + failed},
		{"broken-approval-missing.json", 1, []string{`FAIL          the audit trail records signature sig-example-1 on record task-example-1 version 1, but the export leaves that signature out`,
			`FAIL          record task-example-1 version 1: no signature in the export signs it, yet records are exported only for their signatures`},
			"RESULT: 7 PASS, 2 FAIL, 0 NOT PROVED, 0 NOT ANCHORED" + failed},
		{"broken-trail-cut.json", 1, []string{`FAIL          the trail ends at event 4 (hash 817999a7107441bd9fd97218e10c5b04fe37a3ec2f1c201a6425d9abbc84675b), but the head you gave is event 5 (hash cd203692c0422cccd89826200daaf854ff7ff604fdfb4520ca83809795cae3c1): events were cut off the end or the trail was rewritten`},
			"RESULT: 7 PASS, 1 FAIL, 0 NOT PROVED, 0 NOT ANCHORED" + failed},
	} {
		t.Run(c.file, func(t *testing.T) {
			code, out := runTool(t, append(anchoredArgs(t, dir), filepath.Join(dir, c.file))...)
			if code != c.code || !strings.HasSuffix(out, "\n"+c.result+"\n") {
				t.Fatalf("exit %d (want %d), want last line %q in:\n%s", code, c.code, c.result, out)
			}
			for _, l := range c.lines {
				if !strings.Contains(out, "\n"+l+"\n") {
					t.Fatalf("want line %q in:\n%s", l, out)
				}
			}
		})
	}
}

// A forger blanks a real signature's proof and changes its meaning; the list
// must not lend the signer's name to it.
func TestBlankedProofDoesNotBorrowTheListedName(t *testing.T) {
	b := exampleBundle(t)
	b.Signatures[0].Assertion.Assertion, b.Signatures[0].Meaning = "", "release:approved"
	path := filepath.Join(t.TempDir(), "forged.json")
	if err := os.WriteFile(path, indent(t, b), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out := runTool(t, append(anchoredArgs(t, exampleFiles(t)), path)...)
	want := `NOT PROVED    signature sig-example-1: record task-example-1 version 1, "release:approved", the credential id is the one the signer list gives for Example Approver, but nothing could be checked: the passkey proof is missing from the file`
	if code != 1 || strings.Contains(out, "signed by Example Approver") || !strings.Contains(out, "\n"+want) || !strings.HasSuffix(out, "RESULT: 7 PASS, 0 FAIL, 1 NOT PROVED, 0 NOT ANCHORED: FAILED under -strict: some checks are not proved or not anchored\n") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}

func TestWithoutAnchors(t *testing.T) {
	dir := exampleFiles(t)
	good := filepath.Join(dir, "example-export.json")
	base := []string{"-rp-id", exampleRP, "-origin", exampleOrigin}
	code, out := runTool(t, append(base, filepath.Join(dir, "broken-other-key.json"))...)
	if code != 0 || !strings.Contains(out, "\nNOT ANCHORED  signer keys and names were taken from the file") || !strings.Contains(out, "\nNOT ANCHORED  end of the trail not anchored") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if code, out := runTool(t, append(base, "-strict", good)...); code != 1 || !strings.Contains(out, "FAILED under -strict") {
		t.Fatalf("strict without anchors: exit %d:\n%s", code, out)
	}
	if code, out := runTool(t, "-origin", exampleOrigin, good); code != 2 || !strings.Contains(out, "usage:") {
		t.Fatalf("missing -rp-id: exit %d:\n%s", code, out)
	}
	if code, out := runTool(t, "-print-signers", "-strict", good); code != 2 || !strings.Contains(out, "takes no -signers, -head or -strict") {
		t.Fatalf("-print-signers -strict: exit %d:\n%s", code, out)
	}
}

func TestPrintSignersNeedsTheOwner(t *testing.T) {
	dir := exampleFiles(t)
	code, out := runTool(t, "-print-signers", filepath.Join(dir, "example-export.json"))
	if code != 0 || !strings.Contains(out, `"unverified": "UNVERIFIED: copied from an export`) {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if _, err := auditexport.ParseSigners([]byte(out)); err == nil || !strings.Contains(err.Error(), `still marked "unverified"`) {
		t.Fatalf("printed list accepted as trusted: %v", err)
	}
	// Once the owner deletes the line, it is the published list.
	var l auditexport.SignerList
	if err := json.Unmarshal([]byte(out), &l); err != nil {
		t.Fatal(err)
	}
	l.Unverified = ""
	want, _ := os.ReadFile(filepath.Join(dir, "example-signers.json"))
	if got := indent(t, l); !bytes.Equal(got, want) {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}

func TestReportIsSafeForTerminals(t *testing.T) {
	b := exampleBundle(t)
	b.Signatures[0].PrintedName = "Example\x1b]0;owned\x07 Approver\n\u009b31mPASS\u202e"
	b.Events[1].Kind = "task\x1b[2J\u009b31m\u202e"
	path := filepath.Join(t.TempDir(), "x.json")
	if err := os.WriteFile(path, indent(t, b), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"-rp-id", exampleRP, "-origin", exampleOrigin, path}, {"-print-signers", path}} {
		_, out := runTool(t, args...)
		if strings.ContainsAny(out, "\x1b\x07\u009b\u202e") || !strings.Contains(out, "owned") || strings.Contains(out, "Approver\n") {
			t.Fatalf("%v:\n%s", args, out)
		}
	}
}

// Padding in a value from the file must not wrap into what looks like a line of its own.
func TestPaddedValueCannotFakeALine(t *testing.T) {
	b := exampleBundle(t)
	b.Signatures[0].Assertion.Assertion = ""
	b.Signatures[0].PrintedName = "x" + strings.Repeat(" ", 300) + "PASS          forged line" + strings.Repeat("z", 200)
	path := filepath.Join(t.TempDir(), "padded.json")
	if err := os.WriteFile(path, indent(t, b), 0o644); err != nil {
		t.Fatal(err)
	}
	// No -signers: the export's own name is the one printed.
	code, out := runTool(t, "-rp-id", exampleRP, "-origin", exampleOrigin, "-strict", path)
	if code != 1 || !strings.Contains(out, `the export calls the signer "x PASS forged linezzz`) || !strings.Contains(out, "…(cut)") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	onlyReportLines(t, out, "PASS", "FAIL", "NOT PROVED", "NOT ANCHORED", "NOT CHECKED")
}

// onlyReportLines fails when a line of the output is not a group heading, the
// result, or one of the statuses followed by text with no run of spaces in it.
func onlyReportLines(t *testing.T, out string, statuses ...string) {
	t.Helper()
	for _, l := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
		text, ok := strings.CutPrefix(l, "RESULT: ")
		if !ok && !strings.HasPrefix(l, "-- ") {
			if status := strings.TrimRight(l[:min(len(l), 14)], " "); !slices.Contains(statuses, status) {
				t.Fatalf("not a report line: %q", l)
			}
			text = l[14:]
		}
		if strings.Contains(text, "  ") {
			t.Fatalf("whitespace run inside a line: %q", l)
		}
	}
}

// The same for a change bundle: values from the file padded so that they
// would wrap into what looks like a line of their own. The bundle is signed
// again after the change. A padded gate name, runner, signer name, verdict
// word or manifest hash is printed by the line that reports it. A padded task
// id, board, workspace, repository or origin makes the bundle fail first, and
// the padded value is printed in the failure lines; the lines that would
// print it in a passing bundle are not reached. Each case checks that the
// padded value was printed somewhere and that no line is forged.
func TestPaddedValueCannotFakeAChangeBundleLine(t *testing.T) {
	forged := "x" + strings.Repeat(" ", 300) + "\nPASS          forged line" + strings.Repeat("z", 200)
	for name, pad := range map[string]func(p *auditexport.ChangePayload){
		"the task id":    func(p *auditexport.ChangePayload) { p.Change.TaskID += forged },
		"the workspace":  func(p *auditexport.ChangePayload) { p.WorkspaceID += forged },
		"the repository": func(p *auditexport.ChangePayload) { p.Change.Repository += forged },
		"a board":        func(p *auditexport.ChangePayload) { p.Change.Boards[0].RecordID += forged },
		"the runner": func(p *auditexport.ChangePayload) {
			p.GateResults.Evidence = strings.Replace(p.GateResults.Evidence, `"runnerId":"`, `"runnerId":"x`+strings.Repeat(" ", 300)+`\nPASS          forged line `, 1)
			p.GateResults.EvidenceSHA256 = exampleHash(p.GateResults.Evidence)
		},
		"the origin": func(p *auditexport.ChangePayload) { p.Origin += forged },
		"a gate's name": func(p *auditexport.ChangePayload) {
			p.GateResults.Evidence = strings.Replace(p.GateResults.Evidence, `"name":"lint"`, `"name":"x`+strings.Repeat(" ", 300)+`\nPASS          forged line"`, 1)
			p.GateResults.EvidenceSHA256 = exampleHash(p.GateResults.Evidence)
		},
		"a signer's printed name":   func(p *auditexport.ChangePayload) { p.Signatures[0].PrintedName += forged },
		"the review verdict's word": func(p *auditexport.ChangePayload) { p.Change.ReviewVerdict.Verdict += forged },
		"a run manifest's hash":     func(p *auditexport.ChangePayload) { p.RunManifests[0].ContentHash += forged },
	} {
		p := exampleChange(t)
		pad(&p)
		path := filepath.Join(t.TempDir(), "padded.json")
		if err := os.WriteFile(path, sealed(t, p, nil), 0o644); err != nil {
			t.Fatal(err)
		}
		dir := exampleFiles(t)
		code, out := runTool(t, append(changeArgs(dir), path)...)
		if code == 2 || strings.Contains(out, "\nPASS          forged line") || !strings.Contains(out, "forged line") {
			t.Errorf("%s: exit %d:\n%s", name, code, out)
		}
		onlyReportLines(t, out, "PASS", "FAIL", "NOT PROVED", "NOT ANCHORED", "NOT CHECKED")
	}
}
