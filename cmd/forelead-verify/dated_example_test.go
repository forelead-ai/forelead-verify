package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/forelead-ai/forelead-verify/internal/auditexport"
)

// The worked example with a forelead-signers-v3 list, the list the product
// exports: the same made-up change, in a trail whose first event enrols the
// approver's passkey and whose last records the list's download, so the
// list's dates and the trail can be compared.
func exampleDatedBundle(t *testing.T) auditexport.Bundle {
	t.Helper()
	b := exampleBundle(t)
	a := b.Signatures[0].Assertion
	key, _ := hex.DecodeString(a.PublicKey)
	enrolled, _ := json.Marshal(map[string]any{"userId": b.Signatures[0].SignerID, "credentialId": a.CredentialID, "publicKeySha256": auditexport.Fingerprint(key), "enrolledBy": auditexport.EnrolledByInvitation})
	events := []struct{ kind, payload string }{{auditexport.PasskeyRegisteredKind, string(enrolled)}}
	for _, e := range b.Events {
		events = append(events, struct{ kind, payload string }{e.Kind, e.Payload})
	}
	sum := sha256.Sum256(indent(t, exampleSignersV3(t)))
	listed, _ := json.Marshal(map[string]any{"actorId": "user-example-admin", "signers": 1, "revoked": 0, "instanceKeys": 0, "sha256": hex.EncodeToString(sum[:])})
	events = append(events, struct{ kind, payload string }{auditexport.SignersExportedKind, string(listed)})
	b.Events = nil
	var prev *auditexport.Event
	for i, ev := range events {
		when := time.Date(2026, 10, 1, 7+i, 0, 0, 0, time.UTC)
		if ev.kind == auditexport.SignersExportedKind {
			when = time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
		}
		e := nextEvent(t, prev, b.WorkspaceID, ev.kind, ev.payload, when)
		b.Events = append(b.Events, e)
		if ev.kind == "record.signed" {
			b.Signatures[0].SignedAt = e.OccurredAt // one clock reading, as the product writes them
		}
		prev = &e
	}
	n := len(b.Events)
	b.LastSequence, b.ChainHead = uint64(n), auditexport.Head{Sequence: uint64(n), Hash: b.Events[n-1].Hash}
	return b
}

// exampleSignersV3 is the list the product would export for the example
// workspace the next day: the approver's passkey, enrolled by invitation.
// The audit export is made after it, so it holds the list's download.
func exampleSignersV3(t *testing.T) auditexport.SignerList {
	t.Helper()
	a := exampleBundle(t).Signatures[0].Assertion
	return auditexport.SignerList{Format: auditexport.SignersFormatV3, WorkspaceID: "ws-example", ExportedAt: "2026-10-02T12:00:00Z", Signers: []auditexport.Signer{{
		Name: "Example Approver", UserID: "user-example-approver", CredentialID: a.CredentialID, PublicKey: a.PublicKey, EnrolledAt: "2026-10-01T07:00:00Z",
		EnrolledBy: auditexport.EnrolledByInvitation, EnrolledByBasis: auditexport.BasisRecorded}}}
}

func datedExamples(t *testing.T) map[string][]byte {
	t.Helper()
	b := exampleDatedBundle(t)
	revoked, other := exampleSignersV3(t), exampleSignersV3(t)
	revoked.Signers[0].RevokedAt = "2026-10-01T09:30:00Z"
	other.WorkspaceID = "ws-other"
	return map[string][]byte{
		"example-export-dated.json":              indent(t, b),
		"example-head-dated.txt":                 []byte(fmt.Sprintf("%d:%s\n", b.ChainHead.Sequence, b.ChainHead.Hash)),
		"example-signers-v3.json":                indent(t, exampleSignersV3(t)),
		"broken-signers-v3-revoked.json":         indent(t, revoked),
		"broken-signers-v3-other-workspace.json": indent(t, other),
	}
}

func TestWorkedExampleDated(t *testing.T) {
	dir := exampleFiles(t)
	files := examples(t)
	if _, err := auditexport.ParseSigners(files["example-signers-v3.json"]); err != nil {
		t.Fatalf("the example v3 list does not parse: %v", err)
	}
	head := strings.TrimSpace(string(files["example-head-dated.txt"]))
	failed := ": FAILED: this export does not match what Forelead recorded"
	for _, c := range []struct {
		signers string
		code    int
		lines   []string
		result  string
	}{
		{"example-signers-v3.json", 0, []string{
			"PASS          the signer list is for workspace ws-example, the workspace of this file",
			`PASS          signature sig-example-1: record task-example-1 version 1, "merge:approved": made at 2026-10-01T11:00:00Z, while Example Approver's passkey was in force (enrolled at 2026-10-01T07:00:00Z, not revoked when the list was made)`,
			"NOT CHECKED   each signature's time is the time of its record.signed event, the server's clock when the signature was recorded, and the date checks above rest on it: nothing in the file proves that time from outside the instance",
			"-- signer list and trail --",
			"PASS          event 7 records the export of this signer list (SHA-256 ",
			"PASS          the list's entry for Example Approver (passkey 6578616d706c652d63726564656e7469616c2d31) matches the audit trail: user user-example-approver, key hash ",
		}, "RESULT: 12 PASS, 0 FAIL, 0 NOT PROVED, 0 NOT ANCHORED: nothing failed, and nothing was left unproved or unanchored; the NOT CHECKED lines say what no check here covers"},
		{"broken-signers-v3-revoked.json", 1, []string{
			`FAIL          signature sig-example-1: record task-example-1 version 1, "merge:approved": made at 2026-10-01T11:00:00Z, at or after Example Approver's passkey was revoked at 2026-10-01T09:30:00Z (signer list)`,
			"NOT PROVED    the list's entry for Example Approver (passkey 6578616d706c652d63726564656e7469616c2d31) could not be compared with the audit trail in full: nothing in this file says when it was revoked",
		}, "RESULT: 9 PASS, 1 FAIL, 1 NOT PROVED, 0 NOT ANCHORED" + failed},
		{"broken-signers-v3-other-workspace.json", 1, []string{
			"FAIL          the file is for workspace ws-example, and the signer list is for workspace ws-other: a list vouches only for the passkeys of its own workspace",
		}, "RESULT: 8 PASS, 1 FAIL, 0 NOT PROVED, 0 NOT ANCHORED" + failed},
	} {
		t.Run(c.signers, func(t *testing.T) {
			code, out := runTool(t, "-rp-id", exampleRP, "-origin", exampleOrigin, "-signers", filepath.Join(dir, c.signers), "-head", head, "-strict", filepath.Join(dir, "example-export-dated.json"))
			if code != c.code || !strings.HasSuffix(out, "\n"+c.result+"\n") {
				t.Fatalf("exit %d (want %d), want last line %q in:\n%s", code, c.code, c.result, out)
			}
			for _, l := range c.lines {
				if !strings.Contains(out, "\n"+l) {
					t.Fatalf("want line %q in:\n%s", l, out)
				}
			}
			onlyReportLines(t, out, "PASS", "FAIL", "NOT PROVED", "NOT ANCHORED", "NOT CHECKED")
		})
	}
	// A v3 list says nothing about the old example's trail but its workspace and
	// dates: there, no event enrols the key, and the whole trail is in the file.
	code, out := runTool(t, append(anchoredArgs(t, dir)[:4], "-signers", filepath.Join(dir, "example-signers-v3.json"), filepath.Join(dir, "example-export.json"))...)
	if code != 1 || !strings.Contains(out, "does not match the audit trail: no event enrols it, yet this file holds the whole trail") {
		t.Fatalf("v3 list on a trail with no enrolment event: exit %d:\n%s", code, out)
	}
}
