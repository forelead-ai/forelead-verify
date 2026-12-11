package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/forelead-ai/forelead-verify/internal/auditexport"
)

func otherInstanceKey() ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("forelead audit-verify worked example, NOT A REAL KEY: another instance"))
	return ed25519.NewKeyFromSeed(seed[:])
}

func sealedExport(t *testing.T, b auditexport.Bundle, key ed25519.PrivateKey, under *auditexport.Bundle) []byte {
	t.Helper()
	text := func(b auditexport.Bundle) string {
		raw, err := json.Marshal(b)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	signed := b
	if under != nil {
		signed = *under
	}
	env, err := auditexport.SignExport(text(signed), key)
	if err != nil {
		t.Fatal(err)
	}
	env.Payload = text(b)
	return indent(t, env)
}

func signedExamples(t *testing.T) map[string][]byte {
	t.Helper()
	good := exampleBundle(t)
	changed := exampleBundle(t)
	changed.Records[0].Canonical = strings.Replace(changed.Records[0].Canonical, "Example change", "Example change, edited later", 1)
	var unsigned auditexport.ChangeEnvelope
	if err := json.Unmarshal(sealedExport(t, good, exampleInstanceKey(), nil), &unsigned); err != nil {
		t.Fatal(err)
	}
	unsigned.InstanceSignature = auditexport.InstanceSignature{}
	files := map[string][]byte{
		"example-signed-export.json":             sealedExport(t, good, exampleInstanceKey(), nil),
		"broken-signed-export-changed.json":      sealedExport(t, changed, exampleInstanceKey(), &good),
		"broken-signed-export-other-key.json":    sealedExport(t, good, otherInstanceKey(), nil),
		"broken-signed-export-no-signature.json": indent(t, unsigned),
	}
	parts := exampleParts(t, "ws-example")
	for i, p := range parts {
		files[fmt.Sprintf("example-signed-export-part-%d-of-%d.json", i+1, len(parts))] = sealedExport(t, p, exampleInstanceKey(), nil)
	}
	return files
}

func TestWorkedSignedExample(t *testing.T) {
	dir := exampleFiles(t)
	head, _ := os.ReadFile(filepath.Join(dir, "example-head.txt"))
	args := append(changeArgs(dir), "-head", string(head))
	key, other := exampleInstancePublic(), hex.EncodeToString(otherInstanceKey().Public().(ed25519.PublicKey))
	operator := "NOT CHECKED   the operator's honesty: the instance signature proves the export came from the holder of the instance key and was not changed since; it proves nothing against a dishonest operator of that instance, who could have rewritten the trail before signing: the chain heads you kept outside the instance and the passkey proofs are what cover that"
	failed := ": FAILED: this export does not match what Forelead recorded"
	for _, c := range []struct {
		file   string
		code   int
		lines  []string
		result string
	}{
		{"example-signed-export.json", 0, []string{
			"PASS          signed by this instance: yes: this export is exactly what instance key " + key + " signed (signer list, role: instance at https://forelead.example)", operator},
			"RESULT: 9 PASS, 0 FAIL, 0 NOT PROVED, 0 NOT ANCHORED: nothing failed, and nothing was left unproved or unanchored; the NOT CHECKED lines say what no check here covers"},
		{"broken-signed-export-changed.json", 1, []string{
			"FAIL          signed by this instance: no: this export is not what the instance key signed: it was changed after signing, or its signature was",
			"FAIL          record task-example-1 version 1: its content does not match its content hash", operator},
			"RESULT: 6 PASS, 3 FAIL, 0 NOT PROVED, 0 NOT ANCHORED" + failed},
		{"broken-signed-export-other-key.json", 1, []string{
			"FAIL          signed by this instance: no: this export is signed with instance key " + other + ", which is not in the signer list", operator},
			"RESULT: 8 PASS, 1 FAIL, 0 NOT PROVED, 0 NOT ANCHORED" + failed},
		{"broken-signed-export-no-signature.json", 1, []string{
			"FAIL          signed by this instance: no: this export has no instance signature", operator},
			"RESULT: 8 PASS, 1 FAIL, 0 NOT PROVED, 0 NOT ANCHORED" + failed},
		{"example-export.json", 0, []string{
			"NOT CHECKED   signed by this instance: no: this export is not in a signed envelope, so it has no instance signature: it was made before exports were signed, or taken out of its envelope since, and nothing in it shows that it came from the instance unchanged; the chain heads you kept outside the instance and the passkey proofs are what make a rewritten file fail"},
			"RESULT: 8 PASS, 0 FAIL, 0 NOT PROVED, 0 NOT ANCHORED: nothing failed, and nothing was left unproved or unanchored; the NOT CHECKED lines say what no check here covers"},
	} {
		t.Run(c.file, func(t *testing.T) {
			code, out := runTool(t, append(slices.Clone(args), filepath.Join(dir, c.file))...)
			if code != c.code || !strings.HasSuffix(out, "\n"+c.result+"\n") || !strings.Contains(out, "\n-- instance signature --\n") {
				t.Fatalf("exit %d (want %d), want last line %q in:\n%s", code, c.code, c.result, out)
			}
			for _, l := range c.lines {
				if !strings.Contains(out, "\n"+l+"\n") {
					t.Fatalf("want line %q in:\n%s", l, out)
				}
			}
			if c.code != 0 && strings.Contains(out, "signed by this instance: yes") {
				t.Fatalf("a broken file is said to be signed:\n%s", out)
			}
			onlyReportLines(t, out, "PASS", "FAIL", "NOT PROVED", "NOT ANCHORED", "NOT CHECKED")
		})
	}

	parts := []string{filepath.Join(dir, "example-signed-export-part-2-of-3.json"), filepath.Join(dir, "example-signed-export-part-3-of-3.json"), filepath.Join(dir, "example-signed-export-part-1-of-3.json")}
	partsArgs := append(changeArgs(dir), "-head", strings.TrimSpace(string(examples(t)["example-head-parts.txt"])))
	code, out := runTool(t, append(partsArgs, parts...)...)
	if code != 0 || !strings.HasPrefix(out, "JOINED: 3 files checked as one export of events 1 to 9\n") || !strings.Contains(out, "\n"+operator+"\n") {
		t.Fatalf("signed parts: exit %d:\n%s", code, out)
	}
	for _, p := range []string{parts[2], parts[0], parts[1]} {
		if l := "PASS          signed by this instance: yes: " + p + " is exactly what instance key " + key + " signed"; !strings.Contains(out, "\n"+l) {
			t.Fatalf("want line %q in:\n%s", l, out)
		}
	}

	if code, out := runTool(t, "-print-signers", filepath.Join(dir, "example-signed-export.json")); code != 0 || !strings.Contains(out, `"Example Approver"`) {
		t.Fatalf("print-signers: exit %d:\n%s", code, out)
	}
	if code, out := runTool(t, "-print-signers", filepath.Join(dir, "broken-signed-export-changed.json")); code != 1 || !strings.Contains(out, "not what the instance key in it signed") {
		t.Fatalf("print-signers of a changed export: exit %d:\n%s", code, out)
	}
}
