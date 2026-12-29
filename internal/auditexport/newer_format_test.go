package auditexport

import (
	"strings"
	"testing"
)

func TestANewerFormatIsNoMismatch(t *testing.T) {
	in := Input{RPID: rp, Origin: origin}
	newer := `{"format":"forelead-audit-export-v3-needs-forelead-verify-9","events":[]}`
	env, err := SignExport(newer, exportInstance("example"))
	if err != nil {
		t.Fatal(err)
	}
	signed := string(marshal(t, env))
	env.InstanceSignature.Signature = strings.Repeat("0", len(env.InstanceSignature.Signature))
	badlySigned := string(marshal(t, env))
	env.InstanceSignature = InstanceSignature{}
	unsigned := string(marshal(t, env))
	for name, raw := range map[string]string{
		"an export":       newer,
		"a signed export": signed,
		"a new envelope":  `{"format":"forelead-signed-audit-export-v2"}`,
		"a change bundle": `{"format":"forelead-change-bundle-v9"}`,
	} {
		out, err := Verify([]byte(raw), in)
		if err == nil || !strings.Contains(err.Error(), "no result for or against the file") || len(out.Lines) != 0 {
			t.Errorf("%s: %v %+v", name, err, out)
		}
	}
	for _, raw := range []string{
		`{"format":"other-v2"}`, `{"format":"forelead-audit-export"}`, `{"format":1}`,
		`{"format":"forelead-audit-export-v0"}`, `{"format":"forelead-audit-export-v1junk"}`, `{"format":"forelead-audit-export-v9junk"}`, `{"format":"forelead-change-bundle-v1-later"}`,
		newer[:len(newer)-1], newer + `{}`, badlySigned, unsigned,
		`{"format":"forelead-audit-export-v9","format":"forelead-audit-export-v9"}`,
		`{"format":"forelead-audit-export-v9","format":"other"}`, `{"format":"forelead-audit-export-v9","Format":"other"}`,
	} {
		if out, err := Verify([]byte(raw), in); err != nil || out.Fail != 1 {
			t.Errorf("%s: %v %+v", raw, err, out)
		}
	}
	if _, err := VerifyParts([]Part{{"a.json", []byte(newer)}, {"b.json", []byte(newer)}}, in); err == nil || !strings.Contains(err.Error(), "a.json: ") || !strings.Contains(err.Error(), "no result for or against the file") {
		t.Errorf("parts: %v", err)
	}
}

func TestAKnownFormatNamedAfterANewerOneIsStillChecked(t *testing.T) {
	raw := string(marshal(t, fixture(t)))
	twice := `{"format":"forelead-audit-export-v9",` + raw[1:]
	for _, strict := range []bool{false, true} {
		in := Input{RPID: rp, Origin: origin, Strict: strict}
		want, err := Verify([]byte(raw), in)
		if err != nil || want.Pass == 0 {
			t.Fatalf("%v %s", err, want.Summary())
		}
		if got, err := Verify([]byte(twice), in); err != nil || got.Summary() != want.Summary() {
			t.Errorf("strict %t: %v %s, want %s", strict, err, got.Summary(), want.Summary())
		}
	}
}

func TestAnUnknownFieldSaysHowToTellAChangeFromANewerFile(t *testing.T) {
	f := completeChange(t)
	good := string(f.seal())
	for name, c := range map[string]struct {
		raw  string
		hint bool
	}{
		"in the envelope":       {strings.Replace(good, `"payload":`, `"later":1,"payload":`, 1), true},
		"in the signed content": {strings.Replace(good, `"payload":"{`, `"payload":"{\"later\":1,`, 1), true},
		"cut off":               {good[:len(good)-20], false},
	} {
		out, err := Verify([]byte(c.raw), Input{RPID: rp, Origin: origin, Signers: f.listFile()})
		got := said(Report{Lines: out.Lines})
		if err != nil || out.Code != 1 || out.Fail == 0 || strings.Contains(got, "or a newer Forelead wrote the file") != c.hint {
			t.Errorf("%s: %v %s\n%s", name, err, out.Summary(), got)
		}
	}
}

func TestABrokenFileInAKnownFormatFails(t *testing.T) {
	for _, format := range []string{Format, FormatV2, SignedFormat, ChangeFormat, ChangeFormatV2, ChangeFormatV3, ChangeFormatV4, ChangeFormatV5, ChangeFormatV6} {
		out, err := Verify([]byte(`{"format":"`+format+`","events":1}`), Input{RPID: rp, Origin: origin})
		if err != nil || out.Fail == 0 {
			t.Errorf("%s: %v %+v", format, err, out)
		}
	}
}
