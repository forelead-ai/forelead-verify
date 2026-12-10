package auditexport

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

// split cuts the fixture's trail into parts holding the events of each span,
// each with the chain head it was made at; the record and signature go with
// the part that holds their record.signed event.
func split(t *testing.T, b Bundle, heads []uint64, spans ...[2]uint64) []Part {
	t.Helper()
	from := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	var parts []Part
	for i, s := range spans {
		p := b
		p.Selection, p.FirstSequence, p.LastSequence = Selection{From: &from}, s[0], s[1]
		p.Events = slices.Clone(b.Events[s[0]-1 : s[1]])
		p.ChainHead = Head{Sequence: heads[i], Hash: b.Events[heads[i]-1].Hash}
		if s[0] > 4 || s[1] < 4 {
			p.Records, p.Signatures = []Record{}, []Signature{}
		}
		parts = append(parts, Part{Name: "part-" + string(rune('a'+i)) + ".json", Raw: marshal(t, p)})
	}
	return parts
}

func marshal(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// Several parts give exactly the lines of one file holding all of them, with
// the head of the part made last.
func TestPartsAreCheckedAsOneFile(t *testing.T) {
	b := fixture(t)
	b.Selection.From = new(time.Time)
	*b.Selection.From = time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	in := Input{RPID: rp, Origin: origin, Signers: marshal(t, SignerList{Format: SignersFormat, Signers: signerList(t, b)}), Strict: true}
	in.Heads = []byte("3:" + b.Events[2].Hash + " noted\n5:" + b.Events[4].Hash + "\n")
	whole, err := Verify(marshal(t, b), in)
	if err != nil || whole.Code != 0 {
		t.Fatalf("%v %+v", err, whole)
	}
	for name, parts := range map[string][]Part{
		"two parts":             split(t, b, []uint64{4, 5}, [2]uint64{1, 2}, [2]uint64{3, 5}),
		"three parts, shuffled": split(t, b, []uint64{5, 4, 3}, [2]uint64{5, 5}, [2]uint64{3, 4}, [2]uint64{1, 2}),
	} {
		got, err := VerifyParts(parts, in)
		if err != nil || !slices.Equal(got.Lines, whole.Lines) || got.Summary() != whole.Summary() || got.Code != 0 {
			t.Fatalf("%s: %v\n%+v\nwant\n%+v", name, err, got, whole)
		}
		if got.Joined != "2 files checked as one export of events 1 to 5" && got.Joined != "3 files checked as one export of events 1 to 5" {
			t.Fatalf("%s: joined %q", name, got.Joined)
		}
	}
}

// The head used is that of the part made last, whatever its place: here the
// first part was made after the trail grew past the last event in any file.
func TestPartsUseTheNewestHead(t *testing.T) {
	b := fixture(t)
	parts := split(t, b, []uint64{5, 4}, [2]uint64{1, 2}, [2]uint64{3, 4})
	out, err := VerifyParts(parts, Input{RPID: rp, Origin: origin})
	if err != nil || !strings.Contains(linesOf(out), "NOT PROVED events after 4 (up to 5) are not in this export") {
		t.Fatalf("%v\n%s", err, linesOf(out))
	}
}

// A record version two parts hold alike is taken once; the same version with
// other content is two record versions, as it would be in one file.
func TestPartsRecordsInTwoParts(t *testing.T) {
	b := fixture(t)
	parts := split(t, b, []uint64{2, 5}, [2]uint64{1, 2}, [2]uint64{3, 5})
	var first Bundle
	if err := json.Unmarshal(parts[0].Raw, &first); err != nil {
		t.Fatal(err)
	}
	first.Records = b.Records
	parts[0].Raw = marshal(t, first)
	in := Input{RPID: rp, Origin: origin}
	if out, err := VerifyParts(parts, in); err != nil || out.Fail != 0 || !strings.Contains(linesOf(out), "PASS a forelead-audit-export-v1 file for workspace ws-1: 5 events, 1 record versions, 1 signatures") {
		t.Fatalf("%v\n%s", err, linesOf(out))
	}
	// Twice in one part is twice in one file.
	first.Records = []Record{b.Records[0], b.Records[0]}
	parts[0].Raw = marshal(t, first)
	if out, err := VerifyParts(parts, in); err != nil || out.Code != 1 || !strings.Contains(linesOf(out), "FAIL record task-1 version 1 appears more than once in the export") {
		t.Fatalf("%v\n%s", err, linesOf(out))
	}
	first.Records = []Record{b.Records[0]}
	first.Records[0].Canonical = `{"title":"Ship it later"}`
	parts[0].Raw = marshal(t, first)
	if out, err := VerifyParts(parts, in); err != nil || out.Code != 1 || !strings.Contains(linesOf(out), "FAIL record task-1 version 1 appears more than once in the export") {
		t.Fatalf("%v\n%s", err, linesOf(out))
	}
}

// What cannot be one export is a usage error that names the files.
func TestPartsThatAreNotOneExport(t *testing.T) {
	b := fixture(t)
	in := Input{RPID: rp, Origin: origin}
	good := func() []Part {
		return split(t, b, []uint64{2, 3, 5}, [2]uint64{1, 2}, [2]uint64{3, 3}, [2]uint64{4, 5})
	}
	with := func(i int, change func(*Bundle)) []Part {
		parts := good()
		var p Bundle
		if err := json.Unmarshal(parts[i].Raw, &p); err != nil {
			t.Fatal(err)
		}
		change(&p)
		parts[i].Raw = marshal(t, p)
		return parts
	}
	other := time.Date(2026, 10, 2, 0, 0, 0, 0, time.UTC)
	for name, c := range map[string]struct {
		parts []Part
		want  string
	}{
		"a change bundle": {append(good(), Part{"bundle.json", []byte(`{"format":"` + ChangeFormat + `"}`)}), "bundle.json is a change bundle: a change bundle is checked on its own, never together with other files"},
		"not an export":   {append(good(), Part{"x.json", []byte(`{"format":"other"}`)}), `x.json: unknown export format "other" (this checker reads forelead-audit-export-v1)`},
		"an ids export":   {with(1, func(p *Bundle) { p.Selection = Selection{IDs: []string{"task-1"}} }), "part-b.json is not an export of a date range, so it is not a part of one: check it on its own"},
		"not contiguous":  {with(1, func(p *Bundle) { p.Contiguous = false }), "part-b.json is not an export of a date range"},
		"ids and a range": {with(1, func(p *Bundle) { p.Selection.IDs = []string{"task-1"} }), "part-b.json is not an export of a date range"},
		"no range":        {with(1, func(p *Bundle) { p.Selection = Selection{} }), "part-b.json is not an export of a date range"},
		"no events":       {with(1, func(p *Bundle) { p.FirstSequence, p.LastSequence, p.Events = 0, 0, []Event{} }), "part-b.json holds no events, so it is not a part of an export made in parts: check it on its own"},
		"no events, and fields that are no span": {with(1, func(p *Bundle) { p.FirstSequence, p.LastSequence, p.Events = 3, 2, []Event{} }),
			"part-b.json says it covers events 3 to 2, which is no span of events, so it cannot be put in order with the others: check it on its own"},
		"no first sequence": {with(1, func(p *Bundle) { p.FirstSequence = 0 }), "part-b.json says it covers events 0 to 3, which is no span of events"},
		"another workspace": {with(2, func(p *Bundle) { p.WorkspaceID = "ws-2\x1b[31m" }),
			`part-a.json is an export of workspace "ws-1" and part-c.json of workspace "ws-2\x1b[31m": the parts of one export are all of one workspace`},
		"a workspace with a space": {with(2, func(p *Bundle) { p.WorkspaceID = "ws-1 " }),
			`part-a.json is an export of workspace "ws-1" and part-c.json of workspace "ws-1 ": the parts of one export are all of one workspace`},
		"another end of the range": {with(1, func(p *Bundle) { p.Selection.To = &other }),
			"part-a.json was asked for from 2026-10-01T00:00:00Z and part-b.json from 2026-10-01T00:00:00Z to 2026-10-02T00:00:00Z: the parts of one export are all asked for with one date range"},
		"another start of the range": {with(1, func(p *Bundle) { p.Selection.From = &other }),
			"part-a.json was asked for from 2026-10-01T00:00:00Z and part-b.json from 2026-10-02T00:00:00Z: the parts of one export are all asked for with one date range"},
		"a missing part":      {append(good()[:1], good()[2]), "events 3 to 3 are in none of the files: a part is missing between part-a.json and part-c.json; or, if every part the instance gave you is here, the instance left these events out, and this is not a whole trail. In sequence order the files are: part-a.json (events 1 to 2), part-c.json (events 4 to 5)"},
		"the same part twice": {append(good(), good()[1]), "part-b.json and part-b.json overlap: both hold event 3. In sequence order the files are: part-a.json (events 1 to 2), part-b.json (events 3 to 3), part-b.json (events 3 to 3), part-c.json (events 4 to 5)"},
		"overlapping parts":   {with(0, func(p *Bundle) { p.LastSequence = 3 }), "part-a.json and part-b.json overlap: both hold event 3."},
		"one file":            {good()[:1], "an export in parts is checked from two files or more"},
	} {
		if out, err := VerifyParts(c.parts, in); err == nil || !strings.HasPrefix(err.Error(), c.want) || len(out.Lines) != 0 {
			t.Errorf("%s: %v %+v", name, err, out)
		}
	}
}

// The files are bounded in number and in size, before anything is read.
func TestPartsLimits(t *testing.T) {
	in := Input{RPID: rp, Origin: origin}
	small := Part{"p.json", []byte(`{}`)}
	big := Part{"big.json", make([]byte, MaxExport+1)}
	many := slices.Repeat([]Part{small}, MaxParts+1)
	together := slices.Repeat([]Part{{"full.json", make([]byte, MaxExport)}}, MaxJoined/MaxExport+1)
	for name, c := range map[string]struct {
		parts []Part
		in    Input
		want  string
	}{
		"too many files":         {many, in, "an export is checked from at most 64 files at once, and 65 were given"},
		"one file too large":     {[]Part{small, big}, in, "big.json is larger than 134217728 bytes"},
		"too large together":     {together, in, "the files are larger than 1073741824 bytes together"},
		"no relying party first": {many, Input{Origin: origin}, "the relying party ID and the origin are both required"},
	} {
		if _, err := VerifyParts(c.parts, c.in); err == nil || err.Error() != c.want {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// partOf is a part of b's workspace holding events with the fields and head
// given; the record and signature go with the part that holds event 4, their
// record.signed event.
func partOf(t *testing.T, b Bundle, name string, first, last uint64, events []Event, head Head) Part {
	t.Helper()
	from := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	p := b
	p.Selection, p.FirstSequence, p.LastSequence, p.Events, p.ChainHead = Selection{From: &from}, first, last, events, head
	if !slices.ContainsFunc(events, func(e Event) bool { return e.Sequence == 4 }) {
		p.Records, p.Signatures = []Record{}, []Signature{}
	}
	return Part{name, marshal(t, p)}
}

// rewritten is the fixture with event i (from 1) changed and every later hash
// and its own head made to match, as someone who controls the instance would.
func rewritten(t *testing.T, i int) Bundle {
	t.Helper()
	b := fixture(t)
	b.Events = slices.Clone(b.Events)
	b.Events[i-1].OccurredAt = "2026-10-0" + string(rune('0'+i)) + "T06:00:00Z"
	rehash(t, &b, i-1)
	return b
}

// What each part says of itself is compared with the parts together: the
// chain head it was made at, and its first and last event. An honest server
// gives none of these lines (TestPartsAreCheckedAsOneFile).
func TestPartsAreHeldToWhatTheySay(t *testing.T) {
	b := fixture(t)
	e := b.Events
	head := func(n int) Head { return Head{uint64(n), e[n-1].Hash} }
	later := rewritten(t, 3)
	other := strings.Repeat("cd", 32)
	in := Input{RPID: rp, Origin: origin, Strict: true}
	for name, c := range map[string]struct {
		parts []Part
		head  string
		want  []string
	}{
		// Part a was made before event 3 was rewritten, part b after; the head given is the rewritten one.
		"a trail rewritten between downloads": {[]Part{partOf(t, b, "a.json", 1, 2, e[0:2], head(3)), partOf(t, later, "b.json", 3, 5, later.Events[2:5], later.ChainHead)},
			"5:" + later.ChainHead.Hash, []string{"FAIL a.json says the trail ended at event 3 with hash " + e[2].Hash + ", but that event in the parts has hash " + later.Events[2].Hash + ": the trail was rewritten after that part was made, or a file was changed"}},
		"a part's head against its own last event": {[]Part{partOf(t, b, "a.json", 1, 2, e[0:2], Head{2, other}), partOf(t, b, "b.json", 3, 5, e[2:5], head(5))},
			"5:" + e[4].Hash, []string{"FAIL a.json says the trail ended at event 2 with hash " + other + ", but that event in the parts has hash " + e[1].Hash + ": the trail was rewritten after that part was made, or a file was changed"}},
		"two older heads at one event": {[]Part{partOf(t, b, "a.json", 1, 1, e[0:1], head(3)), partOf(t, b, "b.json", 2, 2, e[1:2], Head{3, other}), partOf(t, b, "c.json", 3, 5, e[2:5], head(5))},
			"5:" + e[4].Hash, []string{"FAIL b.json says the trail ended at event 3 with hash " + other + ", but that event in the parts has hash " + e[2].Hash}},
		"two heads at an event no part holds": {[]Part{partOf(t, b, "a.json", 1, 2, e[0:2], Head{9, strings.Repeat("ab", 32)}), partOf(t, b, "b.json", 3, 5, e[2:5], Head{9, other})},
			"", []string{"FAIL a.json and b.json say the trail ended at event 9 with two different hashes, " + strings.Repeat("ab", 32) + " and " + other + ": one trail cannot have both, so it was rewritten between the two downloads, or a file was changed"}},
		"a part holding events past its own head": {[]Part{partOf(t, b, "a.json", 1, 3, e[0:3], head(2)), partOf(t, b, "b.json", 4, 5, e[3:5], head(5))},
			"5:" + e[4].Hash, []string{"FAIL a.json holds event 3 but says the chain ended at 2 when it was made"}},
		// Where the check of the trail's end already says it, a part adds no second line.
		"the newest head against the last event": {[]Part{partOf(t, b, "a.json", 1, 2, e[0:2], head(2)), partOf(t, b, "b.json", 3, 5, e[2:5], Head{5, other})},
			"", []string{"FAIL the last event does not match the chain head hash in the export"}},
		"the last part past the newest head": {[]Part{partOf(t, b, "a.json", 1, 2, e[0:2], head(3)), partOf(t, b, "b.json", 3, 5, e[2:5], head(4))},
			"", []string{"FAIL the export holds event 5 but says the chain ended at 4"}},
		// Head 3 is event 3's own, but b.json holds events after it; a.json, made later, gives the newest head.
		"a part past its own head, before the newest": {[]Part{partOf(t, b, "a.json", 1, 2, e[0:2], head(5)), partOf(t, b, "b.json", 3, 5, e[2:5], head(3))},
			"5:" + e[4].Hash, []string{"FAIL b.json holds event 5 but says the chain ended at 3 when it was made"}},
		// A middle part whose fields claim events it does not hold: the events are missing, not the part.
		"a part with fields and no events": {[]Part{partOf(t, b, "a.json", 1, 2, e[0:2], head(2)), partOf(t, b, "m.json", 3, 3, []Event{}, head(3)), partOf(t, b, "b.json", 4, 5, e[3:5], head(5))},
			"5:" + e[4].Hash, []string{"FAIL events 3 to 3 are missing from the middle of the export", "FAIL m.json says it covers events 3 to 3 but holds none"}},
		// No part holds an event: each says which events it should have held.
		"every part with fields and no events": {[]Part{partOf(t, b, "a.json", 1, 1, []Event{}, head(5)), partOf(t, b, "b.json", 2, 2, []Event{}, head(5))},
			"5:" + e[4].Hash, []string{"FAIL the export holds no events, so it cannot reach the head you gave", "FAIL a.json says it covers events 1 to 1 but holds none", "FAIL b.json says it covers events 2 to 2 but holds none"}},
		// Fields the wrong way round are put in order by the events, and fail as in one file.
		"fields the wrong way round": {[]Part{partOf(t, b, "b.json", 3, 5, e[2:5], head(5)), partOf(t, b, "a.json", 6, 1, e[0:2], head(2))},
			"5:" + e[4].Hash, []string{"FAIL a.json says it covers events 6 to 1 but holds 1 to 2"}},
		// Fields 1 to 2 holding 1 to 3, and 3 to 5 holding 4 to 5: the lies cancel out in the joined trail.
		"fields that do not match the events": {[]Part{partOf(t, b, "a.json", 1, 2, e[0:3], head(3)), partOf(t, b, "b.json", 3, 5, e[3:5], head(5))},
			"5:" + e[4].Hash, []string{"FAIL a.json says it covers events 1 to 2 but holds 1 to 3", "FAIL b.json says it covers events 3 to 5 but holds 4 to 5"}},
		// The joined first and last event come from the fields too, so the whole is held to them.
		"a first event missing": {[]Part{partOf(t, b, "a.json", 1, 2, e[1:2], head(2)), partOf(t, b, "b.json", 3, 5, e[2:5], head(5))},
			"5:" + e[4].Hash, []string{"FAIL the export says it covers events 1 to 5 but holds 2 to 5", "FAIL a.json says it covers events 1 to 2 but holds 2 to 2"}},
	} {
		in.Head = c.head
		out, err := VerifyParts(c.parts, in)
		got := linesOf(out)
		if err != nil || out.Code != 1 {
			t.Errorf("%s: %v\n%s", name, err, got)
		}
		for _, l := range c.want {
			if !strings.Contains(got, l) {
				t.Errorf("%s: want %q in\n%s", name, l, got)
			}
		}
		if strings.Count(got, "FAIL ") != len(c.want) {
			t.Errorf("%s: want %d FAIL lines in\n%s", name, len(c.want), got)
		}
	}
}

// The joined trail is checked as one: no event may be missing between the
// first and the last, each part's first event must link to the part before
// it, and a signature is in one part only.
func TestPartsJoinedAsOneTrail(t *testing.T) {
	b := fixture(t)
	e := b.Events
	head := func(n int) Head { return Head{uint64(n), e[n-1].Hash} }
	early := rewritten(t, 2)
	twice := func() Part {
		p := b
		from := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
		p.Selection, p.FirstSequence, p.LastSequence, p.Events, p.ChainHead = Selection{From: &from}, 1, 2, e[0:2], head(2)
		return Part{"a.json", marshal(t, p)}
	}
	in := Input{RPID: rp, Origin: origin}
	for name, c := range map[string]struct {
		parts []Part
		want  string
	}{
		"an event missing from a part": {[]Part{partOf(t, b, "a.json", 1, 3, []Event{e[0], e[2]}, head(3)), partOf(t, b, "b.json", 4, 5, e[3:5], head(5))},
			"FAIL events 2 to 2 are missing from the middle of the export"},
		"a part from a trail rewritten before it": {[]Part{partOf(t, b, "a.json", 1, 2, e[0:2], head(2)), partOf(t, early, "b.json", 3, 5, early.Events[2:5], early.ChainHead)},
			"FAIL event 3 does not link to event 2: the chain is broken between them"},
		"one signature in two parts": {[]Part{twice(), partOf(t, b, "b.json", 3, 5, e[2:5], head(5))},
			`FAIL signature sig-1: record task-1 version 1, "release:approved": another signature in the export has the same id`},
	} {
		out, err := VerifyParts(c.parts, in)
		if err != nil || out.Code != 1 || !strings.Contains(linesOf(out), c.want+"\n") {
			t.Errorf("%s: %v want %q in\n%s", name, err, c.want, linesOf(out))
		}
	}
}

// The events of all the parts together are bounded too: the bytes alone allow
// far more of the smallest events than memory does. They are counted before
// any file is read in full, so a.json's format, which a full read would refuse
// first, is never looked at.
func TestPartsEventBound(t *testing.T) {
	part := func(name, format string, n int) Part {
		raw := `{"format":"` + format + `","workspaceId":"ws-1","selection":{"from":"2026-10-01T00:00:00Z"},"contiguous":true,"firstSequence":1,"lastSequence":1,"events":[` +
			strings.Repeat("{},", n-1) + `{}]}`
		return Part{name, []byte(raw)}
	}
	_, err := VerifyParts([]Part{part("a.json", "not-an-export", MaxJoinedEvents/2), part("b.json", Format, MaxJoinedEvents/2+1)}, Input{RPID: rp, Origin: origin})
	if err == nil || err.Error() != "the files hold more than 3200000 events together" {
		t.Fatal(err)
	}
	// The full parse decodes every events array a file gives, so each one is
	// counted: the key twice, in other letter case, or first with no array.
	many := "[" + strings.Repeat("{},", MaxJoinedEvents/2) + "{}]"
	for name, keys := range map[string]string{
		"the key twice":               `"events":` + many + `,"events":[]`,
		"the key in capitals":         `"EVENTS":` + many + `,"events":[]`,
		"first with no array":         `"events":5,"events":` + many,
		"an element that is no event": `"events":[5],"Events":` + many,
	} {
		raw := []byte(`{"format":"` + Format + `","workspaceId":"ws-1","selection":{"from":"2026-10-01T00:00:00Z"},"contiguous":true,` + keys + `}`)
		_, err := VerifyParts([]Part{{"a.json", raw}, {"b.json", raw}}, Input{RPID: rp, Origin: origin})
		if err == nil || err.Error() != "the files hold more than 3200000 events together" {
			t.Errorf("%s: %v", name, err)
		}
	}
}
