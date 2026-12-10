package auditexport

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

const unanchoredEnd = "NOT ANCHORED end of the trail not anchored: the export's own chain head is all there is, so newer events could have been cut off; give -head with the head the owner published"

// noSavedHeadMatched replaces unanchoredEnd when saved heads were given and none is an event in the file.
const noSavedHeadMatched = "NOT ANCHORED end of the trail not anchored: no head you saved is an event in this export, so newer events could have been cut off"

// trailLines is the audit trail group of a check, each line as "STATUS text".
func trailLines(t *testing.T, b Bundle, head *Head, heads []SavedHead) []string {
	t.Helper()
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, l := range CheckWith(raw, Options{RPID: rp, Origin: origin, Head: head, Heads: heads}).Lines {
		if l.Group == "audit trail" {
			out = append(out, l.Status+" "+l.Text)
		}
	}
	return out
}

// savedHeadLines is what saved heads add to the trail lines: every line after
// the ones the same check gives without them, less the end-of-trail line that
// the saved heads replace when no -head is given. It fails when the saved heads
// change any other line.
func savedHeadLines(t *testing.T, b Bundle, head *Head, heads []SavedHead) []string {
	t.Helper()
	base, got := trailLines(t, b, head, nil), trailLines(t, b, head, heads)
	if head == nil && len(b.Events) > 0 {
		if base[len(base)-1] != unanchoredEnd {
			t.Fatalf("the check without saved heads does not end with the unanchored line: %q", base)
		}
		base = base[:len(base)-1]
	}
	if len(got) < len(base) || !slices.Equal(got[:len(base)], base) {
		t.Fatalf("saved heads changed the other trail lines:\n%q\nwithout them:\n%q", got, base)
	}
	return got[len(base):]
}

func rehash(t *testing.T, b *Bundle, from int) {
	t.Helper()
	for i := from; i < len(b.Events); i++ {
		if i > 0 {
			b.Events[i].PrevHash = b.Events[i-1].Hash
		}
		h, err := HashEvent(b.WorkspaceID, b.Events[i])
		if err != nil {
			t.Fatal(err)
		}
		b.Events[i].Hash = h
	}
	last := b.Events[len(b.Events)-1]
	b.ChainHead = Head{last.Sequence, last.Hash}
}

// What saved heads are for: head 3 was saved, then event 2 was rewritten and every
// later hash and the file's own chain head made to match. Nothing in the file
// disagrees with itself; only the saved head catches it, and the line names it.
func TestSavedHeadCatchesATrailRewrittenAfterIt(t *testing.T) {
	b := fixture(t)
	saved := SavedHead{Head{3, b.Events[2].Hash}, "2026-10-03 noted"}
	b.Events[1].Payload = `{"taskId":"task-1","note":"rewritten"}`
	rehash(t, &b, 1)
	if r := trailLines(t, b, nil, nil); slices.ContainsFunc(r, func(l string) bool { return strings.HasPrefix(l, "FAIL") }) {
		t.Fatalf("the rewritten file should agree with itself: %q", r)
	}
	want := []string{
		fmt.Sprintf(`FAIL event 3 has hash %s, but you saved 3:%s (the list's note: "2026-10-03 noted") as a head: the trail was rewritten after that head was saved, or this list is for another workspace`, b.Events[2].Hash, saved.Hash),
		noSavedHeadMatched,
	}
	if got := savedHeadLines(t, b, nil, []SavedHead{saved}); !slices.Equal(got, want) {
		t.Fatalf("got\n%q\nwant\n%q", got, want)
	}
	raw, _ := json.Marshal(b)
	if r := CheckWith(raw, Options{RPID: rp, Origin: origin, Heads: []SavedHead{saved}}); len(r.Failures) != 1 {
		t.Fatalf("want exactly the saved head's failure: %q", r.Failures)
	}
}

// The limit: a rewrite after the newest saved head is not caught. Head 3 still
// matches and the two events after it are only NOT ANCHORED.
func TestSavedHeadDoesNotCoverEventsAfterIt(t *testing.T) {
	b := fixture(t)
	saved := SavedHead{Head{3, b.Events[2].Hash}, ""}
	b.Events[4].Payload = `{"taskId":"task-1","note":"rewritten"}`
	rehash(t, &b, 4)
	want := []string{
		"PASS event 3 matches the head you saved, 3:" + saved.Hash,
		"NOT ANCHORED events 4 to 5 come after the newest head you saved that this export holds (event 3), so nothing outside the file vouches for them",
	}
	if got := savedHeadLines(t, b, nil, []SavedHead{saved}); !slices.Equal(got, want) {
		t.Fatalf("got\n%q\nwant\n%q", got, want)
	}
	raw, _ := json.Marshal(b)
	if r := CheckWith(raw, Options{RPID: rp, Origin: origin, Heads: []SavedHead{saved}}); len(r.Failures) != 0 {
		t.Fatalf("failures: %q", r.Failures)
	}
}

func TestSavedHeadOutcomes(t *testing.T) {
	whole := fixture(t)
	h := func(seq int) string { return whole.Events[seq-1].Hash }
	other := strings.Repeat("ab", 32)
	s := func(seq int, hash, note string) SavedHead { return SavedHead{Head{uint64(seq), hash}, note} }

	rangeFrom3 := fixture(t) // a date range that starts after event 1
	rangeFrom3.Events, rangeFrom3.FirstSequence = rangeFrom3.Events[2:], 3
	oneEvent := fixture(t) // a date range that holds event 1 only
	oneEvent.Events, oneEvent.LastSequence = oneEvent.Events[:1], 1
	rangeTo3 := fixture(t) // a date range that ends before the chain head
	rangeTo3.Events, rangeTo3.LastSequence = rangeTo3.Events[:3], 3
	ids := fixture(t) // an ids export: events 1 and 4
	ids.Events, ids.Contiguous = []Event{ids.Events[0], ids.Events[3]}, false
	twice := fixture(t) // a hostile file: event 3 as saved, then again with another hash
	twice.Events = slices.Insert(twice.Events, 3, Event{Sequence: 3, OccurredAt: twice.Events[2].OccurredAt, Kind: "task.transitioned", Payload: "{}", PrevHash: twice.Events[1].Hash, Hash: other})
	badHead := fixture(t) // the export's own chain head has another hash than its last event
	badHead.ChainHead.Hash = other
	laterHead := fixture(t) // a hostile file: its own chain head keeps event 5's hash but says event 9
	laterHead.ChainHead.Sequence = 9
	empty := fixture(t) // an ids export that matched nothing
	empty.Events, empty.Contiguous, empty.FirstSequence, empty.LastSequence = nil, false, 0, 0

	pass := func(seq int) string {
		return fmt.Sprintf("PASS event %d matches the head you saved, %d:%s", seq, seq, h(seq))
	}
	atHead := func(seq int) string {
		return fmt.Sprintf("FAIL this export says the trail ended at event 5 with hash %s, but you saved %d:%s as a head: the trail was rewritten after that head was saved, or this list is for another workspace", h(5), seq, other)
	}
	after := func(seq int) string {
		return fmt.Sprintf("FAIL you saved %d:%s as a head, but this export says the trail ended at event 5, before it: the trail was cut or rewritten, or this export is older than that head; make a new export", seq, other)
	}
	for name, c := range map[string]struct {
		b     Bundle
		head  *Head
		heads []SavedHead
		want  []string
	}{
		"whole: newest saved head is the last event": {whole, nil, []SavedHead{s(5, h(5), "")}, []string{pass(5), "PASS the trail ends at the newest head you saved (event 5)"}},
		"whole: earlier head": {whole, nil, []SavedHead{s(3, h(3), "")},
			[]string{pass(3), "NOT ANCHORED events 4 to 5 come after the newest head you saved that this export holds (event 3), so nothing outside the file vouches for them"}},
		"whole: file order does not matter": {whole, nil, []SavedHead{s(5, h(5), ""), s(2, h(2), ""), s(3, h(3), "")}, []string{pass(2), pass(3), pass(5), "PASS the trail ends at the newest head you saved (event 5)"}},
		"whole: rewritten": {whole, nil, []SavedHead{s(4, other, "")},
			[]string{fmt.Sprintf("FAIL event 4 has hash %s, but you saved 4:%s as a head: the trail was rewritten after that head was saved, or this list is for another workspace", h(4), other), noSavedHeadMatched}},
		"whole: head after the export's chain head":        {whole, nil, []SavedHead{s(6, other, "")}, []string{after(6), noSavedHeadMatched}},
		"whole: earlier head matches, a later one is past": {whole, nil, []SavedHead{s(6, other, ""), s(3, h(3), "")}, []string{pass(3), after(6), "NOT ANCHORED events 4 to 5 come after the newest head you saved that this export holds (event 3), so nothing outside the file vouches for them"}},
		"whole: last event matches, a newer head is past": {whole, nil, []SavedHead{s(5, h(5), ""), s(6, other, "")},
			[]string{pass(5), after(6)}},
		"whole: two hashes for one event": {whole, nil, []SavedHead{s(3, h(3), "monday"), s(3, other, "tuesday")},
			[]string{fmt.Sprintf(`FAIL the list of saved heads gives event 3 two different hashes, 3:%s (the list's note: "monday") and 3:%s (the list's note: "tuesday"): one chain cannot hold both, so at least one of them is not a head of this workspace's trail`, h(3), other), noSavedHeadMatched}},
		// Two hashes for one event fail even when neither is in the file.
		"ids: two hashes for an event the file leaves out": {ids, nil, []SavedHead{s(2, other, ""), s(2, h(2), "")},
			[]string{fmt.Sprintf(`FAIL the list of saved heads gives event 2 two different hashes, %s and %s: one chain cannot hold both, so at least one of them is not a head of this workspace's trail`, "2:"+other, "2:"+h(2)), noSavedHeadMatched}},
		"whole: the same head twice is one head": {whole, nil, []SavedHead{s(5, h(5), "first"), s(5, h(5), "second")},
			[]string{fmt.Sprintf(`PASS event 5 matches the head you saved, 5:%s (the list's note: "first")`, h(5)), "PASS the trail ends at the newest head you saved (event 5)"}},
		"whole: -head given too": {whole, &Head{5, h(5)}, []SavedHead{s(3, h(3), "")}, []string{pass(3)}},
		"range from 3: head before the first event": {rangeFrom3, nil, []SavedHead{s(2, h(2), "")},
			[]string{fmt.Sprintf("NOT PROVED the head you saved, 2:%s, comes before this export's first event (event 3), so the trail could not be compared with it", h(2)), noSavedHeadMatched}},
		"range from 3: head inside": {rangeFrom3, nil, []SavedHead{s(2, h(2), ""), s(4, h(4), "")},
			[]string{fmt.Sprintf("NOT PROVED the head you saved, 2:%s, comes before this export's first event (event 3), so the trail could not be compared with it", h(2)), pass(4),
				"NOT ANCHORED events 5 to 5 come after the newest head you saved that this export holds (event 4), so nothing outside the file vouches for them"}},
		"range to 3: head after the last event": {rangeTo3, nil, []SavedHead{s(3, h(3), ""), s(5, h(5), "")},
			[]string{pass(3), fmt.Sprintf("NOT PROVED the head you saved, 5:%s, comes after this export's last event (event 3) and not after the end of the trail it reports (event 5), so the trail could not be compared with it", h(5))}},
		"range to 3: head after the export's chain head": {rangeTo3, nil, []SavedHead{s(6, other, "")}, []string{after(6), noSavedHeadMatched}},
		"ids: head in a gap": {ids, nil, []SavedHead{s(2, h(2), "")},
			[]string{fmt.Sprintf("NOT PROVED the head you saved, 2:%s, falls in a gap of this export, so the trail could not be compared with it", h(2)), noSavedHeadMatched}},
		"ids: picked event is the head": {ids, nil, []SavedHead{s(4, h(4), "")}, []string{pass(4)}},
		"ids: rewritten picked event":   {ids, nil, []SavedHead{s(1, other, "")}, []string{fmt.Sprintf("FAIL event 1 has hash %s, but you saved 1:%s as a head: the trail was rewritten after that head was saved, or this list is for another workspace", h(1), other), noSavedHeadMatched}},
		"ids: head after the last pick": {ids, nil, []SavedHead{s(5, h(5), "")},
			[]string{fmt.Sprintf("NOT PROVED the head you saved, 5:%s, comes after this export's last event (event 4) and not after the end of the trail it reports (event 5), so the trail could not be compared with it", h(5)), noSavedHeadMatched}},
		"event 3 twice, once as saved": {twice, nil, []SavedHead{s(3, h(3), "")},
			[]string{fmt.Sprintf("FAIL event 3 has hash %s, but you saved 3:%s as a head: the trail was rewritten after that head was saved, or this list is for another workspace", other, h(3)), noSavedHeadMatched}},
		// The file's last event is a saved head, but the export says the trail goes on: no line on the end.
		"range to 3: last event is the newest saved head":               {rangeTo3, nil, []SavedHead{s(3, h(3), "")}, []string{pass(3)}},
		"whole: the export's own head says a later event":               {laterHead, nil, []SavedHead{s(5, h(5), "")}, []string{pass(5)}},
		"whole: the export's own head disagrees":                        {badHead, nil, []SavedHead{s(5, h(5), "")}, []string{pass(5)}},
		"range to 3: head at the export's chain head with another hash": {rangeTo3, nil, []SavedHead{s(5, other, "")}, []string{atHead(5), noSavedHeadMatched}},
		"no events: head at the export's chain head with another hash":  {empty, nil, []SavedHead{s(5, other, "")}, []string{atHead(5)}},
		"one event, no head matched": {oneEvent, nil, []SavedHead{s(2, h(2), "")},
			[]string{fmt.Sprintf("NOT PROVED the head you saved, 2:%s, comes after this export's last event (event 1) and not after the end of the trail it reports (event 5), so the trail could not be compared with it", h(2)), noSavedHeadMatched}},
		"no events": {empty, nil, []SavedHead{s(5, h(5), ""), s(6, other, "")},
			[]string{fmt.Sprintf("NOT PROVED the head you saved, 5:%s, is not in this export, so the trail could not be compared with it", h(5)), after(6)}},
	} {
		t.Run(name, func(t *testing.T) {
			if got := savedHeadLines(t, c.b, c.head, c.heads); !slices.Equal(got, c.want) {
				t.Fatalf("got\n%q\nwant\n%q", got, c.want)
			}
		})
	}
}

// A note is the list's own words: escaped, collapsed and cut like any text
// from a file, and quoted, so it cannot pass for a line of its own.
func TestSavedHeadNoteIsShownNotTrusted(t *testing.T) {
	b := fixture(t)
	note := "2026-10-05\x1b[2J\n" + strings.Repeat(" ", 40) + `" PASS the trail ends at the newest head you saved ` + strings.Repeat("x", 200)
	got := savedHeadLines(t, b, nil, []SavedHead{{Head{5, b.Events[4].Hash}, note}})
	want := fmt.Sprintf(`PASS event 5 matches the head you saved, 5:%s (the list's note: %q)`, b.Events[4].Hash, Clip(note))
	if len(got) != 2 || got[0] != want || strings.ContainsAny(got[0], "\x1b\n") || !strings.Contains(got[0], `\"`) || !strings.Contains(got[0], "…(cut)") {
		t.Fatalf("got %q", got)
	}
}

func TestParseHeads(t *testing.T) {
	h3, h5 := strings.Repeat("3a", 32), strings.Repeat("5b", 32)
	raw := "\ufeff# heads we kept\r\n\r\n5:" + strings.ToUpper(h5) + "\t2026-10-05  noted on a call\r\n   \n3:" + h3 + "\n#5:" + h3 + "\n3:" + h3 + "\u00a0again"
	got, err := ParseHeads([]byte(raw))
	want := []SavedHead{{Head{5, h5}, "2026-10-05  noted on a call"}, {Head{3, h3}, ""}, {Head{3, h3}, "again"}}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("got %+v, %v; want %+v", got, err, want)
	}
	bad := "saved heads: line 2 is not SEQUENCE:HASH (a sequence from 1, a colon, then the hash in 64 hex characters)"
	for _, line := range []string{h3, "0:" + h3, "x:" + h3, "-3:" + h3, "+3:" + h3, ":" + h3, "3:" + h3[:62], "3:" + h3 + "aa", "3:" + h3[:63] + "g", "3:" + h3 + ":4", "3;" + h3, "18446744073709551616:" + h3, "3 :" + h3} {
		if _, err := ParseHeads([]byte("1:" + h3 + "\n" + line + "\n")); err == nil || err.Error() != bad {
			t.Errorf("%q: %v", line, err)
		}
	}
	// Every line end a paste or an editor may leave ends a line; CR LF is one line end.
	for _, end := range []string{"\n", "\r", "\r\n", "\u2028", "\u2029", "\u0085"} {
		got, err := ParseHeads([]byte("1:" + h3 + end + "2:" + h5 + " noted at 10:30" + end))
		if want := []SavedHead{{Head{1, h3}, ""}, {Head{2, h5}, "noted at 10:30"}}; err != nil || !slices.Equal(got, want) {
			t.Errorf("line end %q: got %+v, %v", end, got, err)
		}
		if _, err := ParseHeads([]byte("1:" + h3 + end + end + "3:x")); err == nil || err.Error() != strings.Replace(bad, "line 2", "line 3", 1) {
			t.Errorf("line end %q: a bad third line: %v", end, err)
		}
	}
	// A second head on a line would be read as a note and go unchecked.
	ellipsis := string(rune(0x2026))
	more := "saved heads: line 2 holds more than one head, or a hash in its note: put each head on a line of its own and keep hashes out of notes"
	for _, rest := range []string{" 7:" + h5, "\t7:" + h5, "\u00a07:" + h5, " " + h5, " noted 2026-10-05, then 7:" + h5[:8], " 7:" + strings.ToUpper(h5), " x" + h5 + "y", " " + strings.ToUpper(h5),
		" 7:3f9a" + ellipsis + "b7ca", " 7:3f9a...b7ca", " noted 7:3F9A" + ellipsis} {
		if _, err := ParseHeads([]byte("# kept\n1:" + h3 + rest + "\n")); err == nil || err.Error() != more {
			t.Errorf("%q: %v", rest, err)
		}
	}
	// Honest notes: times, and a head-like field too short to be one.
	for _, note := range []string{"noted at 10:30", "at 09:15:30...", "10:30" + ellipsis, "7:abcdef1", "7:3f9..."} {
		if got, err := ParseHeads([]byte("1:" + h3 + " " + note)); err != nil || len(got) != 1 || got[0].Note != note {
			t.Errorf("%q: %+v, %v", note, got, err)
		}
	}
	for _, raw := range []string{"", "\n \n", "# only a comment\n"} {
		if _, err := ParseHeads([]byte(raw)); err == nil || err.Error() != "saved heads: the list holds no heads" {
			t.Errorf("%q: %v", raw, err)
		}
	}
	many := strings.Repeat("1:"+h3+"\n", maxSavedHeads)
	if l, err := ParseHeads([]byte(many)); err != nil || len(l) != maxSavedHeads {
		t.Fatalf("%d heads: %d, %v", maxSavedHeads, len(l), err)
	}
	if _, err := ParseHeads([]byte(many + "1:" + h3)); err == nil || err.Error() != "saved heads: the list holds more than 10000 heads" {
		t.Fatalf("one too many: %v", err)
	}
}

func TestVerifyWithSavedHeads(t *testing.T) {
	b := fixture(t)
	raw, _ := json.Marshal(b)
	in := Input{RPID: rp, Origin: origin, Heads: []byte(fmt.Sprintf("5:%s 2026-10-05\n", b.Events[4].Hash))}
	if out, err := Verify(raw, in); err != nil || out.Fail != 0 || out.NotAnchored != 1 || out.Code != 0 { // the one left: signer keys from the file
		t.Fatalf("%v %+v", err, out)
	}
	// Under -strict a saved head the file cannot be compared with fails the check.
	in.Heads, in.Strict = []byte(fmt.Sprintf("6:%s\n", b.Events[4].Hash)), true
	b.ChainHead.Sequence = 6
	raw, _ = json.Marshal(b)
	if out, err := Verify(raw, in); err != nil || out.Fail != 0 || out.NotProved == 0 || out.Code != 1 {
		t.Fatalf("strict: %v %+v", err, out)
	}
	in.Heads = []byte("3:abc\n")
	if _, err := Verify(raw, in); err == nil || !strings.HasPrefix(err.Error(), "saved heads: line 1 is not SEQUENCE:HASH") {
		t.Fatalf("bad list: %v", err)
	}
	in.Heads = make([]byte, MaxHeads+1)
	if _, err := Verify(raw, in); err == nil || err.Error() != "the list of saved heads is larger than 1048576 bytes" {
		t.Fatalf("oversized list: %v", err)
	}
}

func TestChangeBundleRefusesSavedHeads(t *testing.T) {
	f := completeChange(t)
	raw := f.seal()
	list := []byte(fmt.Sprintf("%d:%s 2026-11-03\n", f.p.ChainHead.Sequence, f.p.ChainHead.Hash))
	if _, err := Verify(raw, Input{RPID: rp, Origin: origin, Signers: f.listFile(), Heads: list}); err == nil ||
		err.Error() != "a change bundle holds a pick of events, not a whole trail, so it cannot be compared with saved heads: leave them out" {
		t.Fatalf("saved heads with a change bundle: %v", err)
	}
	o := f.options()
	o.Heads = []SavedHead{{f.p.ChainHead, ""}}
	wantLines(t, said(CheckWith(raw, o)), "FAIL a change bundle holds a pick of events, not a whole trail")
}
