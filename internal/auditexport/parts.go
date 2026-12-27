package auditexport

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Part is one file of an audit export made in parts, and the name the person
// gave it by, which usage errors repeat.
type Part struct {
	Name string
	Raw  []byte
}

// VerifyParts checks the files of an audit export made in parts as the one
// export they make together, and decides the outcome as Verify does: the
// check is the one Verify makes of a single file holding the events of every
// part in sequence order, their record versions (one that two parts hold alike
// is taken once) and their signatures, with the chain head of the part made
// last. The order of parts does not matter. Each must be an audit export of a
// date range, of the same workspace and range as the others, and in sequence
// order each must begin with the event after the one the part before it ends
// with; anything else is a usage error that names the files. What each part
// says of itself, its first and last event and the chain head it was made at,
// is then compared with the parts together (checkParts).
func VerifyParts(parts []Part, in Input) (Outcome, error) {
	total := 0
	var large error
	for _, p := range parts {
		total += len(p.Raw)
		if len(p.Raw) > MaxExport && large == nil {
			large = fmt.Errorf("%s is larger than %d bytes", Printable(p.Name), MaxExport)
		}
	}
	switch {
	case len(parts) > MaxParts:
		large = fmt.Errorf("an export is checked from at most %d files at once, and %d were given", MaxParts, len(parts))
	case large == nil && total > MaxJoined:
		large = fmt.Errorf("the files are larger than %d bytes together", MaxJoined)
	}
	if err := limits(in, large); err != nil {
		return Outcome{}, err
	}
	if len(parts) < 2 {
		return Outcome{}, errors.New("an export in parts is checked from two files or more")
	}
	o, err := options(in, false)
	if err != nil {
		return Outcome{}, err
	}
	b, list, err := join(parts)
	if err != nil {
		return Outcome{}, err
	}
	r := Report{group: "signer list"}
	if validOptions(&r, o) {
		r.group = "file format"
		checkExport(&r, b, o, list, nil)
	}
	out := decide(r.Lines, in.Strict, false)
	out.Joined = fmt.Sprintf("%d files checked as one export of events %d to %d", len(parts), b.FirstSequence, b.LastSequence)
	return out, nil
}

// part is one parsed file of an export in parts, and the events it is put in
// order by: its own first and last sequence, or, when those are the wrong way
// round, its first and last event (checkParts fails such a part).
type part struct {
	name        string
	b           Bundle
	env         *ChangeEnvelope
	first, last uint64
}

// eventCount adds up every events array a file gives: a key given twice, in
// other letter case, or first with a value that is no array, since the full
// parse decodes each array it meets. It never fails, so the count goes on to
// the file's end.
type eventCount int

func (c *eventCount) UnmarshalJSON(raw []byte) error {
	var s []struct{}
	_ = json.Unmarshal(raw, &s)
	*c += eventCount(len(s))
	return nil
}

// join makes the one export the parts hold together, and returns the parts in
// sequence order.
func join(files []Part) (Bundle, []part, error) {
	// Counted before any file is parsed: elements of no size cost no memory.
	events := 0
	list := make([]part, 0, len(files))
	texts := make([][]byte, len(files))
	for i, f := range files {
		p := part{name: Printable(f.Name)}
		if isChange(f.Raw) {
			return Bundle{}, nil, fmt.Errorf("%s is a change bundle: a change bundle is checked on its own, never together with other files", p.name)
		}
		texts[i] = f.Raw
		if formatOf(f.Raw) == SignedFormat {
			env, text, err := parseSigned(f.Raw)
			if err != nil {
				return Bundle{}, nil, fmt.Errorf("%s: %w", p.name, err)
			}
			p.env, texts[i] = &env, text
		}
		var n struct {
			Events eventCount `json:"events"`
		}
		_ = json.Unmarshal(texts[i], &n) // a file that does not parse is refused below
		if events += int(n.Events); events > MaxJoinedEvents {
			return Bundle{}, nil, fmt.Errorf("the files hold more than %d events together", MaxJoinedEvents)
		}
		list = append(list, p)
	}
	for i := range list {
		p := &list[i]
		var err error
		if p.b, err = parse(texts[i]); err != nil {
			if p.env != nil {
				err = fmt.Errorf("the signed content of the export cannot be read: %w", err)
			}
			return Bundle{}, nil, fmt.Errorf("%s: %w", p.name, err)
		}
		p.first, p.last = p.b.FirstSequence, p.b.LastSequence
		if n := len(p.b.Events); n > 0 && p.first > 0 && p.last < p.first {
			p.first, p.last = p.b.Events[0].Sequence, p.b.Events[n-1].Sequence
		}
		switch s := p.b.Selection; {
		case !p.b.Contiguous || len(s.IDs) > 0 || s.From == nil && s.To == nil:
			return Bundle{}, nil, fmt.Errorf("%s is not an export of a date range, so it is not a part of one: check it on its own", p.name)
		case len(p.b.Events) == 0 && p.first == 0 && p.last == 0:
			return Bundle{}, nil, fmt.Errorf("%s holds no events, so it is not a part of an export made in parts: check it on its own", p.name)
		case p.first == 0 || p.last < p.first:
			return Bundle{}, nil, fmt.Errorf("%s says it covers events %d to %d, which is no span of events, so it cannot be put in order with the others: check it on its own", p.name, p.b.FirstSequence, p.b.LastSequence)
		}
	}
	first := list[0]
	for _, p := range list[1:] {
		switch {
		case p.b.WorkspaceID != first.b.WorkspaceID:
			return Bundle{}, nil, fmt.Errorf("%s is an export of workspace %s and %s of workspace %s: the parts of one export are all of one workspace", first.name, quoted(first.b.WorkspaceID), p.name, quoted(p.b.WorkspaceID))
		case !sameTime(p.b.Selection.From, first.b.Selection.From) || !sameTime(p.b.Selection.To, first.b.Selection.To):
			return Bundle{}, nil, fmt.Errorf("%s was asked for %s and %s %s: the parts of one export are all asked for with one date range", first.name, rangeText(first.b.Selection), p.name, rangeText(p.b.Selection))
		}
	}
	slices.SortStableFunc(list, func(x, y part) int { return cmp.Compare(x.first, y.first) })
	newest := 0 // the part made last, by the chain head it saw; checkParts compares the others
	for i := 1; i < len(list); i++ {
		prev, next := list[i-1], list[i]
		switch {
		case next.first <= prev.last:
			return Bundle{}, nil, fmt.Errorf("%s and %s overlap: both hold event %d. %s", prev.name, next.name, next.first, order(list))
		case next.first > prev.last+1:
			return Bundle{}, nil, fmt.Errorf("events %d to %d are in none of the files: a part is missing between %s and %s; or, if every part the instance gave you is here, the instance left these events out, and this is not a whole trail. %s", prev.last+1, next.first-1, prev.name, next.name, order(list))
		}
		if next.b.ChainHead.Sequence >= list[newest].b.ChainHead.Sequence {
			newest = i
		}
	}
	last := list[newest].b
	j := Bundle{WorkspaceID: first.b.WorkspaceID, ExportedAt: last.ExportedAt, Selection: last.Selection, Contiguous: true,
		FirstSequence: list[0].first, LastSequence: list[len(list)-1].last, ChainHead: last.ChainHead,
		Events: []Event{}, Records: []Record{}, Signatures: []Signature{}}
	earlier := map[Record]bool{} // the record versions earlier parts hold
	for _, p := range list {
		j.Events = append(j.Events, p.b.Events...)
		j.Signatures = append(j.Signatures, p.b.Signatures...)
		for _, rec := range p.b.Records {
			if !earlier[rec] {
				j.Records = append(j.Records, rec)
			}
		}
		for _, rec := range p.b.Records {
			earlier[rec] = true
		}
	}
	j.SettingAtStart = list[0].b.SettingAtStart
	j.Format = FormatFor(j)
	return j, list, nil
}

// checkParts compares what each part says of itself with the parts together:
// its first and last event, and the chain head it was made at. The joined
// export carries only the newest part's head, so without this the older
// parts' heads, made before the newer parts, would be compared with nothing.
// An honest set of parts gives no line here.
func checkParts(r *Report, b Bundle, list []part) {
	held := make(map[uint64]string, len(b.Events))
	for _, x := range b.Events {
		held[x.Sequence] = x.Hash
	}
	end := uint64(0)
	if len(b.Events) > 0 {
		end = b.Events[len(b.Events)-1].Sequence
	}
	unheld := map[uint64]part{} // the first part to give each head the parts do not hold
	for _, p := range list {
		name, h := phrase(p.name), p.b.ChainHead
		if len(p.b.Events) == 0 {
			r.fail("%s says it covers events %d to %d but holds none", name, p.b.FirstSequence, p.b.LastSequence)
		} else {
			first, last := p.b.Events[0].Sequence, p.b.Events[len(p.b.Events)-1].Sequence
			if first != p.b.FirstSequence || last != p.b.LastSequence {
				r.fail("%s says it covers events %d to %d but holds %d to %d", name, p.b.FirstSequence, p.b.LastSequence, first, last)
			}
			// For the part that holds the last event, the check of the trail's end has said this already.
			if last > h.Sequence && (last != end || end <= b.ChainHead.Sequence) {
				r.fail("%s holds event %d but says the chain ended at %d when it was made", name, last, h.Sequence)
			}
		}
		hash, ok := held[h.Sequence]
		q, seen := unheld[h.Sequence]
		switch {
		case ok && hash != h.Hash && (h != b.ChainHead || h.Sequence != end):
			r.fail("%s says the trail ended at event %d with hash %s, but that event in the parts has hash %s: the trail was rewritten after that part was made, or a file was changed", name, h.Sequence, h.Hash, hash)
		case ok:
		case !seen:
			unheld[h.Sequence] = p
		case q.b.ChainHead.Hash != h.Hash:
			r.fail("%s and %s say the trail ended at event %d with two different hashes, %s and %s: one trail cannot have both, so it was rewritten between the two downloads, or a file was changed", phrase(q.name), name, h.Sequence, q.b.ChainHead.Hash, h.Hash)
		}
	}
}

// order lists the files in sequence order, with the events each says it holds.
func order(list []part) string {
	s := make([]string, len(list))
	for i, p := range list {
		s[i] = fmt.Sprintf("%s (events %d to %d)", p.name, p.first, p.last)
	}
	return "In sequence order the files are: " + strings.Join(s, ", ")
}

// quoted is a value from a file in quotes, escaped and cut as Clip cuts, but
// with its spaces kept: "ws-1" and "ws-1 " are two workspaces.
func quoted(s string) string {
	if r := []rune(s); len(r) > maxValue {
		s = string(r[:maxValue]) + "…(cut)"
	}
	return strconv.Quote(s)
}

func sameTime(x, y *time.Time) bool {
	return x == nil && y == nil || x != nil && y != nil && x.Equal(*y)
}

// rangeText says a date range in the words of the request.
func rangeText(s Selection) string {
	var w []string
	if s.From != nil {
		w = append(w, "from "+s.From.UTC().Format(time.RFC3339Nano))
	}
	if s.To != nil {
		w = append(w, "to "+s.To.UTC().Format(time.RFC3339Nano))
	}
	return strings.Join(w, " ")
}
