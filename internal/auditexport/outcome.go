package auditexport

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// The largest files a checker reads. MaxExport is far above a 50,000-event export
// (the server's limit) with its signed records, and refuses anything that could
// only be a hostile file.
const (
	MaxExport  = 128 << 20
	MaxSigners = 1 << 20
	MaxHeads   = 1 << 20
)

// An export made in parts is checked from at most MaxParts files of at most
// MaxExport bytes each, MaxJoined bytes together (eight files at the limit of
// one), and MaxJoinedEvents events together: the most that MaxParts parts of
// 50,000 events, the product's parts, can hold. The events are counted before
// any file is parsed in full, so a set over the bound is refused at about the
// files' size in memory. Below it the parts are all held in memory at once.
// Measured on the smallest events a file can hold, each one failing, the check
// takes about 33 times the files' size, some 670 bytes an event with its
// report line: about 2.2 GB at the event bound. Real events are larger, so
// the byte bound comes first for them.
const (
	MaxParts        = 64
	MaxJoined       = 1 << 30
	MaxJoinedEvents = MaxParts * 50000
)

// Input is what a person gives a checker besides the export, as they gave it.
type Input struct {
	RPID, Origin string
	Signers      []byte // the signer list file; nil when none was given
	Head         string // SEQUENCE:HASH or the hash alone; "" when none was given
	Heads        []byte // the list of saved heads (ParseHeads); nil when none was given
	Strict       bool   // NOT PROVED and NOT ANCHORED also fail
}

// Outcome is a finished check: every line, the count of each status, the
// verdict sentence and the exit code (0 nothing failed, 1 failed). NOT CHECKED
// lines are in Lines and in no count: they are never a failure. ChangeBundle
// says the file was a change bundle, not an export. Joined is set when several
// files were checked as one export: how many, and the events they hold.
type Outcome struct {
	Lines                              []Line
	Pass, Fail, NotProved, NotAnchored int
	Verdict                            string
	Code                               int
	ChangeBundle                       bool
	Joined                             string
}

// Summary is the one-line result.
func (o Outcome) Summary() string {
	return fmt.Sprintf("RESULT: %d PASS, %d FAIL, %d NOT PROVED, %d NOT ANCHORED: %s", o.Pass, o.Fail, o.NotProved, o.NotAnchored, o.Verdict)
}

// Verify reads what the person gave, checks the export and decides the outcome.
// cmd/forelead-verify and its browser page both call it, so they cannot disagree.
// The error is a usage error (exit 2), printable as it is.
func Verify(raw []byte, in Input) (Outcome, error) {
	var large error
	if len(raw) > MaxExport {
		large = fmt.Errorf("the export is larger than %d bytes", MaxExport)
	}
	if err := limits(in, large); err != nil {
		return Outcome{}, err
	}
	change := isChange(raw)
	o, err := options(in, change)
	if err != nil {
		return Outcome{}, err
	}
	out := decide(CheckWith(raw, o).Lines, in.Strict, change)
	if out.Pass == 0 {
		if err := newerFormat(raw); err != nil {
			return Outcome{}, err
		}
	}
	return out, nil
}

// limits refuses a check without its relying party and origin, and inputs
// over their size limits; large says why the export files are too large.
func limits(in Input, large error) error {
	switch {
	case in.RPID == "" || in.Origin == "":
		return errors.New("the relying party ID and the origin are both required")
	case large != nil:
		return large
	case len(in.Signers) > MaxSigners:
		return fmt.Errorf("the signer list is larger than %d bytes", MaxSigners)
	case len(in.Heads) > MaxHeads:
		return fmt.Errorf("the list of saved heads is larger than %d bytes", MaxHeads)
	}
	return nil
}

// options reads the signer list and the heads the person gave. change says the
// file is a change bundle, which takes no heads.
func options(in Input, change bool) (Options, error) {
	o := Options{RPID: in.RPID, Origin: in.Origin}
	if in.Signers != nil {
		l, err := ParseSigners(in.Signers)
		if err != nil {
			return Options{}, errors.New(Printable(err.Error()))
		}
		o.Signers, o.InstanceKeys = l.Signers, l.InstanceKeys
		if l.Format == SignersFormatV3 {
			o.Dated, o.Workspace = true, l.WorkspaceID
			o.ListMadeAt, _ = time.Parse(time.RFC3339Nano, l.ExportedAt) // ParseSigners checked it
			// The bytes as given: the product records this hash of the file it sent.
			sum := sha256.Sum256(in.Signers)
			o.ListSHA256, o.CopiedThrough = hex.EncodeToString(sum[:]), l.CopiedThrough
		}
	}
	if change && in.Head != "" {
		return Options{}, errors.New("a change bundle holds a pick of events, not a whole trail, so it cannot be compared with an end of the trail: leave that out")
	}
	if in.Head != "" {
		h, err := ParseHead(in.Head)
		if err != nil {
			return Options{}, err
		}
		o.Head = &h
	}
	if change && in.Heads != nil {
		return Options{}, errors.New("a change bundle holds a pick of events, not a whole trail, so it cannot be compared with saved heads: leave them out")
	}
	if in.Heads != nil {
		l, err := ParseHeads(in.Heads)
		if err != nil {
			return Options{}, err
		}
		o.Heads = l
	}
	return o, nil
}

// decide counts the lines and gives the verdict and the exit code.
func decide(lines []Line, strict, change bool) Outcome {
	out := Outcome{Lines: lines, ChangeBundle: change}
	unchecked, overruled, confirmed := false, false, false
	for _, l := range out.Lines {
		switch l.Status {
		case "PASS":
			out.Pass++
			overruled = overruled || strings.HasPrefix(l.Text, "overrule: ")
			confirmed = confirmed || strings.HasPrefix(l.Text, "confirmation: ")
		case "FAIL":
			out.Fail++
		case "NOT PROVED":
			out.NotProved++
		case "NOT ANCHORED":
			out.NotAnchored++
		case "NOT CHECKED":
			unchecked = true
		}
	}
	open := out.NotProved + out.NotAnchored
	out.Verdict = "nothing failed, and nothing was left unproved or unanchored"
	switch {
	case out.Fail > 0:
		out.Verdict, out.Code = "FAILED: this export does not match what Forelead recorded", 1
		if change {
			out.Verdict = "FAILED: this bundle does not match what Forelead recorded"
		}
	case open > 0 && strict:
		out.Verdict, out.Code = "FAILED under -strict: some checks are not proved or not anchored", 1
	case open > 0:
		out.Verdict = "nothing failed; read the NOT PROVED and NOT ANCHORED lines for what this does not show"
	}
	if confirmed && out.Code == 0 {
		out.Verdict += "; Forelead's review could NOT verify this change, and a person confirmed that it does what its card asks"
		if overruled {
			out.Verdict += " and overruled what it had blocked in another version"
		}
	} else if overruled && out.Code == 0 {
		out.Verdict += "; Forelead's review did NOT pass this change, and a person overruled it"
	}
	if unchecked && out.Code == 0 {
		out.Verdict += "; the NOT CHECKED lines say what no check here covers"
	}
	return out
}
