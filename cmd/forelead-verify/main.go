// Command forelead-verify checks a Forelead audit export bundle or the signed
// change bundle of one merged change without a network or any Forelead
// access. It re-computes the audit hash chain, the record content hashes, and
// every signature's passkey assertion, compares them with a signer list and a
// chain head the owner published (or the heads they saved over time), and says
// what it proved and what it could not. For a change bundle or a signed export
// it also checks the instance's signature against the instance key in the
// signer list, and for a change bundle that its account of the change agrees
// with its records and events; its NOT CHECKED lines say what no check covers.
//
// Several export files are the parts of one audit export made in parts: they
// are checked together, as the one export they make.
//
// Exit status: 0 nothing failed (with -strict: and nothing not proved or not
// anchored), 1 failed, 2 usage. NOT CHECKED lines never fail.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/forelead-ai/forelead-verify/internal/auditexport"
)

const usage = `usage: forelead-verify -rp-id ID -origin URL [-signers FILE] [-head SEQUENCE:HASH] [-heads FILE] [-strict] FILE
       forelead-verify -print-signers FILE
FILE is an audit export or a change bundle.`

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

// partsUsage follows usage.
const partsUsage = `Give several FILEs to check the parts of an audit export made in parts together, as one export; their order does not matter.`

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("forelead-verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	rpID := fs.String("rp-id", "", "relying party ID the passkeys were registered for (required)")
	origin := fs.String("origin", "", "browser origin of the signing ceremonies, e.g. https://forelead.example (required)")
	signers := fs.String("signers", "", "trusted signer list published by the owner ("+auditexport.SignersFormat+"; "+auditexport.SignersFormatV2+", which also names instance keys; or "+auditexport.SignersFormatV3+", the list the product exports, which also names the workspace and each passkey's dates)")
	head := fs.String("head", "", "chain head published by the owner: SEQUENCE:HASH or the hash alone (audit exports only: a change bundle holds a pick of events)")
	heads := fs.String("heads", "", "the chain heads the owner saved over time: one SEQUENCE:HASH per line, anything after it on the line a note (audit exports only)")
	strict := fs.Bool("strict", false, "also fail on NOT PROVED and NOT ANCHORED (NOT CHECKED lines never fail)")
	printSigners := fs.Bool("print-signers", false, "print the signers the file names (for a change bundle, with its instance key), in the -signers format (unverified), and stop")
	// A flag among several file names (after the first) is refused, as it was when one file was all the command took.
	if err := fs.Parse(args); err != nil || fs.NArg() == 0 || fs.NArg() > 1 && slices.ContainsFunc(fs.Args(), isFlag) || *printSigners && fs.NArg() != 1 || !*printSigners && (*rpID == "" || *origin == "") {
		fmt.Fprintln(stderr, usage+"\n"+partsUsage)
		return 2
	}
	if *printSigners && (*signers != "" || *head != "" || *strict) {
		fmt.Fprintln(stderr, "-print-signers checks nothing, so it takes no -signers, -head or -strict")
		return 2
	}
	headsGiven := false
	fs.Visit(func(f *flag.Flag) { headsGiven = headsGiven || f.Name == "heads" })
	if headsGiven && *heads == "" {
		fmt.Fprintln(stderr, "-heads was given an empty file name, so it would check no saved heads: name the file, or leave -heads out")
		return 2
	}
	if *printSigners && *heads != "" {
		fmt.Fprintln(stderr, "-print-signers checks nothing, so it takes no -heads")
		return 2
	}
	if fs.NArg() > auditexport.MaxParts {
		fmt.Fprintf(stderr, "an export is checked from at most %d files at once, and %d were given\n", auditexport.MaxParts, fs.NArg())
		return 2
	}
	// Several files are measured before any is read; the running total below
	// covers a pipe, whose size is not known in advance.
	if size := int64(0); fs.NArg() > 1 {
		for _, name := range fs.Args() {
			if info, err := os.Stat(name); err == nil {
				size += info.Size()
			}
		}
		if size > auditexport.MaxJoined {
			fmt.Fprintf(stderr, "the files are larger than %d bytes together\n", auditexport.MaxJoined)
			return 2
		}
	}
	raw, err := readFile(fs.Arg(0), auditexport.MaxExport)
	if err != nil {
		fmt.Fprintln(stderr, auditexport.Printable(err.Error()))
		return 2
	}
	parts, total := []auditexport.Part{{Name: fs.Arg(0), Raw: raw}}, len(raw)
	for _, name := range fs.Args()[1:] {
		b, err := readFile(name, auditexport.MaxExport)
		if total += len(b); err == nil && total > auditexport.MaxJoined {
			err = fmt.Errorf("the files are larger than %d bytes together", auditexport.MaxJoined)
		}
		if err != nil {
			fmt.Fprintln(stderr, auditexport.Printable(err.Error()))
			return 2
		}
		parts = append(parts, auditexport.Part{Name: name, Raw: b})
	}
	if *printSigners {
		l, err := auditexport.ExportSigners(raw)
		if err != nil {
			fmt.Fprintln(stderr, auditexport.Printable(err.Error()))
			return 1
		}
		out, _ := json.MarshalIndent(l, "", "  ")
		for _, line := range strings.Split(string(out), "\n") {
			fmt.Fprintln(stdout, auditexport.Printable(line))
		}
		return 0
	}
	in := auditexport.Input{RPID: *rpID, Origin: *origin, Head: *head, Strict: *strict}
	if *signers != "" {
		b, err := readFile(*signers, auditexport.MaxSigners)
		if err != nil {
			fmt.Fprintln(stderr, auditexport.Printable(err.Error()))
			return 2
		}
		in.Signers = b
	}
	if *heads != "" {
		b, err := readFile(*heads, auditexport.MaxHeads)
		if err != nil {
			fmt.Fprintln(stderr, auditexport.Printable(err.Error()))
			return 2
		}
		in.Heads = b
	}
	var out auditexport.Outcome
	if len(parts) == 1 {
		out, err = auditexport.Verify(raw, in)
	} else {
		out, err = auditexport.VerifyParts(parts, in)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if out.Joined != "" {
		fmt.Fprintf(stdout, "JOINED: %s\n", out.Joined)
	}
	group := ""
	for _, l := range out.Lines {
		if l.Group != group {
			group = l.Group
			fmt.Fprintf(stdout, "-- %s --\n", group)
		}
		fmt.Fprintf(stdout, "%-12s  %s\n", l.Status, l.Text)
	}
	fmt.Fprintln(stdout, out.Summary())
	return out.Code
}

func isFlag(arg string) bool { return strings.HasPrefix(arg, "-") }

// readFile refuses a file over limit rather than checking a truncated copy.
func readFile(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(raw)) > limit {
		err = fmt.Errorf("%s is larger than %d bytes", path, limit)
	}
	return raw, err
}
