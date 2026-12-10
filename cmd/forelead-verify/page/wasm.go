//go:build js && wasm

// Built for GOOS=js GOARCH=wasm, this is the checker inside audit-verify.html: it
// registers auditVerify and auditClip for the page and leaves every decision to
// auditexport.Verify, the function the command line calls.
//
// Only page.html calls these, and cmd/forelead-verify's Node test runs them.
package main

import (
	"fmt"
	"strings"
	"syscall/js"
	"unicode"
	"unicode/utf16"

	"github.com/forelead-ai/forelead-verify/internal/auditexport"
)

func main() {
	js.Global().Set("auditVerify", js.FuncOf(verify))
	js.Global().Set("auditClip", js.FuncOf(clip))
	select {}
}

// clip(name) shows a file name on the page: blank-looking characters escaped
// as \uXXXX, then auditexport.Clip, the escaping the check gives text from a
// file. The command line never shows file names, so this step is the page's own.
func clip(_ js.Value, args []js.Value) any {
	if len(args) != 1 || args[0].Type() != js.TypeString {
		return ""
	}
	var b strings.Builder
	for _, r := range args[0].String() {
		if !blank(r) {
			b.WriteRune(r)
			continue
		}
		for _, u := range utf16.Encode([]rune{r}) {
			fmt.Fprintf(&b, `\u%04x`, u)
		}
	}
	return auditexport.Clip(b.String())
}

// blank reports a character that prints as nothing or as empty space and that
// auditexport.Printable leaves alone (it escapes control and format characters,
// which covers zero-width characters and tag characters): every space but
// U+0020, the Braille blank, Hangul fillers and invisible combining marks.
func blank(r rune) bool {
	switch {
	case r == ' ':
		return false
	case unicode.IsSpace(r), r == 0x2800, r == 0x3164, r == 0x115f, r == 0x1160, r == 0xffa0,
		r == 0x034f, r == 0x17b4, r == 0x17b5, r >= 0xfe00 && r <= 0xfe0f, r >= 0xe0100 && r <= 0xe01ef:
		return true
	}
	return false
}

// verify(exportBytes, rpId, origin, signerBytes or null, head, strict) returns
// {lines, pass, fail, notProved, notAnchored, verdict, result, passed,
// changeBundle}, or {error}. changeBundle says the file was the bundle of one
// change and not an audit export: the page then asks for no end of the trail.
func verify(_ js.Value, args []js.Value) (result any) {
	defer func() {
		if p := recover(); p != nil {
			result = map[string]any{"error": "the check stopped unexpectedly: " + auditexport.Clip(fmt.Sprint(p))}
		}
	}()
	in := auditexport.Input{RPID: args[1].String(), Origin: args[2].String(), Head: args[4].String(), Strict: args[5].Bool()}
	// The end-of-the-trail field takes one head, as -head does, or the owner's
	// list of saved heads, as -heads does: more than one line, white space
	// inside it (a note) or a # makes it a list.
	if strings.IndexFunc(strings.TrimSpace(in.Head), func(r rune) bool { return unicode.IsSpace(r) || r == '#' }) >= 0 {
		in.Head, in.Heads = "", []byte(in.Head)
	}
	if s := args[3]; !s.IsNull() && !s.IsUndefined() {
		in.Signers = bytesOf(s)
	}
	out, err := auditexport.Verify(bytesOf(args[0]), in)
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	lines := make([]any, len(out.Lines))
	for i, l := range out.Lines {
		lines[i] = map[string]any{"group": l.Group, "status": l.Status, "text": l.Text}
	}
	return map[string]any{"lines": lines, "pass": out.Pass, "fail": out.Fail, "notProved": out.NotProved, "notAnchored": out.NotAnchored,
		"verdict": out.Verdict, "result": out.Summary(), "passed": out.Code == 0, "changeBundle": out.ChangeBundle}
}

// bytesOf copies a Uint8Array; anything else panics, which verify reports.
func bytesOf(v js.Value) []byte {
	b := make([]byte, v.Length())
	js.CopyBytesToGo(b, v)
	return b
}
