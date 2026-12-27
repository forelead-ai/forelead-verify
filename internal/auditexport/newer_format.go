package auditexport

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var (
	numberedFormat = regexp.MustCompile(`^(forelead-(?:signed-audit-export|audit-export|change-bundle)-v)([1-9][0-9]{0,3})(?:-|$)`)
	newestFormats  = []string{FormatV2, SignedFormat, ChangeFormatV5}
)

func newerFormat(raw []byte) error {
	format := claimedFormat(raw)
	if format == SignedFormat {
		if env, text, err := parseSigned(raw); err == nil && instanceSigned(env) {
			format = claimedFormat(text)
		}
	}
	claimed := numberedFormat.FindStringSubmatch(format)
	if claimed == nil {
		return nil
	}
	for _, known := range newestFormats {
		k := numberedFormat.FindStringSubmatch(known)
		if k[1] == claimed[1] && number(claimed[2]) > number(k[2]) {
			return fmt.Errorf("the file says it has the format %q, which this checker does not know. Nothing was checked, so this is no result for or against the file. Check it with the newest forelead-verify", Clip(format))
		}
	}
	return nil
}

func claimedFormat(raw []byte) string {
	if !json.Valid(raw) || exactKeys(raw, nil, true) != nil {
		return ""
	}
	return formatOf(raw)
}

func number(digits string) int {
	n, _ := strconv.Atoi(digits)
	return n
}

func unread(err error) string {
	said := Clip(err.Error())
	if strings.HasPrefix(err.Error(), "json: unknown field ") {
		return said + ". Either somebody added this field, or a newer Forelead wrote the file: check it again with the newest forelead-verify"
	}
	return said
}
