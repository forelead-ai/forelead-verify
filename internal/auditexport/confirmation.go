package auditexport

import (
	"encoding/json"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	ChangeFormatV6 = "forelead-change-bundle-v6-needs-forelead-verify-1.2-or-newer"

	ReasonCriterionOnly  = "the review finished and only the acceptance criterion is open"
	CriterionUnconfirmed = "the reviewer confirmed no acceptance criterion against a changed line"

	unverified   = "could not verify"
	maxCallCount = 512
)

var confirmation = recordKind{BasisOverrule, ChangeFormatV6, OverruleDecision, OverruleMeaning, "confirmation", "confirmation", "a person confirmed that the change does what its card asks"}

type criterionStatement struct {
	TaskID                     string          `json:"taskId"`
	Version                    int             `json:"version"`
	TaskHash                   string          `json:"taskHash"`
	Commit                     string          `json:"commit"`
	GatedCommit                string          `json:"gatedCommit"`
	Base                       string          `json:"base"`
	ReviewID                   string          `json:"reviewId"`
	Verdict                    string          `json:"verdict"`
	Basis                      string          `json:"basis"`
	Reason                     string          `json:"reason"`
	ReportedVerdict            string          `json:"reportedVerdict"`
	ReviewerModel              string          `json:"reviewerModel"`
	PromptVersion              string          `json:"promptVersion"`
	RequestVersion             string          `json:"requestVersion"`
	ControlPlanePromptVersion  string          `json:"controlPlanePromptVersion"`
	ControlPlaneRequestVersion string          `json:"controlPlaneRequestVersion"`
	Calls                      []criterionCall `json:"calls"`
	WithheldCalls              int             `json:"withheldCalls"`
	UnfinishedCalls            int             `json:"unfinishedCalls"`
	ReportHash                 string          `json:"reportHash"`
	ChangedHash                string          `json:"changedHash"`
}

type criterionCall struct {
	Kind          string `json:"kind"`
	Axis          string `json:"axis,omitempty"`
	Batch         int    `json:"batch"`
	RequestSHA256 string `json:"requestSha256"`
	AnswerSHA256  string `json:"answerSha256"`
}

func OnlyCriterionOpen(payload string) bool {
	var s criterionStatement
	if json.Unmarshal([]byte(payload), &s) != nil || !asWritten(payload, s) ||
		s.Verdict != unverified || s.ReportedVerdict != unverified || s.Basis != "derived" || s.Reason != ReasonCriterionOnly ||
		s.TaskID == "" || !PlainName(s.TaskID) || s.Version < 1 || s.ReviewID == "" || !PlainName(s.ReviewID) || s.ReviewerModel == "" || !PlainName(s.ReviewerModel) || !isHash(s.TaskHash) || !isHash(s.ReportHash) || !isHash(s.ChangedHash) ||
		!commitID(s.Commit) || !commitID(s.GatedCommit) || !commitID(s.Base) || !isHex(s.PromptVersion, 12) || !isHex(s.RequestVersion, 12) ||
		s.PromptVersion != s.ControlPlanePromptVersion || s.RequestVersion != s.ControlPlaneRequestVersion ||
		s.WithheldCalls != 0 || s.UnfinishedCalls != 0 || len(s.Calls) > maxCallCount {
		return false
	}
	type question struct {
		asked string
		batch int
	}
	asked, batches := map[question]int{}, 0
	for _, call := range s.Calls {
		if call.Batch < 1 || call.Batch > maxCallCount || !isHash(call.RequestSHA256) || !isHash(call.AnswerSHA256) {
			return false
		}
		switch what := call.Kind + " " + call.Axis; what {
		case "seat standards", "seat spec", "verifier ", "criterion ":
			asked[question{what, call.Batch}]++
		default:
			return false
		}
		batches = max(batches, call.Batch)
	}
	for b := 1; b <= batches; b++ {
		points := asked[question{"criterion ", b}]
		if asked[question{"seat standards", b}] != 1 || asked[question{"seat spec", b}] != 1 || asked[question{"verifier ", b}] > 1 || points < 1 || points > 2 {
			return false
		}
	}
	return batches > 0
}

func PlainName(s string) bool {
	return len(s) <= 256 && utf8.ValidString(s) && strings.IndexFunc(s, unicode.IsControl) < 0
}

func commitID(s string) bool {
	s = strings.ToLower(s)
	return isHex(s, 40) || isHash(s)
}

func Confirms(content string) bool {
	var said overruleRecord
	err := readReviewRecord(content, overruled, &said, &said.reviewRecord)
	_, at := said.confirmed()
	return err == nil && at > 0
}

func isHex(s string, length int) bool {
	return len(s) == length && isHash(s+strings.Repeat("0", 64-length))
}

func (r overruledResult) confirms() bool {
	return r.Findings != nil && len(r.Findings)+len(r.Undecided) == 0 && len(r.OpenPoints) == 1 && r.OpenPoints[0].Point == CriterionUnconfirmed
}

func (o overruleRecord) confirmed() (r overruledResult, sequence uint64) {
	if i := slices.IndexFunc(o.Results, overruledResult.confirms); i >= 0 {
		r = o.Results[i]
	}
	return r, r.sequence()
}

func (k *changeCheck) rightFormat(format string) bool {
	var said overruleRecord
	err := k.readRecord(overruled, &said, &said.reviewRecord)
	point, at := said.confirmed()
	confirmed := err == nil && at > 0
	if confirmed {
		k.point, k.confirmed = point, at
	}
	switch {
	case confirmed && format != ChangeFormatV6:
		k.r.fail("review verdict: a person confirmed that the change does what its card asks, which Forelead's review could not verify, and a %s bundle cannot show that; it needs %s", format, ChangeFormatV6)
		return false
	case !confirmed && format == ChangeFormatV6 && (err == nil || k.format != ChangeFormatV4):
		k.r.fail("review verdict: a %s bundle is for a merge that rests on a person's confirmation of a point of the card, and this file names none", format)
		return false
	}
	return true
}

func (k *changeCheck) sameGates() bool {
	e := k.events[k.confirmed]
	commit, base, changed := e.str("gatedCommit"), e.str("base"), e.str("changedHash")
	return k.gated.SourceCommit == commit && k.gated.SecretScan.Base == base && !slices.ContainsFunc(k.gated.Results, func(r gateResult) bool {
		return r.Skip != nil && (r.Skip.Base != base || r.Skip.ChangedHash != changed)
	})
}
