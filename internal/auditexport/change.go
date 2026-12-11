package auditexport

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strings"
)

// A change bundle is the record of one merged task,
// signed by the instance that made it. The file is an envelope: Payload is JSON
// text held as one string, and the instance signs that exact string, so
// everything the checker reads is inside the signed bytes and re-indenting the
// file cannot break the signature.
const (
	ChangeFormat = "forelead-change-bundle-v1"
	// InstanceRole is the only role an instance key has in a signer list.
	InstanceRole = "instance"

	// The three things a bundle can say about decisions behind the change.
	DecisionsRecorded   = "recorded"
	DecisionsNone       = "no decision recorded for this change"
	DecisionsUnanswered = "asked, not answered"

	// VerdictNotStored is what a bundle says when the instance stored no review
	// verdict statement, before the merge, for the commit that merged or for a
	// commit its refresh links lead back to.
	VerdictNotStored = "verdict read from the code host, not stored"
	// ReviewVerdictKind is the one audit event kind that is a stored review
	// verdict. No other event about the task is ever read as one.
	ReviewVerdictKind = "task.review_verdict.recorded"

	// Where the merged commit was read from.
	MergedByEvent  = "merge event"
	MergedByChecks = "check history"

	// AcceptanceRefreshReason is the reason the product records for a version
	// that was not checked because it only merged a newer base; the product's
	// tests keep its own copy equal.
	AcceptanceRefreshReason = "this version only merged a newer base into a change that was already published"

	// AcceptanceEvidenceKind is the event that adds, beside an acceptance check
	// statement stored before evidence was kept, the evidence for its "met"
	// items, stored later from the runner's report, with what the instance's
	// own later check of it against the published change found. It never
	// changes the statement. A checker that does not know this kind only checks
	// it as a link of the audit trail, so an older checker reads the statement
	// as before.
	AcceptanceEvidenceKind = "task.acceptance_check.evidence_backfilled"

	// changeSignDomain starts the signed message, so the instance key's
	// signature on a bundle can never be read as its signature on anything else.
	changeSignDomain = "forelead.change-bundle/v1\x00"

	maxSourceVersions = 256
	maxSourceDepth    = 32
)

// ChangeEventKinds are the audit event kinds a change bundle carries: the ones
// this checker reads, and no other. The product picks events by this list,
// so a new kind of event leaves an instance only when it is added here.
var ChangeEventKinds = []string{
	// A record version in the bundle was recorded with this content hash.
	"record.created", "record.version.appended", "plan.version.appended", "brief.source.cited",
	// The same for a version of the task.
	"task.created", "task.refresh.started", "task.scope.widened", "task.gate_result.appended", "task.repin.started",
	// A signature on a record version in the bundle.
	"record.signed",
	// The merge: the instance's own merge event, and the task's move to merged.
	"task.merge.attempted", "task.transitioned",
	// The statements.
	"task.risk_classes.recorded", "task.risk_classes.backfilled", "task.acceptance_check.reported", "task.acceptance_check.backfilled",
	AcceptanceEvidenceKind, "task.checks.recorded", "task.checks.backfilled", ReviewVerdictKind,
}

// ChangeEnvelope is the file.
type ChangeEnvelope struct {
	Format            string            `json:"format"`
	Payload           string            `json:"payload"`
	InstanceSignature InstanceSignature `json:"instanceSignature"`
}

// InstanceSignature is the instance key's Ed25519 signature over the signed
// message (SignChange). PublicKey and Signature are lowercase hex.
type InstanceSignature struct {
	Algorithm string `json:"algorithm"`
	PublicKey string `json:"publicKey"`
	Signature string `json:"signature"`
}

// ChangePayload is the signed content.
type ChangePayload struct {
	Format      string `json:"format"`
	WorkspaceID string `json:"workspaceId"`
	Origin      string `json:"origin"`
	ExportedAt  string `json:"exportedAt"`
	ChainHead   Head   `json:"chainHead"` // the workspace chain head when the bundle was made
	Change      Change `json:"change"`
	// Events are a pick: the task's own events and the events that record the
	// record versions and signatures below.
	Events []Event `json:"events"`
	// Records are the versions a signature in this file signs;
	// SupportingRecords are the versions no signature here signs.
	Records           []Record      `json:"records"`
	SupportingRecords []Record      `json:"supportingRecords"`
	Signatures        []Signature   `json:"signatures"`
	GateResults       *GateResults  `json:"gateResults"`
	RunManifests      []RunManifest `json:"runManifests"`
}

// Change names the parts of the payload that make up the change.
type Change struct {
	TaskID     string         `json:"taskId"`
	Repository string         `json:"repository"`
	PRNumber   int            `json:"prNumber"`
	Checked    CheckedVersion `json:"checked"`
	Merged     MergedCommit   `json:"merged"`
	Approval   ChangeApproval `json:"approval"`
	// Links are the record ids of the task refresh links that lead from the
	// checked version back to the version the approval signs, or further back
	// to the version whose acceptance result is carried; newest first.
	Links     []string      `json:"links"`
	Boards    []ChangeBoard `json:"boards"`
	Decisions string        `json:"decisions"`
	// Statements are audit sequence numbers; 0 means not recorded.
	Statements    ChangeStatements `json:"statements"`
	ReviewVerdict ChangeVerdict    `json:"reviewVerdict"`
}

type CheckedVersion struct {
	Version  int    `json:"version"`
	TaskHash string `json:"taskHash"`
	Commit   string `json:"commit"`
}

type MergedCommit struct {
	Commit        string `json:"commit"`
	Source        string `json:"source"`
	EventSequence uint64 `json:"eventSequence"`
}

type ChangeApproval struct {
	SignatureID string `json:"signatureId"`
	Version     int    `json:"version"`
}

type ChangeBoard struct {
	RecordID string   `json:"recordId"`
	Answers  []string `json:"answers"`
}

type ChangeStatements struct {
	Risk         uint64 `json:"risk"`
	Acceptance   uint64 `json:"acceptance"`
	CheckHistory uint64 `json:"checkHistory"`
}

// ChangeVerdict is the review verdict stored before the merge: for the commit
// that merged or, when that commit has no statement, for the nearest commit
// the refresh links lead back to that has one. Only statements with a
// sequence below the merge's count; later ones are not what the merge was
// decided on. Not stored: Statement is VerdictNotStored and nothing else is
// set. Stored: Events are every such statement for that one commit, Verdict is
// what they amount to by the merge step's rule (blocking if any says so, else
// no blocking issues if any does, else could not verify) and EventSequence is
// the statement that decides it.
type ChangeVerdict struct {
	Stored        bool     `json:"stored"`
	Statement     string   `json:"statement,omitempty"`
	Verdict       string   `json:"verdict,omitempty"`
	EventSequence uint64   `json:"eventSequence,omitempty"`
	Events        []uint64 `json:"events,omitempty"`
}

// GateResults is the runner's stored gate evidence for the checked version.
// Evidence is the stored JSON text, which names the task version, the commit
// and the runner itself; the runner's signature inside it is carried, not
// re-checked.
type GateResults struct {
	DeliveryRunnerID  string `json:"deliveryRunnerId"`
	DeclarationSHA256 string `json:"declarationSha256"`
	Evidence          string `json:"evidence"`
	EvidenceSHA256    string `json:"evidenceSha256"`
}

// RunManifest is one stored run manifest linked to a commit of the change.
type RunManifest struct {
	ContentHash    string   `json:"contentHash"`
	Canonical      string   `json:"canonicalJson"`
	Signature      string   `json:"signature"` // hex; "" for a manifest stored before runs were signed
	SignedByRunner string   `json:"signedByRunner"`
	Commits        []string `json:"commits"`
}

// Source is one derivedFrom entry of a record version.
type Source struct {
	Kind        string `json:"kind"`
	ID          string `json:"id"`
	Version     int    `json:"version"`
	ContentHash string `json:"contentHash"`
	Role        string `json:"role"`
}

// Sources reads what a record version's content names as its sources: its
// derivedFrom list and, for the older shapes, the pins the store's own lineage
// reading follows (a decision board's planning pin, a decision answer's board
// pin). recorded is false when the content names no source in any of these
// ways and has no derivedFrom key: it was written before sources were
// recorded, and what stands behind it is not known. It is the one reading for
// change bundles: the product builds a bundle with it and the checker walks
// a bundle with it, and the product's tests keep it equal to the reading its
// own store follows.
func Sources(content []byte) (list []Source, recorded bool, err error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(content, &top); err != nil {
		return nil, false, err
	}
	str := func(m map[string]json.RawMessage, key string) string {
		var v string
		_ = json.Unmarshal(m[key], &v)
		return v
	}
	num := func(m map[string]json.RawMessage, key string) int {
		var v int
		_ = json.Unmarshal(m[key], &v)
		return v
	}
	sub := func(raw json.RawMessage) map[string]json.RawMessage {
		var m map[string]json.RawMessage
		_ = json.Unmarshal(raw, &m)
		return m
	}
	var pins []Source
	origins := false // requirement origins cite a capture, not a record version: they are not sources
	switch str(top, "kind") {
	case "decision-board":
		if p := sub(top["planning"]); str(p, "briefId") != "" {
			pins = append(pins, Source{Kind: "plan", ID: str(p, "briefId"), Version: num(p, "briefVersion"), ContentHash: str(p, "briefHash"), Role: "idea"})
		}
	case "decision-answer":
		if str(top, "boardRecordId") != "" {
			pins = append(pins, Source{Kind: "decision-board", ID: str(top, "boardRecordId"), Version: num(top, "boardVersion"), ContentHash: str(top, "boardHash"), Role: "answer"})
		}
	case "prd":
		var requirements []json.RawMessage
		_ = json.Unmarshal(top["requirements"], &requirements)
		for _, r := range requirements {
			var cited []json.RawMessage
			_ = json.Unmarshal(sub(r)["origins"], &cited)
			for _, raw := range cited {
				o := sub(raw)
				if str(o, "briefId") == "" || str(o, "sourceId") == "" || !isHash(str(o, "sha256")) {
					return nil, true, errors.New("invalid requirement origin")
				}
				origins = true
			}
		}
	}
	raw, has := top["derivedFrom"]
	switch {
	case has:
		if len(raw) == 0 || raw[0] != '[' {
			return nil, true, errors.New("derivedFrom array required")
		}
		if err := json.Unmarshal(raw, &list); err != nil {
			return nil, true, err
		}
		seen := map[string]bool{}
		for _, e := range list {
			if e.Kind == "" || e.ID == "" || e.Version < 1 || !isHash(e.ContentHash) || e.Role == "" || strings.HasPrefix(e.Role, "origin:") {
				return nil, true, errors.New("invalid derivedFrom entry")
			}
			key := fmt.Sprintf("%s/%s/%d/%s", e.Kind, e.ID, e.Version, e.Role)
			if seen[key] {
				return nil, true, errors.New("duplicate derivedFrom entry")
			}
			seen[key] = true
		}
	case len(pins) == 0 && !origins:
		return nil, false, nil
	}
	for _, p := range pins {
		if p.Version < 1 || !isHash(p.ContentHash) {
			return nil, true, errors.New("invalid legacy lineage pin")
		}
		i := slices.IndexFunc(list, func(e Source) bool {
			return e.Kind == p.Kind && e.ID == p.ID && e.Version == p.Version && e.Role == p.Role
		})
		switch {
		case i < 0:
			list = append(list, p)
		case list[i].ContentHash != p.ContentHash:
			return nil, true, errors.New("derivedFrom and legacy pin disagree on content hash")
		}
	}
	return list, true, nil
}

func isHash(s string) bool {
	v, err := hex.DecodeString(s)
	return err == nil && len(v) == sha256.Size && s == strings.ToLower(s)
}

var signDomains = map[string]string{ChangeFormat: changeSignDomain, SignedFormat: exportSignDomain}

// signedMessage is what the instance key signs: the format's domain label, then
// the SHA-256 of the payload text, whatever the file's size, so a key service
// can sign it later without seeing the file. nil for a format never signed.
func signedMessage(format, payload string) []byte {
	domain, ok := signDomains[format]
	if !ok {
		return nil
	}
	sum := sha256.Sum256([]byte(payload))
	return append([]byte(domain), sum[:]...)
}

// SignChange puts payload in an envelope signed by key, which must be an
// Ed25519 key. The signature is checked before it is returned, so a signer
// that answers with something else never produces a file.
func SignChange(payload string, key crypto.Signer) (ChangeEnvelope, error) {
	return sign(ChangeFormat, payload, key)
}

func SignExport(payload string, key crypto.Signer) (ChangeEnvelope, error) {
	return sign(SignedFormat, payload, key)
}

func sign(format, payload string, key crypto.Signer) (ChangeEnvelope, error) {
	if key == nil {
		return ChangeEnvelope{}, errors.New("no instance key")
	}
	public, ok := key.Public().(ed25519.PublicKey)
	if !ok || len(public) != ed25519.PublicKeySize {
		return ChangeEnvelope{}, errors.New("the instance key is not an Ed25519 key")
	}
	sig, err := key.Sign(rand.Reader, signedMessage(format, payload), crypto.Hash(0))
	if err != nil {
		return ChangeEnvelope{}, err
	}
	env := ChangeEnvelope{Format: format, Payload: payload,
		InstanceSignature: InstanceSignature{Algorithm: "ed25519", PublicKey: hex.EncodeToString(public), Signature: hex.EncodeToString(sig)}}
	if !instanceSigned(env) {
		return ChangeEnvelope{}, errors.New("the instance key's signature does not verify")
	}
	return env, nil
}

// instanceSigned reports whether the envelope's signature is the envelope's
// own key's signature over its payload. It says nothing about whose key it is.
func instanceSigned(env ChangeEnvelope) bool {
	s := env.InstanceSignature
	public, err := hex.DecodeString(s.PublicKey)
	sig, err2 := hex.DecodeString(s.Signature)
	message := signedMessage(env.Format, env.Payload)
	return message != nil && s.Algorithm == "ed25519" && err == nil && err2 == nil && len(public) == ed25519.PublicKeySize && len(sig) == ed25519.SignatureSize &&
		s.PublicKey == strings.ToLower(s.PublicKey) && ed25519.Verify(public, message, sig)
}

// isChange reports a file that calls itself a change bundle.
func isChange(raw []byte) bool { return formatOf(raw) == ChangeFormat }

// formatOf is a file's first top-level "format" value, or "". It reads only
// that far, so a file damaged further on, or with something after its end, is
// still refused as the kind it names and is not read as another.
func formatOf(raw []byte) string {
	d := json.NewDecoder(bytes.NewReader(raw))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return ""
	}
	for d.More() {
		key, err := d.Token()
		if err != nil {
			return ""
		}
		if key == "format" {
			var format string
			if d.Decode(&format) != nil {
				return ""
			}
			return format
		}
		var skipped json.RawMessage
		if d.Decode(&skipped) != nil {
			return ""
		}
	}
	return ""
}

// changeKeys are the field names of the envelope and of everything in the payload.
var changeKeys = func() map[string]bool {
	names := map[string]bool{}
	var collect func(t reflect.Type)
	collect = func(t reflect.Type) {
		switch t.Kind() {
		case reflect.Pointer, reflect.Slice:
			collect(t.Elem())
		case reflect.Struct:
			for i := range t.NumField() {
				name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
				if name == "" {
					name = t.Field(i).Name
				}
				names[name] = true
				collect(t.Field(i).Type)
			}
		}
	}
	collect(reflect.TypeOf(ChangeEnvelope{}))
	collect(reflect.TypeOf(ChangePayload{}))
	return names
}()

// exactKeys refuses what encoding/json lets through at any depth: a key given
// twice in one object (it keeps the last, and a person reading the file may
// read the first), and, with known, a key that is not one of those names
// letter for letter. fold counts keys that differ only in letter case as one,
// for a text this package decodes into a struct (which matches that way).
func exactKeys(raw []byte, known map[string]bool, fold bool) error {
	type level struct {
		keys map[string]bool // nil in an array
		key  bool            // the next token is a key
	}
	var stack []level
	d := json.NewDecoder(bytes.NewReader(raw))
	for {
		t, err := d.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		top := len(stack) - 1
		if name, ok := t.(string); ok && top >= 0 && stack[top].key {
			as := name
			if fold {
				as = strings.ToLower(strings.ToUpper(name)) // the long s and the Kelvin sign too, as encoding/json folds them
			}
			switch {
			case stack[top].keys[as]:
				return fmt.Errorf("the key %q is given twice in one object", Clip(name))
			case known != nil && !known[name]:
				return fmt.Errorf("the key %q is not a field of this format (field names are matched letter for letter)", Clip(name))
			}
			stack[top].keys[as], stack[top].key = true, false
			continue
		}
		switch t {
		case json.Delim('{'):
			stack = append(stack, level{keys: map[string]bool{}, key: true})
			continue
		case json.Delim('['):
			stack = append(stack, level{})
			continue
		case json.Delim('}'), json.Delim(']'):
			stack, top = stack[:top], top-1
		}
		if top >= 0 && stack[top].keys != nil {
			stack[top].key = true // a value ended, so its object expects a key
		}
	}
}

func strictJSON(raw []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("extra data after the document")
	}
	return exactKeys(raw, changeKeys, false)
}

// parseChange reads the envelope and the payload inside it. Both refuse
// unknown fields, repeated keys and keys in other letter case, so nothing
// unsigned or unread can ride along.
func parseChange(raw []byte) (ChangeEnvelope, ChangePayload, error) {
	var env ChangeEnvelope
	var p ChangePayload
	if err := strictJSON(raw, &env); err != nil {
		return env, p, fmt.Errorf("the file is not a valid change bundle: %s", Clip(err.Error()))
	}
	if err := strictJSON([]byte(env.Payload), &p); err != nil {
		return env, p, fmt.Errorf("the signed content of the bundle cannot be read: %s", Clip(err.Error()))
	}
	if p.Format != env.Format {
		return env, p, fmt.Errorf("the file says it is %s and its signed content says %q", ChangeFormat, Clip(p.Format))
	}
	// The same for every JSON text the payload carries as a string. Honest data
	// never repeats a key: the store's canonical form cannot.
	refuse := func(what phrase, text string, fold bool) error {
		if err := exactKeys([]byte(text), nil, fold); err != nil && strings.Contains(err.Error(), "is given twice") {
			return fmt.Errorf("the signed content of the bundle cannot be read: in %s, %s", what, Clip(err.Error()))
		}
		return nil // a text that is not JSON is reported by the check that reads it
	}
	for _, e := range p.Events {
		if err := refuse(phrasef("event %d", e.Sequence), e.Payload, false); err != nil {
			return env, p, err
		}
	}
	for _, rec := range append(slices.Clone(p.Records), p.SupportingRecords...) {
		if err := refuse(phrasef("record %s version %d", rec.RecordID, rec.Version), rec.Canonical, false); err != nil {
			return env, p, err
		}
	}
	if p.GateResults != nil {
		if err := refuse("the gate results", p.GateResults.Evidence, true); err != nil {
			return env, p, err
		}
	}
	for _, m := range p.RunManifests {
		if err := refuse(phrasef("run manifest %s", m.ContentHash), m.Canonical, true); err != nil {
			return env, p, err
		}
	}
	return env, p, nil
}

// event is one event of the bundle with its payload decoded. sound is false
// when its hash does not re-compute.
type event struct {
	Event
	p     map[string]any
	sound bool
}

func (e event) str(key string) string { s, _ := e.p[key].(string); return s }
func (e event) num(key string) int    { n, _ := e.p[key].(float64); return int(n) }

// changeCheck holds what the checks on one bundle share.
type changeCheck struct {
	r        *Report
	c        Change
	events   map[uint64]event
	ordered  []event
	records  map[string]Record // "recordId/version", content hash re-computed
	sound    []Record          // the same records, in the file's order
	verified map[string]bool   // signature ids whose passkey proof verified
	sigs     []Signature
	// chain is the checked version and the versions its links lead back to;
	// empty when the checked version could not be read.
	chain []CheckedVersion
	// broken: the bundle's links do not lead back from the checked version, so
	// nothing that may sit on an earlier version can be checked.
	broken bool
	// mergedAt is the sequence of the earliest event in the file that records
	// the merge: statements stored before it are what the merge could be
	// decided on. 0 when what the file says about the merge failed.
	mergedAt uint64
}

func checkChange(r *Report, raw []byte, o Options) {
	env, p, err := parseChange(raw)
	if err != nil {
		r.fail("%v", phrase(err.Error()))
		return
	}
	c := p.Change
	r.proved("a %s file for workspace %s, one change (task %s): %d events, %d record versions, %d signatures", ChangeFormat, p.WorkspaceID, c.TaskID, len(p.Events), len(p.Records)+len(p.SupportingRecords), len(p.Signatures))
	o.foreign = !checkWorkspace(r, p.WorkspaceID, o)
	if o.Head != nil || len(o.Heads) > 0 {
		r.fail("a change bundle holds a pick of events, not a whole trail, so it cannot be compared with an end of the trail")
	}

	r.group = "instance signature"
	checkInstance(r, env, p, o)

	r.group = "audit trail"
	trail := Bundle{WorkspaceID: p.WorkspaceID, ChainHead: p.ChainHead, Events: p.Events}
	checkChain(r, trail, nil, nil, true)

	r.group = "records"
	all := Bundle{Records: append(slices.Clone(p.Records), p.SupportingRecords...)}
	content := checkRecords(r, all)
	k := &changeCheck{r: r, c: c, events: map[uint64]event{}, records: map[string]Record{}, sigs: p.Signatures}
	for _, x := range p.Events {
		e := event{Event: x}
		_ = json.Unmarshal([]byte(x.Payload), &e.p)
		want, err := HashEvent(p.WorkspaceID, x)
		e.sound = err == nil && want == x.Hash
		k.events[x.Sequence] = e
		k.ordered = append(k.ordered, e)
	}
	for _, rec := range all.Records {
		key := fmt.Sprintf("%s/%d", rec.RecordID, rec.Version)
		if _, dup := k.records[key]; !dup && content[key+"/"+rec.ContentHash] {
			k.records[key] = rec
			k.sound = append(k.sound, rec)
		}
	}
	k.trail()

	r.group = "signatures"
	k.verified = checkSignatures(r, Bundle{WorkspaceID: p.WorkspaceID, Events: p.Events, Records: p.Records, Signatures: p.Signatures}, content, o)

	// A check that is tied to something that failed is not made: it could
	// only add a reason that is not the real one.
	r.group = "change"
	k.taskVersion()
	k.merged()
	if len(k.chain) == 0 {
		r.not("the merge approval, the statements, the gate results, the run manifests, the review verdict and the records behind the change were not checked: each is tied to the checked task version, and this file does not hold that version as it names it")
	} else {
		if k.mergedAt == 0 {
			r.not("the check history and the review verdict were not checked: each is tied to the merge, and what this file says about the merge failed the check above")
		}
		if k.broken {
			r.not("the merge approval, the acceptance check, the run manifests and the review verdict were not checked: each can sit on an earlier task version, and the links in this file do not lead back to one")
		} else {
			k.approval()
		}
		k.statements()
		k.gates(p.GateResults)
		if !k.broken {
			k.manifests(p.RunManifests)
			k.verdict()
		}
		k.sources()
	}

	r.group = "not checked"
	r.unchecked("who made each commit: the bundle names commits by id; who wrote or committed them is the code host's record")
	r.unchecked("anything only the code host holds: the code, the commit the merge created on the base branch, the pull request's reviews and comments, and whether its checks ran there as stated")
	r.unchecked("which commit landed on the base branch: \"the commit that merged\" in this bundle is the pull request's last commit, and the commit a merge or a merge queue created from it is in no record")
	r.unchecked("the operator's honesty: the instance signature proves this bundle came from the holder of the instance key and was not changed since; it proves nothing about whether an operator of that instance recorded the truth")
	r.unchecked("that these events are in the workspace's audit trail and that none about this change was left out: the bundle holds a pick of events, and only the instance signature vouches for the pick")
	r.unchecked("that no decision board was left out: a board names its task, and a task names only the boards whose answers widened its scope, so the rest of the list of boards is the instance's word")
	r.unchecked("that the checked commit is the one the approver looked at: the approver's passkey signs the task version, and the link from that version to a commit is the instance's record")
	r.unchecked("that the signer was allowed to approve the merge: the rule (a person who is not the break-glass account) is applied by the instance, and the bundle cannot show it")
	r.unchecked("the runner's signatures on the gate results and the run manifests: carried in the bundle, not re-checked by this tool")
	r.unchecked("a build or a release: this is a merge record, and nothing links it to a build or a release yet")
	if o.Dated && !o.foreign {
		r.unchecked("that the signer list matches the passkey enrolments in the audit trail: a change bundle holds no enrolment events; an audit export of the whole trail checked with the same list shows it")
	}
	if !c.ReviewVerdict.Stored {
		r.unchecked("the review verdict: %s", VerdictNotStored)
	}
	if len(k.chain) > 1 {
		r.unchecked("that task version %d has the same edits as version %d, the oldest version its links lead back to: the bundle holds the instance's link records between them and nothing that lets this tool compare the commits", c.Checked.Version, k.chain[len(k.chain)-1].Version)
	}
}

func checkInstance(r *Report, env ChangeEnvelope, p ChangePayload, o Options) {
	s := env.InstanceSignature
	if _, err := hex.DecodeString(s.PublicKey); s.Algorithm != "ed25519" || err != nil || len(s.PublicKey) != 2*ed25519.PublicKeySize || len(s.Signature) != 2*ed25519.SignatureSize {
		r.fail("the instance signature is malformed, or its algorithm %q is not one this checker knows", Clip(s.Algorithm))
		return
	}
	if !instanceSigned(env) {
		r.fail("the bundle is not what the instance key signed: something in it (a record, a signature, an event, the gate results, a run manifest, the review verdict line or a commit) was changed after signing, or another key signed it")
		return
	}
	if p.Origin != o.Origin {
		r.fail("the bundle says it came from the instance at %s, and you are checking for %s", p.Origin, o.Origin)
		return
	}
	if o.Signers == nil {
		r.unanchored("the instance signature matches the key in the file, and a forged file can carry its own key; give -signers with a %s list that names the instance key", SignersFormatV2)
		return
	}
	i := slices.IndexFunc(o.InstanceKeys, func(k InstanceKey) bool { return k.PublicKey == s.PublicKey })
	switch {
	case i < 0:
		r.fail("signed with instance key %s, which is not in the signer list", s.PublicKey)
	case o.InstanceKeys[i].Origin != o.Origin:
		r.fail("the signer list gives instance key %s for the instance at %s, and you are checking for %s", s.PublicKey, o.InstanceKeys[i].Origin, o.Origin)
	default:
		r.proved("signed by instance key %s (signer list, role: %s at %s): the bundle is exactly what that key signed, made %s when the workspace trail ended at event %d; every line below that is not a passkey line rests on this signature", s.PublicKey, InstanceRole, p.Origin, p.ExportedAt, p.ChainHead.Sequence)
	}
}

// versionEvents are the event kinds that record a new record version with its
// content hash, by the payload key that names the record.
var versionEvents = map[string]string{
	"record.created": "recordId", "record.version.appended": "recordId", "plan.version.appended": "recordId", "brief.source.cited": "recordId",
	"task.created": "taskId", "task.refresh.started": "taskId", "task.scope.widened": "taskId", "task.gate_result.appended": "taskId", "task.repin.started": "taskId",
}

// trail matches every record version in the bundle with the event that
// recorded it. An event with another content hash is a failure. No event is
// missing evidence: the oldest records have none, and nothing else in the
// file shows that such a version was recorded when the bundle says.
func (k *changeCheck) trail() {
	recorded := map[string]string{}
	for _, e := range k.ordered {
		if key, ok := versionEvents[e.Kind]; ok && e.sound && e.str(key) != "" {
			recorded[fmt.Sprintf("%s/%d", e.str(key), e.num("version"))] = e.str("contentHash")
		}
	}
	matched := 0
	for _, rec := range k.sound { // a record whose content failed its hash has its own line
		switch hash, ok := recorded[fmt.Sprintf("%s/%d", rec.RecordID, rec.Version)]; {
		case !ok:
			k.r.not("record %s version %d: no event in the bundle records its content hash (a record older than those events has none), so that this version was recorded rests on the instance signature alone", rec.RecordID, rec.Version)
		case hash != rec.ContentHash:
			k.r.fail("record %s version %d: the trail records content hash %s for it, and the file holds content with hash %s", rec.RecordID, rec.Version, hash, rec.ContentHash)
		default:
			matched++
		}
	}
	if matched > 0 {
		k.r.proved("%d record versions: the trail records each with the content hash in this file", matched)
	}
}

func (k *changeCheck) record(id string, version int) (Record, bool) {
	rec, ok := k.records[fmt.Sprintf("%s/%d", id, version)]
	return rec, ok
}

// field is one top-level field of a record's content, as stored.
func field(rec Record, name string) string {
	var top map[string]json.RawMessage
	_ = json.Unmarshal([]byte(rec.Canonical), &top)
	return string(top[name])
}

// taskVersion finds the checked version and walks the refresh links back from it.
func (k *changeCheck) taskVersion() {
	c := k.c
	if rec, ok := k.record(c.TaskID, c.Checked.Version); !ok || rec.ContentHash != c.Checked.TaskHash || c.Checked.Commit == "" {
		k.r.fail("task version: the bundle does not hold version %d of task %s with content that matches content hash %s", c.Checked.Version, c.TaskID, c.Checked.TaskHash)
		return
	}
	k.chain = []CheckedVersion{c.Checked}
	for _, id := range c.Links {
		var l struct {
			Kind, TaskID                           string
			OldVersion, NewVersion                 int
			OldHash, OldCommit, NewHash, NewCommit string
		}
		rec, ok := k.record(id, 1)
		cur := k.chain[len(k.chain)-1]
		old, have := Record{}, false
		if ok && json.Unmarshal([]byte(rec.Canonical), &l) == nil {
			old, have = k.record(c.TaskID, l.OldVersion)
		}
		if !ok || l.Kind != "task-refresh-link" || l.TaskID != c.TaskID || l.NewVersion != cur.Version || l.NewHash != cur.TaskHash || l.NewCommit != cur.Commit ||
			l.OldVersion != cur.Version-1 || l.OldCommit == "" || !have || old.ContentHash != l.OldHash {
			k.r.fail("the links in the bundle do not lead from task version %d back to version %d", c.Checked.Version, cur.Version-1)
			k.chain, k.broken = k.chain[:1], true
			return
		}
		k.chain = append(k.chain, CheckedVersion{Version: l.OldVersion, TaskHash: l.OldHash, Commit: l.OldCommit})
	}
	if len(c.Links) > 0 {
		k.r.proved("%d link records lead from task version %d, the one checked, back to version %d: each names the content hash and the commit of both versions it joins", len(c.Links), c.Checked.Version, k.chain[len(k.chain)-1].Version)
	}
}

// sameCard reports whether the checked version has the card and the sources of
// the version at chain[at], which the links lead back to.
func (k *changeCheck) sameCard(at int) bool {
	now, _ := k.record(k.c.TaskID, k.c.Checked.Version)
	then, _ := k.record(k.c.TaskID, k.chain[at].Version)
	return field(now, "contract") == field(then, "contract") && field(now, "derivedFrom") == field(then, "derivedFrom")
}

func (k *changeCheck) approval() {
	c := k.c
	// The approval is on the checked version, or on a version its links lead back to.
	at := slices.IndexFunc(k.chain, func(v CheckedVersion) bool { return v.Version == c.Approval.Version })
	i := slices.IndexFunc(k.sigs, func(s Signature) bool {
		return at >= 0 && s.SignatureID == c.Approval.SignatureID && s.Meaning == "merge:approved" && s.RecordID == c.TaskID && s.Version == c.Approval.Version && s.ContentHash == k.chain[at].TaskHash
	})
	switch {
	case i < 0:
		k.r.fail("merge approval: no \"merge:approved\" signature on task %s version %d is in the bundle, or the bundle's links do not lead back to that version", c.TaskID, c.Approval.Version)
	case !k.verified[c.Approval.SignatureID]:
		k.r.not("merge approval: signature %s has no verified passkey proof in the file, so the approval rests on the instance alone", c.Approval.SignatureID)
	case at == 0:
		k.r.proved("merge approval: signature %s is on task %s version %d, the version checked", c.Approval.SignatureID, c.TaskID, c.Approval.Version)
	case !k.sameCard(at):
		k.r.not("task version %d differs from version %d, which the approval signs, in its card or sources, and no passkey covers the difference", c.Checked.Version, c.Approval.Version)
	default:
		k.r.proved("merge approval: signature %s is on task version %d; version %d, the one checked, has the same card and the same sources", c.Approval.SignatureID, c.Approval.Version, c.Checked.Version)
	}
}

// changed fails a named event whose hash does not re-compute, in the item's own words.
func (k *changeCheck) changed(item string, sequence uint64) {
	if e, ok := k.events[sequence]; ok && !e.sound {
		k.r.fail("%s: event %d was changed after it was recorded, so what this file says about the %s is not what was recorded", phrase(item), sequence, phrase(item))
	}
}

// superseded fails a named statement when the file holds a later one of the
// same kind about the same thing: the bundle must name the newest.
func (k *changeCheck) superseded(item string, sequence uint64, same func(event) bool) bool {
	for _, e := range k.ordered {
		if e.Sequence > sequence && same(e) {
			k.r.fail("%s: the bundle names event %d, and event %d in the file is a newer statement of the same kind", phrase(item), sequence, e.Sequence)
			return true
		}
	}
	return false
}

func checksKind(kind string) bool {
	return kind == "task.checks.recorded" || kind == "task.checks.backfilled"
}

// merged checks which commit merged and sets mergedAt. It runs whether or not
// the checked version could be read: it compares what the bundle says.
func (k *changeCheck) merged() {
	c := k.c
	if c.Merged.Commit != c.Checked.Commit {
		k.r.fail("the commit that merged (%s) is not the commit that was checked (%s): the checks and the approval in this bundle are about a different commit", c.Merged.Commit, c.Checked.Commit)
		return
	}
	e, ok := k.events[c.Merged.EventSequence]
	ok = ok && e.str("taskId") == c.TaskID && c.Merged.Commit != ""
	switch c.Merged.Source {
	case MergedByEvent:
		ok = ok && e.Kind == "task.merge.attempted" && (e.str("result") == "merged" || e.str("result") == "queue_merged") && e.str("commit") == c.Merged.Commit
	case MergedByChecks:
		ok = ok && checksKind(e.Kind) && e.str("outcome") == "merged" && e.str("head") == c.Merged.Commit
	default:
		ok = false
	}
	if !ok {
		k.r.fail("merged commit: event %d is not in the file or does not say that commit %s of task %s merged", c.Merged.EventSequence, c.Merged.Commit, c.TaskID)
		return
	}
	if !e.sound {
		k.changed("merged commit", c.Merged.EventSequence)
		return
	}
	if c.Merged.Source == MergedByEvent && e.num("version") != c.Checked.Version {
		k.r.fail("merged commit: event %d says task version %d merged, and the version this bundle checks is %d", c.Merged.EventSequence, e.num("version"), c.Checked.Version)
		return
	}
	// The merge event names its pull request; older ones may not.
	if c.Merged.Source == MergedByEvent && e.num("prNumber") != 0 && e.num("prNumber") != c.PRNumber {
		k.r.fail("merged commit: event %d is the merge of pull request %d of %s, and this bundle is about pull request %d of %s", c.Merged.EventSequence, e.num("prNumber"), e.str("repository"), c.PRNumber, c.Repository)
		return
	}
	// The code host reads a repository's name in any letter case. Another
	// name is a gap and not a failure: the merge queue writes the name the
	// repository has when it merges, and the bundle's is from publication.
	if c.Merged.Source == MergedByEvent && e.str("repository") != "" && !strings.EqualFold(e.str("repository"), c.Repository) {
		k.r.not("merged commit: event %d names the repository %s, and this bundle is about %s; a repository renamed between publication and the merge reads like this, and so does a merge event of another repository", c.Merged.EventSequence, Clip(e.str("repository")), Clip(c.Repository))
	}
	// The check history stands in only for a pull request the instance did not merge.
	if at := slices.IndexFunc(k.ordered, func(e event) bool { return e.sound && k.attempt(e, "") }); c.Merged.Source == MergedByChecks && at >= 0 {
		k.r.fail("merged commit: the bundle takes the commit from the check history, and event %d in the file is a merge event of this task; a bundle names the merge event when there is one", k.ordered[at].Sequence)
		return
	}
	// The moment of the merge is the earliest record of it in the file, not
	// the event the bundle names: a merge queue's row, or a second merge event,
	// can be written after the task has already moved to merged.
	moved := false
	for _, e := range k.ordered {
		move := e.Kind == "task.transitioned" && e.str("taskId") == c.TaskID && e.str("to") == "merged"
		if !e.sound || !move && !k.attempt(e, c.Merged.Commit) {
			continue
		}
		moved = moved || move
		if k.mergedAt == 0 || e.Sequence < k.mergedAt {
			k.mergedAt = e.Sequence
		}
	}
	if !moved {
		k.mergedAt = 0
		k.r.fail("merged commit: no event in the bundle records that task %s moved to merged", c.TaskID)
		return
	}
	k.r.proved("the commit that merged is the commit that was checked (%s), by %s (event %d); the instance records it as the pull request's last commit", c.Checked.Commit, phrase(c.Merged.Source), c.Merged.EventSequence)
}

// attempt reports a merge event of the task that says it merged; with a
// commit, only one for that commit.
func (k *changeCheck) attempt(e event, commit string) bool {
	return e.Kind == "task.merge.attempted" && e.str("taskId") == k.c.TaskID && (e.str("result") == "merged" || e.str("result") == "queue_merged") &&
		(commit == "" || e.str("commit") == commit)
}

// moment names the event statements had to come before to be what the merge
// could be decided on. For a pull request merged on the code host that is
// when the instance noticed, which the words say.
func (k *changeCheck) moment() phrase {
	if k.c.Merged.Source == MergedByChecks {
		return phrasef("the task moved to merged (event %d)", k.mergedAt)
	}
	return phrasef("the instance recorded the merge (event %d)", k.mergedAt)
}

// later says a statement of a ".backfilled" kind was worked out afterwards.
func later(kind string) phrase {
	if strings.HasSuffix(kind, ".backfilled") {
		return phrasef("%s, filled in later", kind)
	}
	return phrasef("%s", kind)
}

// acceptanceEvidence checks the evidence stored later for the acceptance
// statement st, when the file holds some: it must name st's own event by kind
// and hash, be unchanged, be the only one and fit the statement's items. Its
// line says how much evidence there is and what the instance's later check
// found; the statement's results stay as stored.
func (k *changeCheck) acceptanceEvidence(st event) {
	var found []event
	for _, e := range k.ordered {
		if e.Kind == AcceptanceEvidenceKind && e.str("taskId") == k.c.TaskID && e.num("version") == st.num("version") {
			found = append(found, e)
		}
	}
	switch {
	case len(found) == 0:
		return
	case len(found) > 1:
		k.r.fail("acceptance check evidence: events %d and %d both add evidence to the statement of task version %d", found[0].Sequence, found[1].Sequence, st.num("version"))
		return
	}
	e := found[0]
	if k.changed("acceptance check evidence", e.Sequence); !e.sound {
		return
	}
	if e.str("statementKind") != st.Kind || e.str("statementHash") != st.Hash || e.str("taskHash") != st.str("taskHash") || e.str("commit") != st.str("commit") {
		k.r.fail("acceptance check evidence: event %d is not about the statement in event %d", e.Sequence, st.Sequence)
		return
	}
	// The entries must fit the statement as the instance requires when it
	// reads them: in order, each for a "met" item that holds no evidence of
	// its own, each whole and with a known check.
	items, _ := e.p["items"].([]any)
	stated, _ := st.p["items"].([]any)
	fits := len(items) > 0 && st.str("status") == "checked"
	checks := map[any]int{}
	documentation := 0
	last := 0
	for _, x := range items {
		m, _ := x.(map[string]any)
		n, _ := m["number"].(float64)
		path, _ := m["path"].(string)
		quote, _ := m["quote"].(string)
		test, _ := m["test"].(string)
		check, _ := m["check"].(string)
		quoted := path != "" && quote != ""
		if n != float64(int(n)) || int(n) <= last || int(n) > len(stated) ||
			!quoted && (test == "" || path != "" || quote != "") ||
			check != "confirmed" && check != "not confirmed" && check != "not checked" ||
			m["documentation"] == true && (check != "confirmed" || test != "") {
			fits = false
			break
		}
		last = int(n)
		item, _ := stated[last-1].(map[string]any)
		if item["result"] != "met" || item["evidenceCheck"] != nil || item["path"] != nil || item["quote"] != nil || item["test"] != nil {
			fits = false
			break
		}
		checks[check]++
		if check == "confirmed" && m["documentation"] == true {
			documentation++
		}
	}
	if !fits {
		k.r.fail("acceptance check evidence: event %d does not fit the statement in event %d", e.Sequence, st.Sequence)
		return
	}
	noun := phrase("items")
	if len(items) == 1 {
		noun = "item"
	}
	k.r.proved("acceptance check evidence: event %d (%s) adds to the statement in event %d the evidence for %d \"met\" %s, which the instance stored later from the runner's report in the task's session log; the instance's later check found %d in the published change (%d of them a line in a documentation file), did not find %d, and could not check %d; the statement's results stand as first stored",
		e.Sequence, phrase(AcceptanceEvidenceKind), st.Sequence, len(items), noun, checks["confirmed"], documentation, checks["not confirmed"], checks["not checked"])
}

// statements checks the three statements that are a record only: each passes
// when it is in the file, unchanged and about this change, and its line says
// in words what the statement says, good or bad.
func (k *changeCheck) statements() {
	c := k.c
	// Risk classes: for the checked version itself.
	risk := func(e event) bool {
		return (e.Kind == "task.risk_classes.recorded" || e.Kind == "task.risk_classes.backfilled") && e.str("taskId") == c.TaskID && e.num("version") == c.Checked.Version
	}
	if seq := c.Statements.Risk; seq == 0 {
		k.r.not("risk classes not recorded for task version %d; that is not the same as no classes", c.Checked.Version)
	} else if e, ok := k.events[seq]; !ok || !risk(e) || e.str("taskHash") != c.Checked.TaskHash || e.str("commit") != c.Checked.Commit {
		k.r.fail("risk classes: event %d is not in the file or is not the risk class statement of task version %d at commit %s", seq, c.Checked.Version, c.Checked.Commit)
	} else if k.changed("risk classes", seq); e.sound && !k.superseded("risk classes", seq, risk) {
		var names []string
		classes, _ := e.p["riskClasses"].([]any)
		for _, x := range classes {
			m, _ := x.(map[string]any)
			name, _ := m["class"].(string)
			names = append(names, Clip(name))
		}
		k.r.proved("risk classes: event %d (%s) for task version %d at the checked commit names %d: %s", seq, later(e.Kind), c.Checked.Version, len(names), phrase(strings.Join(names, ", ")))
	}

	// Acceptance check: the checked version's, or an earlier version's in the
	// chain when every newer one only merged a newer base.
	acceptance := func(e event) bool {
		return (e.Kind == "task.acceptance_check.reported" || e.Kind == "task.acceptance_check.backfilled") && e.str("taskId") == c.TaskID
	}
	if seq := c.Statements.Acceptance; k.broken {
		// The result may be an earlier version's; checkChange says it was not checked.
	} else if seq == 0 {
		k.r.not("acceptance check not recorded; that is not the same as all met")
	} else if e, ok := k.events[seq]; !ok || !acceptance(e) || !slices.Contains(k.chain, CheckedVersion{Version: e.num("version"), TaskHash: e.str("taskHash"), Commit: e.str("commit")}) {
		k.r.fail("acceptance check: event %d is not in the file or is not the acceptance check statement of a task version this bundle is about", seq)
	} else if k.changed("acceptance check", seq); e.sound && !k.superseded("acceptance check", seq, func(x event) bool { return acceptance(x) && x.num("version") == e.num("version") }) {
		for _, newer := range k.ordered {
			own := slices.ContainsFunc(k.chain, func(v CheckedVersion) bool { return v.Version == newer.num("version") })
			if acceptance(newer) && own && newer.num("version") > e.num("version") && !(newer.str("status") == "skipped" && newer.str("reason") == AcceptanceRefreshReason) {
				k.r.fail("acceptance check: the bundle shows the result of task version %d, but version %d has its own (event %d)", e.num("version"), newer.num("version"), newer.Sequence)
				return
			}
		}
		items, _ := e.p["items"].([]any)
		results := map[any]int{}
		for _, x := range items {
			m, _ := x.(map[string]any)
			if m["result"] == "cannot tell" && m["documentation"] == true {
				results["documentation only"]++
			} else {
				results[m["result"]]++
			}
		}
		detail := phrasef("%s", e.str("status"))
		switch {
		case len(items) > 0 && e.str("instructionsVersion") != "":
			// Forelead checked the evidence of each "met": the shown words.
			noun := phrase("items")
			if len(items) == 1 {
				noun = "item"
			}
			detail = phrasef("%s, %d %s: %d evidence found, %d documentation only, %d not met, %d cannot tell", e.str("status"), len(items), noun,
				results["met"], results["documentation only"], results["not met"], results["cannot tell"])
		case len(items) > 0:
			// Stored before the evidence was kept (no instructions version): read as it always has.
			detail = phrasef("%s, %d of %d items met", e.str("status"), results["met"], len(items))
		case e.str("reason") != "":
			detail = phrasef("%s (%s)", e.str("status"), e.str("reason"))
		}
		k.r.proved("acceptance check: event %d (%s) for task version %d: %s; it is a model's judgement", seq, later(e.Kind), e.num("version"), detail)
		k.acceptanceEvidence(e)
	}

	// Check history: about the pull request, so it has no task version. It is
	// tied to the commit that merged.
	if k.mergedAt == 0 {
		return
	}
	history := func(e event) bool { return checksKind(e.Kind) && e.str("taskId") == c.TaskID }
	if seq := c.Statements.CheckHistory; seq == 0 {
		k.r.not("check history not recorded for this task; that is not the same as no failures")
	} else if e, ok := k.events[seq]; !ok || !history(e) || e.str("repository") != c.Repository || e.num("prNumber") != c.PRNumber ||
		e.str("outcome") != "merged" || e.str("head") != c.Merged.Commit {
		k.r.fail("check results: event %d is not in the file or is not the check history of pull request %d of %s ending merged at commit %s", seq, c.PRNumber, c.Repository, c.Merged.Commit)
	} else if k.changed("check results", seq); e.sound && !k.superseded("check results", seq, history) {
		commits, _ := e.p["commits"].([]any)
		read, unknown, failed, head := 0, 0, 0, false
		for _, x := range commits {
			m, _ := x.(map[string]any)
			if m["history"] != "read" {
				unknown++
				continue
			}
			read++
			head = head || m["commit"] == c.Merged.Commit
			list, _ := m["failed"].([]any)
			failed += len(list)
		}
		said := phrasef("event %d (%s) is the check history of pull request %d: %d commits read, %d checks failed at least once", seq, later(e.Kind), c.PRNumber, read, failed)
		// A commit whose history was not read, or that was left out, is missing
		// evidence: the statement cannot say nothing failed there.
		switch left := e.num("commitsLeftOut"); {
		case !head:
			k.r.not("check results: %s; the history of the commit that merged was not read (%d commits not known, %d left out)", said, unknown, left)
		case left > 0 || unknown > 0:
			k.r.not("check results: %s; %d more commits were not read (%d not known, %d left out), so it does not cover the whole pull request", said, unknown+left, unknown, left)
		default:
			k.r.proved("check results: %s", said)
		}
	}
}

// gates checks the runner's gate results. The merge depended on them, so the
// line passes only when the runner's own evidence names the checked version
// and commit and its results are what the merge step accepts: each passed,
// or skipped with the runner's reason, and not every one skipped. Which gates
// the change needed is in the environment declaration, which the bundle names
// by hash and does not carry.
func (k *changeCheck) gates(g *GateResults) {
	c := k.c
	if g == nil {
		k.r.not("no gate results are stored for task version %d", c.Checked.Version)
		return
	}
	var evidence struct {
		Commit      string `json:"commit"`
		RunnerID    string `json:"runnerId"`
		TaskVersion int    `json:"taskVersion"`
		TaskHash    string `json:"taskHash"`
		Results     []struct {
			Name   string `json:"name"`
			Status string `json:"status"`
			Skip   *struct {
				Patterns []string `json:"patterns"`
			} `json:"skip"`
		} `json:"results"`
	}
	sum := sha256.Sum256([]byte(g.Evidence))
	if hex.EncodeToString(sum[:]) != g.EvidenceSHA256 || json.Unmarshal([]byte(g.Evidence), &evidence) != nil {
		k.r.fail("check results: the gate results do not match their digest, so they were changed")
		return
	}
	// Bound through what the runner signed, not through a field beside it.
	if evidence.TaskVersion != c.Checked.Version || evidence.TaskHash != c.Checked.TaskHash || evidence.Commit != c.Checked.Commit ||
		g.DeliveryRunnerID != "" && evidence.RunnerID != g.DeliveryRunnerID {
		k.r.fail("check results: the gate results are runner %s's for task version %d at commit %s, not the version checked or not the runner the bundle names", evidence.RunnerID, evidence.TaskVersion, evidence.Commit)
		return
	}
	var results []string
	passed, sound := 0, true
	for _, x := range evidence.Results {
		said := Clip(x.Name) + " " + Clip(x.Status)
		switch {
		case x.Status == "passed" && x.Skip == nil:
			passed++
		case x.Status == "skipped" && x.Skip != nil && len(x.Skip.Patterns) > 0:
			for i, pattern := range x.Skip.Patterns {
				x.Skip.Patterns[i] = Clip(pattern)
			}
			said += " (no changed file matches " + strings.Join(x.Skip.Patterns, ", ") + ")"
		case x.Status == "skipped":
			said, sound = said+" (with no reason)", false
		case x.Skip != nil:
			said, sound = said+" (and it carries a reason for a skip)", false
		default:
			sound = false
		}
		results = append(results, said)
	}
	at := phrasef("for task version %d at the checked commit match their digest", c.Checked.Version)
	switch {
	case !sound || passed == 0:
		k.r.not("check results: the gate results of runner %s %s, and they do not say what a merge needs (each gate passed, or skipped with its reason, and at least one passed): %s", evidence.RunnerID, at, phrase(strings.Join(results, ", ")))
	case g.DeliveryRunnerID == "":
		// Stored before the runner that delivered them was recorded beside them.
		k.r.not("check results: the gate results %s (%s), and the bundle does not name the runner that delivered them, so that they are runner %s's rests on the results' own word", at, phrase(strings.Join(results, ", ")), evidence.RunnerID)
	default:
		k.r.proved("check results: the gate results of runner %s %s: %s", evidence.RunnerID, at, phrase(strings.Join(results, ", ")))
	}
}

func (k *changeCheck) manifests(list []RunManifest) {
	if len(list) == 0 {
		k.r.not("no run manifest is stored for the checked commit or the commits it refreshes")
		return
	}
	good, signed := 0, 0
	for _, m := range list {
		var inside struct {
			TaskID string `json:"taskId"`
		}
		sum := sha256.Sum256([]byte(m.Canonical))
		switch {
		case hex.EncodeToString(sum[:]) != m.ContentHash || json.Unmarshal([]byte(m.Canonical), &inside) != nil:
			k.r.fail("run manifest %s: its content does not match its content hash", m.ContentHash)
		case inside.TaskID != k.c.TaskID:
			k.r.fail("run manifest %s: it is the manifest of task %s, not of this change", m.ContentHash, inside.TaskID)
		case !slices.ContainsFunc(k.chain, func(v CheckedVersion) bool { return slices.Contains(m.Commits, v.Commit) }):
			k.r.fail("run manifest %s: it is linked to no commit of this change", m.ContentHash)
		default:
			good++
			if m.Signature != "" {
				signed++
			}
		}
	}
	if good == len(list) {
		note := phrase("")
		if signed < good {
			note = phrasef("; %d were stored before runs were signed", good-signed)
		}
		k.r.proved("%d run manifests: content hash re-computed; %d carry a runner signature%s", good, signed, note)
	}
}

// verdict checks the review verdict the merge could be decided on, or the
// line that says none was stored. Only an event of the one fixed kind, about
// this task, stored before the merge counts. The merged commit's own
// statements come first; when it has none, those of the nearest version the
// links lead back to that has any, as the approval is carried. The merge
// depended on the verdict, so only "no blocking issues" passes.
func (k *changeCheck) verdict() {
	c, v := k.c, k.c.ReviewVerdict
	if k.mergedAt == 0 {
		return
	}
	var before []event
	for _, e := range k.ordered {
		switch {
		case e.Kind != ReviewVerdictKind || e.str("taskId") != c.TaskID:
		case e.Sequence < k.mergedAt:
			before = append(before, e)
		default:
			k.r.unchecked("a review verdict stored as event %d, after %s: %q for commit %s; it cannot be what the merge was decided on, so it is not counted", e.Sequence, k.moment(), e.str("verdict"), e.str("commit"))
		}
	}
	at, shown := -1, []event(nil)
	for i, version := range k.chain {
		for _, e := range before {
			if e.str("commit") == version.Commit {
				shown = append(shown, e)
			}
		}
		if len(shown) > 0 {
			at = i
			break
		}
	}
	if !v.Stored {
		switch {
		case v.Statement != VerdictNotStored || v.Verdict != "" || v.EventSequence != 0 || len(v.Events) != 0:
			k.r.fail("review verdict: the line was changed; a bundle with no stored verdict says exactly %q", VerdictNotStored)
		case at >= 0:
			k.r.fail("review verdict: the bundle says none is stored, but event %d is a review verdict stored before %s for commit %s of this change", shown[0].Sequence, k.moment(), k.chain[at].Commit)
		default:
			k.r.not("review verdict: none was stored before %s for the commit that merged or a commit it refreshes; the bundle says %q", k.moment(), VerdictNotStored)
		}
		return
	}
	amount := ""
	for _, e := range shown {
		if !slices.Contains(v.Events, e.Sequence) {
			k.r.fail("review verdict: event %d is a review verdict stored before %s for commit %s, and the bundle's list of them leaves it out", e.Sequence, k.moment(), k.chain[at].Commit)
			return
		}
		k.changed("review verdict", e.Sequence)
		switch said := e.str("verdict"); {
		case said == "blocking" || amount == "blocking":
			amount = "blocking"
		case said == "no blocking issues" || amount == "no blocking issues":
			amount = "no blocking issues"
		default:
			amount = "could not verify"
		}
	}
	deciding := slices.IndexFunc(shown, func(e event) bool { return e.Sequence == v.EventSequence })
	if len(shown) != len(v.Events) || deciding < 0 || shown[deciding].str("verdict") != amount || v.Verdict != amount || v.Statement != "" {
		k.r.fail("review verdict: the bundle says the verdict stored before %s is %q by event %d, and the review verdict statements in the file do not say that", k.moment(), v.Verdict, v.EventSequence)
		return
	}
	if slices.ContainsFunc(shown, func(e event) bool { return !e.sound }) {
		return
	}
	// The file can show the statements it carries, not that there were no others.
	statements := "statements"
	if len(shown) == 1 {
		statements = "statement"
	}
	named := phrasef("the bundle names %d %s for that commit, and that none was left out rests on the instance signature; it is a model's judgement", len(shown), phrase(statements))
	switch {
	case amount != "no blocking issues":
		k.r.not("review verdict: the verdict stored before %s for commit %s is %q (event %d), not \"no blocking issues\"; %s", k.moment(), k.chain[at].Commit, amount, v.EventSequence, named)
	case at == 0:
		k.r.proved("review verdict: %q, stored as event %d (%s) before %s, for the commit that merged; %s", amount, v.EventSequence, ReviewVerdictKind, k.moment(), named)
	case !k.sameCard(at):
		k.r.not("review verdict: %q is stored (event %d) for commit %s of task version %d, and version %d, the one that merged, differs from that version in its card or sources", amount, v.EventSequence, k.chain[at].Commit, k.chain[at].Version, c.Checked.Version)
	default:
		k.r.proved("review verdict: %q, stored as event %d (%s) before %s, for commit %s of task version %d; the commit that merged has no statement of its own stored before that event, and version %d, the one that merged, is joined to that version by the bundle's link records with the same card and the same sources; %s",
			amount, v.EventSequence, ReviewVerdictKind, k.moment(), k.chain[at].Commit, k.chain[at].Version, c.Checked.Version, named)
	}
}

// meanings are the signatures a source of each kind needs on the exact
// version named, as the product requires them.
func meaning(s Source) string {
	switch {
	case s.Kind == "prd-requirement":
		return "plan:approved"
	case s.Kind == "decision-answer":
		return "decision:answered"
	case s.Kind == "task-review" && s.Role == "approved-review":
		return "tasks:approved"
	}
	return ""
}

func (k *changeCheck) signed(id string, version int, meaning string) (string, bool) {
	for _, s := range k.sigs {
		if s.RecordID == id && s.Version == version && s.Meaning == meaning && k.verified[s.SignatureID] {
			return s.SignatureID, true
		}
	}
	return "", false
}

// sources walks what the checked task version and each listed answer name as
// their sources, and decides what the records say about decisions.
func (k *changeCheck) sources() {
	c := k.c
	type ref struct {
		id      string
		version int
		depth   int
	}
	queue := []ref{{c.TaskID, c.Checked.Version, 0}}
	answered, ok, unknown := false, true, false
	for _, b := range c.Boards {
		board, have := k.latest(b.RecordID)
		var content struct {
			TaskID string `json:"taskId"`
		}
		if !have || json.Unmarshal([]byte(board.Canonical), &content) != nil || content.TaskID != c.TaskID {
			k.r.fail("decision board %s is not in the bundle or is not a board for task %s", b.RecordID, c.TaskID)
			ok = false
			continue
		}
		proof := ""
		for _, id := range b.Answers {
			answer, have := k.latest(id)
			var content struct {
				BoardRecordID string `json:"boardRecordId"`
			}
			if !have || json.Unmarshal([]byte(answer.Canonical), &content) != nil || content.BoardRecordID != b.RecordID {
				k.r.fail("decision answer %s is not in the bundle or does not answer board %s", id, b.RecordID)
				ok = false
				continue
			}
			answered = true
			queue = append(queue, ref{id, answer.Version, 0})
			if sig, signed := k.signed(id, answer.Version, "decision:answered"); signed {
				proof = sig
			}
		}
		// An answer in the file that the bundle's list leaves out.
		unlisted := slices.IndexFunc(k.sound, func(rec Record) bool {
			return strings.Trim(field(rec, "boardRecordId"), `"`) == b.RecordID && !slices.Contains(b.Answers, rec.RecordID)
		})
		switch {
		case unlisted >= 0:
			k.r.fail("decision board %s: record %s in the file answers it, and the bundle's list of the board's answers leaves that record out", b.RecordID, k.sound[unlisted].RecordID)
			ok = false
		case len(b.Answers) == 0:
			k.r.proved("decision board %s was raised for this task; the bundle lists no answer for it, and no record in the file answers it", b.RecordID)
		case proof == "":
			k.r.not("decision board %s: its answer has no verified \"decision:answered\" signature in the bundle", b.RecordID)
		default:
			k.r.proved("decision board %s: answered, \"decision:answered\" signature %s", b.RecordID, proof)
		}
	}
	// A task whose scope was widened names the decision in its own content:
	// that board and that answer have to be among the boards above.
	var task struct {
		ScopeGrants []struct {
			BoardRecordID  string `json:"boardRecordId"`
			BoardVersion   int    `json:"boardVersion"`
			BoardHash      string `json:"boardHash"`
			AnswerRecordID string `json:"answerRecordId"`
			AnswerHash     string `json:"answerHash"`
		} `json:"scopeGrants"`
	}
	checked, _ := k.record(c.TaskID, c.Checked.Version)
	_ = json.Unmarshal([]byte(checked.Canonical), &task)
	for _, g := range task.ScopeGrants {
		board, haveBoard := k.record(g.BoardRecordID, g.BoardVersion)
		answer, haveAnswer := k.latest(g.AnswerRecordID)
		listed := slices.ContainsFunc(c.Boards, func(b ChangeBoard) bool {
			return b.RecordID == g.BoardRecordID && slices.Contains(b.Answers, g.AnswerRecordID)
		})
		if !listed || !haveBoard || board.ContentHash != g.BoardHash || !haveAnswer || answer.ContentHash != g.AnswerHash {
			k.r.fail("task version %d names answer %s on decision board %s version %d as the decision that widened its scope, and the bundle does not list that board with that answer or does not hold them with the content hashes the task names", c.Checked.Version, g.AnswerRecordID, g.BoardRecordID, g.BoardVersion)
			ok = false
		}
	}
	seen := map[string]bool{}
	requirements, answers := map[string]bool{}, map[string]bool{}
	for len(queue) > 0 {
		at := queue[0]
		queue = queue[1:]
		key := fmt.Sprintf("%s/%d", at.id, at.version)
		if seen[key] {
			continue
		}
		seen[key] = true
		rec, have := k.record(at.id, at.version)
		if !have {
			continue // already reported by whoever named it
		}
		list, recorded, err := Sources([]byte(rec.Canonical))
		if err != nil || at.depth >= maxSourceDepth || len(seen) > maxSourceVersions {
			k.r.fail("record %s version %d: its list of sources cannot be read or is too deep to follow", at.id, at.version)
			ok = false
			continue
		}
		if !recorded {
			// Not "it has none": nobody recorded what it came from.
			k.r.not("record %s version %d has no list of sources (it was written before sources were recorded), so what stands behind it, a decision included, is not known", at.id, at.version)
			unknown = true
		}
		for _, s := range list {
			target, have := k.record(s.ID, s.Version)
			if have && target.ContentHash != s.ContentHash {
				k.r.fail("record %s version %d names %s %s version %d with content hash %s as its source, and the bundle holds that version with another content hash", at.id, at.version, s.Kind, s.ID, s.Version, s.ContentHash)
				ok = false
				continue
			}
			if !have {
				k.r.fail("record %s version %d names %s %s version %d as its source, and the bundle leaves it out", at.id, at.version, s.Kind, s.ID, s.Version)
				ok = false
				continue
			}
			switch s.Kind {
			case "prd-requirement":
				requirements[s.ID+"/"+s.Role] = true
			case "decision-answer":
				answers[s.ID] = true
				answered = true
			}
			if m := meaning(s); m != "" {
				if _, signed := k.signed(s.ID, s.Version, m); !signed {
					k.r.not("%s %s version %d, a source of record %s version %d, has no verified %q signature in the bundle", s.Kind, s.ID, s.Version, at.id, at.version, m)
				}
			}
			queue = append(queue, ref{s.ID, s.Version, at.depth + 1})
		}
	}
	if !ok {
		return
	}
	says := DecisionsNone
	switch {
	case answered:
		says = DecisionsRecorded
	case len(c.Boards) > 0:
		says = DecisionsUnanswered
	}
	if c.Decisions != says {
		k.r.fail("the bundle says %q about decisions behind this change, but its records say %q", c.Decisions, says)
		return
	}
	if behind := len(seen) - 1; behind > 0 {
		k.r.proved("%d records stand behind this change (%d requirements, %d decision answers named as sources): each is in the bundle with the content hash its user names", behind, len(requirements), len(answers))
	}
	// With a record whose sources nobody recorded, "none recorded" is all that can be said, and the line above says it.
	if says == DecisionsNone && !unknown {
		k.r.proved("%s: no record behind the checked task version names a decision, and the bundle lists no decision board for the task", DecisionsNone)
	}
}

// latest is the newest version of a record in the bundle.
func (k *changeCheck) latest(id string) (Record, bool) {
	var best Record
	for _, rec := range k.records {
		if rec.RecordID == id && rec.Version > best.Version {
			best = rec
		}
	}
	return best, best.Version > 0
}
