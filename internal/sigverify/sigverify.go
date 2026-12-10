// Package sigverify re-verifies a record signature's WebAuthn assertion from
// exported data alone.
package sigverify

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/go-webauthn/webauthn/protocol"
)

// Assertion is the stored passkey ceremony. Binary fields are hex.
type Assertion struct {
	CredentialID    string `json:"credentialId"`
	Assertion       string `json:"assertion"`
	PublicKey       string `json:"publicKey"`
	ChallengeNonce  string `json:"challengeNonce"`
	ChallengeTarget string `json:"challengeTarget"`
}

// Export is one signature plus the assertion behind it, as an export carries it. Binary fields are hex.
type Export struct {
	Signature struct {
		SignatureID string `json:"signatureId"`
		RecordID    string `json:"recordId"`
		Version     int    `json:"version"`
		ContentHash string `json:"contentHash"`
		Meaning     string `json:"meaning"`
	} `json:"signature"`
	Event Assertion `json:"event"`
}

var ErrNotVerifiable = errors.New("not independently verifiable: no WebAuthn assertion was stored with this signature")

// ErrKeyNotPinned means the export's public key is not the pinned one.
var ErrKeyNotPinned = errors.New("the export's public key differs from the pinned enrollment key")

// Verify checks the assertion without asking the database. It returns ErrNotVerifiable
// when the signature predates stored assertions.
func Verify(x Export, rpID, origin, pinned string) error {
	e := x.Event
	if e.Assertion == "" {
		return ErrNotVerifiable
	}
	var assertion, key, nonce, target, credID []byte
	for _, f := range []struct {
		name string
		in   string
		out  *[]byte
	}{{"assertion", e.Assertion, &assertion}, {"publicKey", e.PublicKey, &key}, {"challengeNonce", e.ChallengeNonce, &nonce}, {"challengeTarget", e.ChallengeTarget, &target}, {"credentialId", e.CredentialID, &credID}} {
		b, err := hex.DecodeString(f.in)
		if err != nil || len(b) == 0 {
			return fmt.Errorf("export field %s is missing or not hex", f.name)
		}
		*f.out = b
	}
	if pinned != "" && pinned != e.PublicKey {
		return ErrKeyNotPinned
	}
	mac := hmac.New(sha256.New, nonce)
	mac.Write(target)
	challenge := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	parsed, err := protocol.ParseCredentialRequestResponseBytes(assertion)
	if err != nil {
		return fmt.Errorf("assertion does not parse: %w", err)
	}
	if !bytes.Equal(parsed.RawID, credID) {
		return errors.New("assertion credential differs from the recorded credential")
	}
	if err := parsed.Verify(challenge, rpID, "", []string{origin}, nil, nil, protocol.TopOriginExplicitVerificationMode, false, true, true, key, protocol.SignaturePolicy{}); err != nil {
		return fmt.Errorf("assertion: %w", err)
	}
	var t struct {
		Meaning string `json:"meaning"`
		Records []struct {
			RecordID    string `json:"recordId"`
			Version     int    `json:"version"`
			ContentHash string `json:"contentHash"`
		} `json:"records"`
	}
	if err := json.Unmarshal(target, &t); err != nil {
		return fmt.Errorf("challenge target is not valid JSON: %w", err)
	}
	s := x.Signature
	if t.Meaning != s.Meaning {
		return errors.New("the signed meaning differs from the signature's meaning")
	}
	for _, r := range t.Records {
		if r.RecordID == s.RecordID && r.Version == s.Version && r.ContentHash == s.ContentHash {
			return nil
		}
	}
	return errors.New("the signed challenge does not name this record version and content hash")
}
