package auditexport

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"slices"
)

const (
	SignedFormat     = "forelead-signed-audit-export-v1"
	exportSignDomain = "forelead.audit-export/v1\x00"
)

func parseSigned(raw []byte) (ChangeEnvelope, []byte, error) {
	var env ChangeEnvelope
	if err := strictJSON(raw, &env); err != nil {
		return env, nil, fmt.Errorf("the file is not a valid signed audit export: %s", Clip(err.Error()))
	}
	return env, []byte(env.Payload), nil
}

func readExport(raw []byte) (Bundle, *ChangeEnvelope, error) {
	if formatOf(raw) != SignedFormat {
		b, err := parse(raw)
		return b, nil, err
	}
	env, text, err := parseSigned(raw)
	if err != nil {
		return Bundle{}, nil, err
	}
	b, err := parse(text)
	if err != nil {
		return Bundle{}, nil, fmt.Errorf("the signed content of the export cannot be read: %w", err)
	}
	return b, &env, nil
}

func checkSeal(r *Report, name phrase, env *ChangeEnvelope, o Options, othersSigned bool) {
	what := phrase("this export")
	if name != "" {
		what = name
	}
	if env == nil && othersSigned {
		r.fail("signed by this instance: no: %s has no instance signature while other parts are signed; ask the instance for this part again", what)
		return
	}
	if env == nil {
		r.unchecked("signed by this instance: no: %s is not in a signed envelope, so it has no instance signature: it was made before exports were signed, or taken out of its envelope since, and nothing in it shows that it came from the instance unchanged; the chain heads you kept outside the instance and the passkey proofs are what make a rewritten file fail", what)
		return
	}
	s := env.InstanceSignature
	_, err := hex.DecodeString(s.PublicKey)
	switch {
	case s == InstanceSignature{}:
		r.fail("signed by this instance: no: %s has no instance signature", what)
	case s.Algorithm != "ed25519" || err != nil || len(s.PublicKey) != 2*ed25519.PublicKeySize || len(s.Signature) != 2*ed25519.SignatureSize:
		r.fail("signed by this instance: no: the instance signature on %s is malformed, or its algorithm %q is not one this checker knows", what, Clip(s.Algorithm))
	case !instanceSigned(*env):
		r.fail("signed by this instance: no: %s is not what the instance key signed: it was changed after signing, or its signature was", what)
	case o.Signers == nil:
		r.unanchored("signed by this instance: not anchored: the signature on %s matches the key in the file, and a forged file can carry its own key; give -signers with a list that names the instance key (%s or %s)", what, SignersFormatV2, SignersFormatV3)
	case len(o.InstanceKeys) == 0:
		r.fail("signed by this instance: no: the signer list names no instance keys, so it cannot show which instance signed %s; use a %s or %s list that names the instance key", what, SignersFormatV2, SignersFormatV3)
	default:
		i := slices.IndexFunc(o.InstanceKeys, func(k InstanceKey) bool { return k.PublicKey == s.PublicKey })
		switch {
		case i < 0:
			r.fail("signed by this instance: no: %s is signed with instance key %s, which is not in the signer list", what, s.PublicKey)
		case o.InstanceKeys[i].Origin != o.Origin:
			r.fail("signed by this instance: no: the signer list gives instance key %s, which signed %s, for the instance at %s, and you are checking for %s", s.PublicKey, what, o.InstanceKeys[i].Origin, o.Origin)
		default:
			r.proved("signed by this instance: yes: %s is exactly what instance key %s signed (signer list, role: %s at %s)", what, s.PublicKey, InstanceRole, o.Origin)
		}
	}
}

func operatorLine(r *Report) {
	r.unchecked("the operator's honesty: the instance signature proves the export came from the holder of the instance key and was not changed since; it proves nothing against a dishonest operator of that instance, who could have rewritten the trail before signing: the chain heads you kept outside the instance and the passkey proofs are what cover that")
}
