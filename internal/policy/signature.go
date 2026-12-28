// Copyright The gittuf Authors
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"

	"github.com/gittuf/gittuf/internal/common/set"
	"github.com/gittuf/gittuf/internal/signerverifier/common"
	"github.com/gittuf/gittuf/internal/signerverifier/dsse"
	"github.com/gittuf/gittuf/internal/signerverifier/gitobject"
	"github.com/gittuf/gittuf/internal/signerverifier/gpg"
	"github.com/gittuf/gittuf/internal/signerverifier/sigstore"
	sigstoreverifieropts "github.com/gittuf/gittuf/internal/signerverifier/sigstore/options/verifier"
	"github.com/gittuf/gittuf/internal/signerverifier/ssh"
	sslibdsse "github.com/gittuf/gittuf/internal/third_party/go-securesystemslib/dsse"
	"github.com/gittuf/gittuf/internal/tuf"
	"github.com/gittuf/gittuf/pkg/githash"
	"github.com/gittuf/gittuf/pkg/gitstore"
	"github.com/secure-systems-lab/go-securesystemslib/signerverifier"
)

type SignatureVerifier struct {
	repository         gitstore.Storer
	name               string
	principals         []tuf.Principal
	threshold          int
	verifyExhaustively bool // verifyExhaustively checks all possible signatures and returns all matched principals, even if threshold is already met
}

func (v *SignatureVerifier) Name() string {
	return v.name
}

func (v *SignatureVerifier) Threshold() int {
	return v.threshold
}

func (v *SignatureVerifier) TrustedPrincipalIDs() *set.Set[string] {
	principalIDs := set.NewSet[string]()
	for _, principal := range v.principals {
		principalIDs.Add(principal.ID())
	}

	return principalIDs
}

// valid reports whether v can be met at all. A rule whose principals are all
// undefined leaves v with none.
func (v *SignatureVerifier) valid() bool {
	return v.threshold >= 1 && len(v.principals) >= 1
}

// metBy returns the principals in used that v trusts, and whether they meet v's
// threshold.
func (v *SignatureVerifier) metBy(used *set.Set[string]) (*set.Set[string], bool) {
	trusted := v.TrustedPrincipalIDs().Intersection(used)
	return trusted, trusted.Len() >= v.threshold
}

// countable returns the principals in principalIDs that v trusts and that
// could sign. A principal with no keys never verifies, so it is left out.
//
// So is any principal that shares a key with another principal v trusts, even
// one outside principalIDs. Verify credits a signature to the first trusted
// principal holding the key, so a signature made with a shared key may count
// for someone else. Verify skips only the shared key and still tries the
// principal's other keys. countable has no signatures to tell which key a
// principal would sign with, so it excludes the principal outright. This can
// undercount but never overcounts, provided every key is usable. Key material
// is not checked, so a principal holding only unusable keys is still counted.
func (v *SignatureVerifier) countable(principalIDs *set.Set[string]) *set.Set[string] {
	keyHolders := map[string]int{}
	for _, principal := range v.principals {
		for _, key := range principal.Keys() {
			keyHolders[key.KeyID]++
		}
	}

	counted := set.NewSet[string]()
	for _, principal := range v.principals {
		if !principalIDs.Has(principal.ID()) {
			continue
		}

		keys := principal.Keys()
		if len(keys) == 0 {
			continue
		}
		if slices.ContainsFunc(keys, func(key *signerverifier.SSLibKey) bool { return keyHolders[key.KeyID] > 1 }) {
			continue
		}

		counted.Add(principal.ID())
	}

	return counted
}

// Verify is used to check for a threshold of signatures using the verifier. The
// threshold of signatures may be met using a combination of at most one Git
// signature and signatures embedded in a DSSE envelope. Verify does not inspect
// the envelope's payload, but instead only verifies the signatures. The caller
// must ensure the validity of the envelope's contents.
func (v *SignatureVerifier) Verify(ctx context.Context, gitObjectID githash.Hash, env *sslibdsse.Envelope) (*set.Set[string], error) {
	if !v.valid() {
		return nil, ErrInvalidVerifier
	}

	// usedPrincipalIDs is ultimately returned to track the set of principals
	// who have been authenticated
	usedPrincipalIDs := set.NewSet[string]()

	// usedKeyIDs is tracked to ensure a key isn't duplicated between two
	// principals, allowing two principals to meet a threshold using the same
	// key
	usedKeyIDs := set.NewSet[string]()

	// gitObjectVerified is set to true if the gitObjectID's signature is
	// verified
	gitObjectVerified := false

	// First, verify the gitObject's signature if one is presented
	if !gitObjectID.IsZero() {
		slog.Debug("Verifying signature of Git object", "objectID", gitObjectID.String())

		payload, gitSignature, err := v.repository.GetObjectSignature(gitObjectID)
		if err != nil {
			return nil, err
		}

		verifyOpts := []gitobject.Option{}
		rekorURL, ok, err := v.repository.LookupConfig(gitstore.ConfigGitsignRekor)
		if err != nil {
			return nil, err
		}
		if ok {
			slog.Debug("Using configured Rekor server", "rekorURL", rekorURL)
			verifyOpts = append(verifyOpts, gitobject.WithRekorURL(rekorURL))
		}

		for _, principal := range v.principals {
			// there are multiple keys we must try
			keys := principal.Keys()

			for _, key := range keys {
				err := gitobject.Verify(ctx, key, payload, gitSignature, verifyOpts...)
				if err == nil {
					// Signature verification succeeded
					slog.Debug("Public key belonging to principal successfully used to verify signature of Git object, counting towards threshold...", "keyID", key.KeyID, "principalID", principal.ID(), "objectID", gitObjectID.String())
					usedPrincipalIDs.Add(principal.ID())
					usedKeyIDs.Add(key.KeyID)
					gitObjectVerified = true

					// No need to try the other keys for this principal, break
					break
				}
				if errors.Is(err, gitobject.ErrUnknownSigningMethod) {
					// TODO: this should be removed once we have unified signing
					// methods across metadata and git signatures
					continue
				}
				if !errors.Is(err, gitobject.ErrIncorrectVerificationKey) {
					return nil, err
				}
			}

			if gitObjectVerified {
				// No need to try other principals, break
				break
			}
		}
	}

	// If we don't have to verify exhaustively and threshold is 1 and the Git
	// signature is verified, we can return
	if !v.verifyExhaustively && v.threshold == 1 && gitObjectVerified {
		return usedPrincipalIDs, nil
	}

	slog.Debug("Proceeding with verification of attestations...")

	if env != nil {
		// Second, verify signatures on the envelope

		// We have to verify the envelope independently for each principal
		// trusted in the verifier as a principal may have multiple keys
		// associated with them.
		for _, principal := range v.principals {
			if usedPrincipalIDs.Has(principal.ID()) {
				// Do not verify using this principal as they were verified for
				// the Git signature
				slog.Debug("Principal has already been counted towards the threshold, skipping", "principalID", principal.ID())
				continue
			}

			principalVerifiers := []sslibdsse.Verifier{}

			keys := principal.Keys()
			for _, key := range keys {
				if usedKeyIDs.Has(key.KeyID) {
					// this key has been encountered before, possibly because
					// another Principal included this key
					slog.Debug("Key with ID has already been used to verify a signature, skipping", "keyID", key.KeyID)
					continue
				}

				var (
					dsseVerifier sslibdsse.Verifier
					err          error
				)
				switch key.KeyType {
				case ssh.KeyType:
					slog.Debug("Found SSH key", "keyID", key.KeyID)
					dsseVerifier, err = ssh.NewVerifierFromKey(key)
					if err != nil {
						return nil, err
					}
				case gpg.KeyType:
					slog.Debug("Found GPG key", "keyID", key.KeyID)
					dsseVerifier, err = gpg.NewVerifierFromKey(key)
					if err != nil {
						return nil, err
					}
				case sigstore.KeyType:
					slog.Debug("Found Sigstore key", "keyID", key.KeyID)
					opts := []sigstoreverifieropts.Option{}
					rekorURL, ok, err := v.repository.LookupConfig(gitstore.ConfigGitsignRekor)
					if err != nil {
						return nil, err
					}
					if ok {
						slog.Debug("Using configured Rekor server", "rekorURL", rekorURL)
						opts = append(opts, sigstoreverifieropts.WithRekorURL(rekorURL))
					}

					dsseVerifier = sigstore.NewVerifierFromIdentityAndIssuer(key.KeyVal.Identity, key.KeyVal.Issuer, opts...)
				default:
					return nil, common.ErrUnknownKeyType
				}

				principalVerifiers = append(principalVerifiers, dsseVerifier)
			}

			// We have the principal's verifiers: use that to verify the envelope
			if len(principalVerifiers) == 0 {
				// TODO: remove this when we have signing method unification
				// across git and dsse
				continue
			}

			// We set threshold to 1 as we only need one of the keys for this
			// principal to be matched. If more than one key is matched and
			// returned in acceptedKeys, we count this only once towards the
			// principal and therefore the verifier's threshold. However, for
			// safety, we count both keys. If two principals share keys, this
			// can lead to a problem meeting thresholds. Arguably, they
			// shouldn't be sharing keys, so this seems reasonable.
			acceptedKeys, err := dsse.VerifyEnvelope(ctx, env, principalVerifiers, 1)
			if err != nil && !strings.Contains(err.Error(), "accepted signatures do not match threshold") {
				return nil, err
			}

			for _, key := range acceptedKeys {
				// Mark all accepted keys as used: this doesn't count towards
				// the threshold directly, but if another principal has the same
				// key, they may not be counted towards the threshold
				slog.Debug("Public key belonging to principal successfully used to verify signature of attestation, counting towards threshold", "keyID", key.KeyID, "principalID", principal.ID())
				usedKeyIDs.Add(key.KeyID)
				usedPrincipalIDs.Add(principal.ID())
			}
		}
	}

	if v.verifyExhaustively || usedPrincipalIDs.Len() >= v.Threshold() {
		// TODO: double check that this is okay!
		return usedPrincipalIDs, nil
	}

	// Return usedPrincipalIDs so the consumer can decide what to do with the
	// principals that were used
	return usedPrincipalIDs, ErrVerifierConditionsUnmet
}
