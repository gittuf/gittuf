// Copyright The gittuf Authors
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"errors"
	"fmt"
	"testing"

	"github.com/gittuf/gittuf/internal/common"
	"github.com/gittuf/gittuf/internal/common/set"
	"github.com/gittuf/gittuf/internal/gitstoretest"
	svcommon "github.com/gittuf/gittuf/internal/signerverifier/common"
	"github.com/gittuf/gittuf/internal/signerverifier/dsse"
	"github.com/gittuf/gittuf/internal/signerverifier/gpg"
	"github.com/gittuf/gittuf/internal/signerverifier/sigstore"
	"github.com/gittuf/gittuf/internal/signerverifier/ssh"
	sslibdsse "github.com/gittuf/gittuf/internal/third_party/go-securesystemslib/dsse"
	"github.com/gittuf/gittuf/internal/tuf"
	tufv01 "github.com/gittuf/gittuf/internal/tuf/v01"
	tufv02 "github.com/gittuf/gittuf/internal/tuf/v02"
	"github.com/gittuf/gittuf/pkg/githash"
	"github.com/gittuf/gittuf/pkg/gitinterface"
	"github.com/gittuf/gittuf/pkg/gitstore"
	"github.com/secure-systems-lab/go-securesystemslib/signerverifier"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSignatureVerifier(t *testing.T) {
	t.Parallel()
	tmpDir := t.TempDir()
	repo := gitinterface.CreateTestGitRepository(t, tmpDir, false)

	gpgKeyR, err := gpg.LoadGPGKeyFromBytes(gpgPubKeyBytes)
	if err != nil {
		t.Fatal(err)
	}
	gpgKey := tufv01.NewKeyFromSSLibKey(gpgKeyR)

	rootSigner := setupSSHKeysForSigning(t, rootKeyBytes, rootPubKeyBytes)
	rootPubKeyR := rootSigner.MetadataKey()
	rootPubKey := tufv01.NewKeyFromSSLibKey(rootPubKeyR)

	targetsSigner := setupSSHKeysForSigning(t, targets1KeyBytes, targets1PubKeyBytes)
	targetsPubKeyR := targetsSigner.MetadataKey()
	targetsPubKey := tufv01.NewKeyFromSSLibKey(targetsPubKeyR)

	commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, "refs/heads/main", 1, gpgKeyBytes)
	commitID := commitIDs[0]
	tagID := common.CreateTestSignedTag(t, repo, "test-tag", commitID, gpgKeyBytes)

	attestation, err := dsse.CreateEnvelope(nil)
	if err != nil {
		t.Fatal(err)
	}
	attestation, err = dsse.SignEnvelope(testCtx, attestation, rootSigner)
	if err != nil {
		t.Fatal(err)
	}

	invalidAttestation, err := dsse.CreateEnvelope(nil)
	if err != nil {
		t.Fatal(err)
	}
	invalidAttestation, err = dsse.SignEnvelope(testCtx, invalidAttestation, targetsSigner)
	if err != nil {
		t.Fatal(err)
	}

	attestationWithTwoSigs, err := dsse.CreateEnvelope(nil)
	if err != nil {
		t.Fatal(err)
	}
	attestationWithTwoSigs, err = dsse.SignEnvelope(testCtx, attestationWithTwoSigs, rootSigner)
	if err != nil {
		t.Fatal(err)
	}
	attestationWithTwoSigs, err = dsse.SignEnvelope(testCtx, attestationWithTwoSigs, targetsSigner)
	if err != nil {
		t.Fatal(err)
	}

	tests := map[string]struct {
		principals  []tuf.Principal
		threshold   int
		gitObjectID githash.Hash
		attestation *sslibdsse.Envelope

		expectedError error
	}{
		"commit, no attestation, valid key, threshold 1": {
			principals:  []tuf.Principal{gpgKey},
			threshold:   1,
			gitObjectID: commitID,
		},
		"commit, no attestation, valid key, threshold 2": {
			principals:    []tuf.Principal{gpgKey},
			threshold:     2,
			gitObjectID:   commitID,
			expectedError: ErrVerifierConditionsUnmet,
		},
		"commit, attestation, valid key, threshold 1": {
			principals:  []tuf.Principal{gpgKey},
			threshold:   1,
			gitObjectID: commitID,
			attestation: attestation,
		},
		"commit, attestation, valid keys, threshold 2": {
			principals:  []tuf.Principal{gpgKey, rootPubKey},
			threshold:   2,
			gitObjectID: commitID,
			attestation: attestation,
		},
		"commit, invalid signed attestation, threshold 2": {
			principals:    []tuf.Principal{gpgKey, rootPubKey},
			threshold:     2,
			gitObjectID:   commitID,
			attestation:   invalidAttestation,
			expectedError: ErrVerifierConditionsUnmet,
		},
		"commit, attestation, valid keys, threshold 3": {
			principals:  []tuf.Principal{gpgKey, rootPubKey, targetsPubKey},
			threshold:   3,
			gitObjectID: commitID,
			attestation: attestationWithTwoSigs,
		},
		"tag, no attestation, valid key, threshold 1": {
			principals:  []tuf.Principal{gpgKey},
			threshold:   1,
			gitObjectID: tagID,
		},
		"tag, no attestation, valid key, threshold 2": {
			principals:    []tuf.Principal{gpgKey},
			threshold:     2,
			gitObjectID:   tagID,
			expectedError: ErrVerifierConditionsUnmet,
		},
		"tag, attestation, valid key, threshold 1": {
			principals:  []tuf.Principal{gpgKey},
			threshold:   1,
			gitObjectID: tagID,
			attestation: attestation,
		},
		"tag, attestation, valid keys, threshold 2": {
			principals:  []tuf.Principal{gpgKey, rootPubKey},
			threshold:   2,
			gitObjectID: tagID,
			attestation: attestation,
		},
		"tag, invalid signed attestation, threshold 2": {
			principals:    []tuf.Principal{gpgKey, rootPubKey},
			threshold:     2,
			gitObjectID:   tagID,
			attestation:   invalidAttestation,
			expectedError: ErrVerifierConditionsUnmet,
		},
		"tag, attestation, valid keys, threshold 3": {
			principals:  []tuf.Principal{gpgKey, rootPubKey, targetsPubKey},
			threshold:   3,
			gitObjectID: tagID,
			attestation: attestationWithTwoSigs,
		},
	}

	for name, test := range tests {
		verifier := &SignatureVerifier{
			repository: repo,
			name:       "test-verifier",
			principals: test.principals,
			threshold:  test.threshold,
		}

		_, err := verifier.Verify(testCtx, test.gitObjectID, test.attestation)
		if test.expectedError == nil {
			assert.NoError(t, err, fmt.Sprintf("unexpected error in test '%s'", name))
		} else {
			assert.ErrorIs(t, err, test.expectedError, fmt.Sprintf("incorrect error received in test '%s'", name))
		}
	}
}

func TestSignatureVerifierPQC(t *testing.T) {
	t.Parallel()
	common.CheckPQCSupport(t)

	tmpDir := t.TempDir()
	repo := gitinterface.CreateTestGitRepository(t, tmpDir, false)

	gpgKeyR, err := gpg.LoadGPGKeyFromBytes(gpgPubKeyBytes)
	if err != nil {
		t.Fatal(err)
	}
	gpgKey := tufv01.NewKeyFromSSLibKey(gpgKeyR)

	rootPQCSigner := setupSSHKeysForSigning(t, rootPQCKeyBytes, rootPQCPubKeyBytes)
	rootPQCPubKey := tufv01.NewKeyFromSSLibKey(ssh.NewKeyFromBytes(t, rootPQCPubKeyBytes))

	targetsSigner := setupSSHKeysForSigning(t, targets1KeyBytes, targets1PubKeyBytes)
	targetsPubKeyR := targetsSigner.MetadataKey()
	targetsPubKey := tufv01.NewKeyFromSSLibKey(targetsPubKeyR)

	commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, "refs/heads/main", 1, gpgKeyBytes)
	commitID := commitIDs[0]

	commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, "refs/heads/main", 1, rootPQCKeyBytes)
	pqcCommitID := commitIDs[0]

	pqcAttestation, err := dsse.CreateEnvelope(nil)
	if err != nil {
		t.Fatal(err)
	}
	pqcAttestation, err = dsse.SignEnvelope(testCtx, pqcAttestation, rootPQCSigner)
	if err != nil {
		t.Fatal(err)
	}

	tests := map[string]struct {
		principals  []tuf.Principal
		threshold   int
		gitObjectID githash.Hash
		attestation *sslibdsse.Envelope

		expectedError error
	}{
		"PQC, commit, no attestation, valid key, threshold 1": {
			principals:  []tuf.Principal{rootPQCPubKey},
			threshold:   1,
			gitObjectID: pqcCommitID,
		},
		"PQC, commit, no attestation, valid key, threshold 2": {
			principals:    []tuf.Principal{rootPQCPubKey, gpgKey},
			threshold:     2,
			gitObjectID:   pqcCommitID,
			expectedError: ErrVerifierConditionsUnmet,
		},
		"PQC, commit, attestation, valid key, threshold 1": {
			principals:  []tuf.Principal{rootPQCPubKey},
			threshold:   1,
			gitObjectID: pqcCommitID,
			attestation: pqcAttestation,
		},
		"PQC, commit, attestation, valid keys, threshold 2": {
			principals:  []tuf.Principal{rootPQCPubKey, gpgKey},
			threshold:   2,
			gitObjectID: commitID,
			attestation: pqcAttestation,
		},
		"PQC, commit, attestation, valid keys, threshold 3": {
			principals:    []tuf.Principal{rootPQCPubKey, gpgKey, targetsPubKey},
			threshold:     3,
			gitObjectID:   commitID,
			attestation:   pqcAttestation,
			expectedError: ErrVerifierConditionsUnmet,
		},
	}

	for name, test := range tests {
		verifier := &SignatureVerifier{
			repository: repo,
			name:       "test-verifier",
			principals: test.principals,
			threshold:  test.threshold,
		}

		_, err := verifier.Verify(testCtx, test.gitObjectID, test.attestation)
		if test.expectedError == nil {
			assert.NoError(t, err, fmt.Sprintf("unexpected error in test '%s'", name))
		} else {
			assert.ErrorIs(t, err, test.expectedError, fmt.Sprintf("incorrect error received in test '%s'", name))
		}
	}
}

func TestSignatureVerifierSkipsGitVerificationForZeroAndNilIDs(t *testing.T) {
	t.Parallel()
	tmpDir := t.TempDir()
	repo := gitinterface.CreateTestGitRepository(t, tmpDir, false)

	rootSigner := setupSSHKeysForSigning(t, rootKeyBytes, rootPubKeyBytes)
	rootPubKey := tufv01.NewKeyFromSSLibKey(rootSigner.MetadataKey())

	// Build a DSSE envelope signed by rootSigner with threshold 1.
	env, err := dsse.CreateEnvelope(nil)
	if err != nil {
		t.Fatal(err)
	}
	env, err = dsse.SignEnvelope(testCtx, env, rootSigner)
	if err != nil {
		t.Fatal(err)
	}

	verifier := &SignatureVerifier{
		repository: repo,
		name:       "test-verifier",
		principals: []tuf.Principal{rootPubKey},
		threshold:  1,
	}

	t.Run("nil object ID skips git verification", func(t *testing.T) {
		t.Parallel()
		_, err := verifier.Verify(testCtx, nil, env)
		assert.Nil(t, err)
	})

	t.Run("zero object ID skips git verification", func(t *testing.T) {
		t.Parallel()
		_, err := verifier.Verify(testCtx, gitinterface.ZeroHash, env)
		assert.Nil(t, err)
	})
}

func TestSignatureVerifierInvalidVerifier(t *testing.T) {
	t.Parallel()
	tmpDir := t.TempDir()
	repo := gitinterface.CreateTestGitRepository(t, tmpDir, false)

	gpgKeyR, err := gpg.LoadGPGKeyFromBytes(gpgPubKeyBytes)
	require.Nil(t, err)
	gpgKey := tufv01.NewKeyFromSSLibKey(gpgKeyR)

	t.Run("zero threshold", func(t *testing.T) {
		t.Parallel()
		verifier := &SignatureVerifier{
			repository: repo,
			name:       "test-verifier",
			principals: []tuf.Principal{gpgKey},
			threshold:  0,
		}

		_, err := verifier.Verify(testCtx, nil, nil)
		assert.ErrorIs(t, err, ErrInvalidVerifier)
	})

	t.Run("no principals", func(t *testing.T) {
		t.Parallel()
		verifier := &SignatureVerifier{
			repository: repo,
			name:       "test-verifier",
			threshold:  1,
		}

		_, err := verifier.Verify(testCtx, nil, nil)
		assert.ErrorIs(t, err, ErrInvalidVerifier)
	})
}

func TestSignatureVerifierGitObjectStorerErrors(t *testing.T) {
	t.Parallel()
	tmpDir := t.TempDir()
	repo := gitinterface.CreateTestGitRepository(t, tmpDir, false)

	gpgKeyR, err := gpg.LoadGPGKeyFromBytes(gpgPubKeyBytes)
	require.Nil(t, err)
	gpgKey := tufv01.NewKeyFromSSLibKey(gpgKeyR)

	commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, "refs/heads/main", 1, gpgKeyBytes)
	commitID := commitIDs[0]

	t.Run("get object signature error", func(t *testing.T) {
		t.Parallel()
		injected := errors.New("get object signature failure")
		verifier := &SignatureVerifier{
			repository: &gitstoretest.FakeStorer{Storer: repo, GetObjectSignatureErr: injected},
			name:       "test-verifier",
			principals: []tuf.Principal{gpgKey},
			threshold:  1,
		}

		_, err := verifier.Verify(testCtx, commitID, nil)
		assert.ErrorIs(t, err, injected)
	})

	t.Run("git config error", func(t *testing.T) {
		t.Parallel()
		injected := errors.New("git config failure")
		verifier := &SignatureVerifier{
			repository: &gitstoretest.FakeStorer{Storer: repo, LookupConfigErr: injected},
			name:       "test-verifier",
			principals: []tuf.Principal{gpgKey},
			threshold:  1,
		}

		_, err := verifier.Verify(testCtx, commitID, nil)
		assert.ErrorIs(t, err, injected)
	})

	t.Run("rekor URL in git config", func(t *testing.T) {
		t.Parallel()
		verifier := &SignatureVerifier{
			repository: &gitstoretest.FakeStorer{Storer: repo, Config: map[gitstore.ConfigKey]string{gitstore.ConfigGitsignRekor: "https://rekor.example.com"}},
			name:       "test-verifier",
			principals: []tuf.Principal{gpgKey},
			threshold:  1,
		}

		usedPrincipalIDs, err := verifier.Verify(testCtx, commitID, nil)
		assert.Nil(t, err)
		assert.True(t, usedPrincipalIDs.Has(gpgKey.ID()))
	})
}

func TestSignatureVerifierUnknownSigningMethod(t *testing.T) {
	t.Parallel()
	tmpDir := t.TempDir()
	repo := gitinterface.CreateTestGitRepository(t, tmpDir, false)

	unknownKey := tufv01.NewKeyFromSSLibKey(&signerverifier.SSLibKey{
		KeyID:   "unknown-key",
		KeyType: "unknown-method",
		Scheme:  "unknown-scheme",
	})

	commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, "refs/heads/main", 1, gpgKeyBytes)
	commitID := commitIDs[0]

	env, err := dsse.CreateEnvelope(nil)
	require.Nil(t, err)

	t.Run("git object signature skipped", func(t *testing.T) {
		t.Parallel()
		verifier := &SignatureVerifier{
			repository: repo,
			name:       "test-verifier",
			principals: []tuf.Principal{unknownKey},
			threshold:  1,
		}

		_, err := verifier.Verify(testCtx, commitID, nil)
		assert.ErrorIs(t, err, ErrVerifierConditionsUnmet)
	})

	t.Run("envelope verification rejects unknown key type", func(t *testing.T) {
		t.Parallel()
		verifier := &SignatureVerifier{
			repository: repo,
			name:       "test-verifier",
			principals: []tuf.Principal{unknownKey},
			threshold:  1,
		}

		_, err := verifier.Verify(testCtx, nil, env)
		assert.ErrorIs(t, err, svcommon.ErrUnknownKeyType)
	})
}

func TestSignatureVerifierSharedKeyAcrossPrincipals(t *testing.T) {
	t.Parallel()
	tmpDir := t.TempDir()
	repo := gitinterface.CreateTestGitRepository(t, tmpDir, false)

	gpgKeyR, err := gpg.LoadGPGKeyFromBytes(gpgPubKeyBytes)
	require.Nil(t, err)
	gpgKey := tufv01.NewKeyFromSSLibKey(gpgKeyR)
	person := &tufv02.Person{
		PersonID:   "jane.doe@example.com",
		PublicKeys: map[string]*tufv02.Key{gpgKey.KeyID: gpgKey},
	}

	commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, "refs/heads/main", 1, gpgKeyBytes)
	commitID := commitIDs[0]

	env, err := dsse.CreateEnvelope(nil)
	require.Nil(t, err)

	verifier := &SignatureVerifier{
		repository: repo,
		name:       "test-verifier",
		principals: []tuf.Principal{gpgKey, person},
		threshold:  2,
	}

	// The person shares the key already counted for the Git signature, so
	// they cannot be counted a second time towards the threshold.
	usedPrincipalIDs, err := verifier.Verify(testCtx, commitID, env)
	assert.ErrorIs(t, err, ErrVerifierConditionsUnmet)
	assert.True(t, usedPrincipalIDs.Has(gpgKey.ID()))
	assert.False(t, usedPrincipalIDs.Has(person.ID()))
}

func TestSignatureVerifierEnvelopeVerifierErrors(t *testing.T) {
	t.Parallel()
	tmpDir := t.TempDir()
	repo := gitinterface.CreateTestGitRepository(t, tmpDir, false)

	env, err := dsse.CreateEnvelope(nil)
	require.Nil(t, err)

	t.Run("malformed ssh key", func(t *testing.T) {
		t.Parallel()
		badSSHKey := tufv01.NewKeyFromSSLibKey(&signerverifier.SSLibKey{
			KeyID:   "bad-ssh-key",
			KeyType: ssh.KeyType,
			Scheme:  "ssh-ed25519",
			KeyVal:  signerverifier.KeyVal{Public: "not a valid ssh key"},
		})
		verifier := &SignatureVerifier{
			repository: repo,
			name:       "test-verifier",
			principals: []tuf.Principal{badSSHKey},
			threshold:  1,
		}

		_, err := verifier.Verify(testCtx, nil, env)
		assert.ErrorContains(t, err, "failed to parse ssh public key material")
	})

	t.Run("malformed gpg key", func(t *testing.T) {
		t.Parallel()
		badGPGKey := tufv01.NewKeyFromSSLibKey(&signerverifier.SSLibKey{
			KeyID:   "bad-gpg-key",
			KeyType: gpg.KeyType,
			Scheme:  gpg.KeyType,
			KeyVal:  signerverifier.KeyVal{Public: "not a valid gpg key"},
		})
		verifier := &SignatureVerifier{
			repository: repo,
			name:       "test-verifier",
			principals: []tuf.Principal{badGPGKey},
			threshold:  1,
		}

		_, err := verifier.Verify(testCtx, nil, env)
		assert.ErrorContains(t, err, "failed to parse gpg key")
	})

	t.Run("sigstore git config error", func(t *testing.T) {
		t.Parallel()
		sigstoreKey := tufv01.NewKeyFromSSLibKey(&signerverifier.SSLibKey{
			KeyID:   "jane.doe@example.com::https://oidc.example.com",
			KeyType: sigstore.KeyType,
			Scheme:  sigstore.KeyScheme,
			KeyVal:  signerverifier.KeyVal{Identity: "jane.doe@example.com", Issuer: "https://oidc.example.com"},
		})
		injected := errors.New("git config failure")
		verifier := &SignatureVerifier{
			repository: &gitstoretest.FakeStorer{Storer: repo, LookupConfigErr: injected},
			name:       "test-verifier",
			principals: []tuf.Principal{sigstoreKey},
			threshold:  1,
		}

		_, err := verifier.Verify(testCtx, nil, env)
		assert.ErrorIs(t, err, injected)
	})

	t.Run("sigstore rekor config with unsigned envelope", func(t *testing.T) {
		t.Parallel()
		sigstoreKey := tufv01.NewKeyFromSSLibKey(&signerverifier.SSLibKey{
			KeyID:   "jane.doe@example.com::https://oidc.example.com",
			KeyType: sigstore.KeyType,
			Scheme:  sigstore.KeyScheme,
			KeyVal:  signerverifier.KeyVal{Identity: "jane.doe@example.com", Issuer: "https://oidc.example.com"},
		})
		verifier := &SignatureVerifier{
			repository: &gitstoretest.FakeStorer{Storer: repo, Config: map[gitstore.ConfigKey]string{gitstore.ConfigGitsignRekor: "https://rekor.example.com"}},
			name:       "test-verifier",
			principals: []tuf.Principal{sigstoreKey},
			threshold:  1,
		}

		// The unsigned envelope makes DSSE verification fail before any
		// network access. The sigstore verifier setup (including the Rekor
		// URL option) still executes.
		_, err := verifier.Verify(testCtx, nil, env)
		assert.ErrorIs(t, err, sslibdsse.ErrNoSignature)
	})
}

func TestSignatureVerifierCountable(t *testing.T) {
	t.Parallel()

	shared := tufv02.NewKeyFromSSLibKey(ssh.NewKeyFromBytes(t, targets1PubKeyBytes))
	other := tufv02.NewKeyFromSSLibKey(ssh.NewKeyFromBytes(t, targets2PubKeyBytes))
	person := func(id string, keys ...*tufv02.Key) *tufv02.Person {
		publicKeys := map[string]*tufv02.Key{}
		for _, key := range keys {
			publicKeys[key.KeyID] = key
		}
		return &tufv02.Person{PersonID: id, PublicKeys: publicKeys}
	}

	verifier := &SignatureVerifier{
		principals: []tuf.Principal{
			person("alice", shared),
			person("bob", shared),
			person("carol", other),
			person("keyless"),
		},
		threshold: 2,
	}

	tests := map[string]struct {
		principalIDs []string
		want         []string
	}{
		"distinct keys":                    {principalIDs: []string{"alice", "carol"}, want: []string{"carol"}},
		"shared key counts for neither":    {principalIDs: []string{"alice", "bob"}, want: []string{}},
		"key shared with absent principal": {principalIDs: []string{"bob"}, want: []string{}},
		"untrusted principal ignored":      {principalIDs: []string{"carol", "dave"}, want: []string{"carol"}},
		"principal without keys":           {principalIDs: []string{"carol", "keyless"}, want: []string{"carol"}},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := verifier.countable(set.NewSetFromItems(test.principalIDs...))
			assert.ElementsMatch(t, test.want, got.Contents())
		})
	}
}
