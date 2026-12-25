// Copyright The gittuf Authors
// SPDX-License-Identifier: Apache-2.0

package gittuf

import (
	"testing"

	"github.com/gittuf/gittuf/internal/common"
	"github.com/gittuf/gittuf/internal/common/set"
	"github.com/gittuf/gittuf/internal/policy"
	policyopts "github.com/gittuf/gittuf/internal/policy/options/policy"
	"github.com/gittuf/gittuf/internal/signerverifier/dsse"
	"github.com/gittuf/gittuf/internal/signerverifier/gpg"
	sslibdsse "github.com/gittuf/gittuf/internal/third_party/go-securesystemslib/dsse"
	"github.com/gittuf/gittuf/internal/tuf"
	tufv01 "github.com/gittuf/gittuf/internal/tuf/v01"
	tufv02 "github.com/gittuf/gittuf/internal/tuf/v02"
	"github.com/gittuf/gittuf/pkg/gitinterface"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestInitializeTargets(t *testing.T) {
	rootSigner := setupSSHKeysForSigning(t, rootKeyBytes, rootPubKeyBytes)
	targetsSigner := setupSSHKeysForSigning(t, targetsKeyBytes, targetsPubKeyBytes)

	targetsKey := tufv01.NewKeyFromSSLibKey(targetsSigner.MetadataKey())

	t.Run("successful initialization", func(t *testing.T) {
		// The helper also runs InitializeTargets for this test
		r := createTestRepositoryWithRoot(t, "")

		if err := r.AddTopLevelTargetsKey(testCtx, rootSigner, targetsKey, false); err != nil {
			t.Fatal(err)
		}

		if err := r.InitializeTargets(testCtx, targetsSigner, policy.TargetsRoleName, false); err != nil {
			t.Fatal(err)
		}

		err := r.StagePolicy(testCtx, "", true, false)
		require.NoError(t, err)

		state, err := policy.LoadCurrentState(testCtx, r.r, policy.PolicyStagingRef)
		if err != nil {
			t.Fatal(err)
		}

		targetsMetadata, err := state.GetTargetsMetadata(policy.TargetsRoleName, false)
		assert.NoError(t, err)
		assert.Contains(t, targetsMetadata.GetRules(), tufv02.AllowRule())
	})

	t.Run("invalid policy names", func(t *testing.T) {
		r := createTestRepositoryWithRoot(t, "")

		if err := r.AddTopLevelTargetsKey(testCtx, rootSigner, targetsKey, false); err != nil {
			t.Fatal(err)
		}

		tests := map[string]struct {
			policyName  string
			expectedErr error
		}{
			"root":           {policyName: policy.RootRoleName, expectedErr: ErrInvalidPolicyName},
			"empty":          {policyName: "", expectedErr: ErrEmptyPolicyName},
			"forward slash":  {policyName: "team/backend", expectedErr: ErrInvalidCharacterInPolicyName},
			"path traversal": {policyName: "../targets", expectedErr: ErrInvalidCharacterInPolicyName},
			"backslash":      {policyName: "team\\backend", expectedErr: ErrInvalidCharacterInPolicyName},
			"NUL character":  {policyName: "team\x00backend", expectedErr: ErrInvalidCharacterInPolicyName},
		}

		for name, test := range tests {
			t.Run(name, func(t *testing.T) {
				err := r.InitializeTargets(testCtx, targetsSigner, test.policyName, false)
				assert.ErrorIs(t, err, test.expectedErr)
			})
		}
	})

	t.Run("valid policy names", func(t *testing.T) {
		for _, policyName := range []string{policy.TargetsRoleName, "team-backend", "team.backend_v2"} {
			t.Run(policyName, func(t *testing.T) {
				r := createTestRepositoryWithRoot(t, "")

				if err := r.AddTopLevelTargetsKey(testCtx, rootSigner, targetsKey, false); err != nil {
					t.Fatal(err)
				}

				err := r.InitializeTargets(testCtx, targetsSigner, policyName, false)
				require.NoError(t, err)

				state, err := policy.LoadCurrentState(testCtx, r.r, policy.PolicyStagingRef, policyopts.BypassRSL())
				require.NoError(t, err)
				assert.True(t, state.HasTargetsRole(policyName))
			})
		}
	})

	t.Run("miscellaneous error checking", func(t *testing.T) {
		tempDir := t.TempDir()
		repo := gitinterface.CreateTestGitRepository(t, tempDir, false)
		nr := &Repository{r: newStorer(repo)}

		// Test signCommit
		err := repo.SetGitConfig("user.signingkey", "")
		if err != nil {
			t.Fatal(err)
		}

		err = nr.InitializeTargets(testCtx, targetsSigner, policy.TargetsRoleName, true)
		assert.ErrorIs(t, err, gitinterface.ErrSigningKeyNotSpecified)
	})

	t.Run("pqc", func(t *testing.T) {
		common.CheckPQCSupport(t)

		targetsPQCSigner := setupSSHKeysForSigning(t, rootPQCKeyBytes, rootPQCPubKeyBytes)
		targetsPQCKey := tufv01.NewKeyFromSSLibKey(targetsPQCSigner.MetadataKey())

		t.Run("successful initialization with PQC key", func(t *testing.T) {
			// The helper also runs InitializeTargets for this test
			r := createTestRepositoryWithRoot(t, "")

			if err := r.AddTopLevelTargetsKey(testCtx, rootSigner, targetsPQCKey, false); err != nil {
				t.Fatal(err)
			}

			if err := r.InitializeTargets(testCtx, targetsPQCSigner, policy.TargetsRoleName, false); err != nil {
				t.Fatal(err)
			}

			err := r.StagePolicy(testCtx, "", true, false)
			require.NoError(t, err)

			state, err := policy.LoadCurrentState(testCtx, r.r, policy.PolicyStagingRef)
			if err != nil {
				t.Fatal(err)
			}

			rootMetadata, err := state.GetRootMetadata(false)
			require.NoError(t, err)

			assert.True(t, getPrimaryRuleFilePrincipalIDs(t, rootMetadata).Has(targetsPQCKey.KeyID))
			require.Len(t, state.Metadata.TargetsEnvelope.Signatures, 1)
			assert.Equal(t, targetsPQCKey.KeyID, state.Metadata.TargetsEnvelope.Signatures[0].KeyID)

			_, err = dsse.VerifyEnvelope(testCtx, state.Metadata.TargetsEnvelope, []sslibdsse.Verifier{targetsPQCSigner}, 1)
			assert.NoError(t, err)
			assert.NoError(t, state.Verify(testCtx))

			targetsMetadata, err := state.GetTargetsMetadata(policy.TargetsRoleName, false)
			assert.NoError(t, err)
			assert.Contains(t, targetsMetadata.GetRules(), tufv02.AllowRule())
		})
	})
}

func TestAddDelegation(t *testing.T) {
	targetsSigner := setupSSHKeysForSigning(t, targetsKeyBytes, targetsPubKeyBytes)

	t.Run("valid rule / delegation name", func(t *testing.T) {
		r := createTestRepositoryWithPolicy(t, "")

		targetsPubKey := tufv01.NewKeyFromSSLibKey(targetsSigner.MetadataKey())

		ruleName := "test-rule"
		authorizedKeys := []tuf.Principal{targetsPubKey}
		rulePatterns := []string{"git:branch=main"}

		state, err := policy.LoadCurrentState(testCtx, r.r, policy.PolicyStagingRef)
		if err != nil {
			t.Fatal(err)
		}

		gpgKey, err := gpg.LoadGPGKeyFromBytes(gpgPubKeyBytes)
		if err != nil {
			t.Fatal(err)
		}

		targetsMetadata, err := state.GetTargetsMetadata(policy.TargetsRoleName, false)
		assert.NoError(t, err)
		assert.Equal(t, 1, len(targetsMetadata.GetPrincipals()))
		assert.Equal(t, 2, len(targetsMetadata.GetRules()))
		assert.Contains(t, targetsMetadata.GetRules(), tufv02.AllowRule())

		if err := r.AddPrincipalToTargets(testCtx, targetsSigner, policy.TargetsRoleName, authorizedKeys, false); err != nil {
			t.Fatal(err)
		}

		err = r.AddDelegation(testCtx, targetsSigner, policy.TargetsRoleName, ruleName, []string{targetsPubKey.KeyID}, rulePatterns, 1, false)
		assert.NoError(t, err)

		err = r.StagePolicy(testCtx, "", true, false)
		require.NoError(t, err)

		state, err = policy.LoadCurrentState(testCtx, r.r, policy.PolicyStagingRef)
		if err != nil {
			t.Fatal(err)
		}

		targetsMetadata, err = state.GetTargetsMetadata(policy.TargetsRoleName, false)
		assert.NoError(t, err)
		assert.Contains(t, targetsMetadata.GetPrincipals(), targetsPubKey.ID())
		assert.Contains(t, targetsMetadata.GetPrincipals(), gpgKey.KeyID)
		assert.Equal(t, 2, len(targetsMetadata.GetPrincipals()))
		assert.Equal(t, 3, len(targetsMetadata.GetRules()))
		assert.Contains(t, targetsMetadata.GetRules(), &tufv02.Delegation{
			Name:        ruleName,
			Paths:       rulePatterns,
			Terminating: false,
			Role:        tufv02.Role{PrincipalIDs: set.NewSetFromItems(targetsPubKey.KeyID), Threshold: 1},
		})
		assert.Contains(t, targetsMetadata.GetRules(), tufv02.AllowRule())
	})

	t.Run("invalid rule names and patterns", func(t *testing.T) {
		r := createTestRepositoryWithPolicy(t, "")

		gpgKey, err := gpg.LoadGPGKeyFromBytes(gpgPubKeyBytes)
		require.NoError(t, err)

		policyTip, err := r.r.GetReference(policy.PolicyStagingRef)
		require.NoError(t, err)

		tests := map[string]struct {
			ruleName     string
			rulePatterns []string
			expectedErr  error
		}{
			"root":                  {ruleName: policy.RootRoleName, rulePatterns: []string{"git:refs/heads/main"}, expectedErr: ErrInvalidPolicyName},
			"targets":               {ruleName: policy.TargetsRoleName, rulePatterns: []string{"git:refs/heads/main"}, expectedErr: ErrReservedRuleName},
			"empty name":            {ruleName: "", rulePatterns: []string{"git:refs/heads/main"}, expectedErr: ErrEmptyPolicyName},
			"forward slash":         {ruleName: "team/backend", rulePatterns: []string{"git:refs/heads/main"}, expectedErr: ErrInvalidCharacterInPolicyName},
			"backslash":             {ruleName: "team\\backend", rulePatterns: []string{"git:refs/heads/main"}, expectedErr: ErrInvalidCharacterInPolicyName},
			"NUL character":         {ruleName: "team\x00backend", rulePatterns: []string{"git:refs/heads/main"}, expectedErr: ErrInvalidCharacterInPolicyName},
			"empty pattern":         {ruleName: "test-rule", rulePatterns: []string{""}, expectedErr: ErrEmptyRulePattern},
			"empty pattern in list": {ruleName: "test-rule", rulePatterns: []string{"git:refs/heads/main", ""}, expectedErr: ErrEmptyRulePattern},
		}

		for name, test := range tests {
			t.Run(name, func(t *testing.T) {
				err := r.AddDelegation(testCtx, targetsSigner, policy.TargetsRoleName, test.ruleName, []string{gpgKey.KeyID}, test.rulePatterns, 1, false)
				assert.ErrorIs(t, err, test.expectedErr)

				// Nothing must be written to the policy staging ref
				currentPolicyTip, err := r.r.GetReference(policy.PolicyStagingRef)
				require.NoError(t, err)
				assert.Equal(t, policyTip, currentPolicyTip)
			})
		}
	})

	t.Run("valid rule names", func(t *testing.T) {
		r := createTestRepositoryWithPolicy(t, "")

		gpgKey, err := gpg.LoadGPGKeyFromBytes(gpgPubKeyBytes)
		require.NoError(t, err)

		ruleNames := []string{"targets-main", "team-backend", "team.backend_v2"}
		for _, ruleName := range ruleNames {
			err := r.AddDelegation(testCtx, targetsSigner, policy.TargetsRoleName, ruleName, []string{gpgKey.KeyID}, []string{"git:refs/heads/main"}, 1, false)
			require.NoError(t, err)
		}

		state, err := policy.LoadCurrentState(testCtx, r.r, policy.PolicyStagingRef, policyopts.BypassRSL())
		require.NoError(t, err)
		for _, ruleName := range ruleNames {
			assert.True(t, state.HasRuleName(ruleName))
		}
	})

	t.Run("targets role not initialized", func(t *testing.T) {
		r := createTestRepositoryWithRoot(t, "")

		err := r.AddDelegation(testCtx, targetsSigner, policy.TargetsRoleName, "test-rule", []string{"some-principal"}, []string{"git:refs/heads/main"}, 1, false)
		assert.ErrorIs(t, err, policy.ErrMetadataNotFound)
	})

	t.Run("miscellaneous error checking", func(t *testing.T) {
		tempDir := t.TempDir()
		repo := gitinterface.CreateTestGitRepository(t, tempDir, false)
		nr := &Repository{r: newStorer(repo)}

		// Test signCommit
		err := repo.SetGitConfig("user.signingkey", "")
		if err != nil {
			t.Fatal(err)
		}

		err = nr.AddDelegation(testCtx, targetsSigner, policy.TargetsRoleName, "test-rule", nil, nil, 1, true)
		assert.ErrorIs(t, err, gitinterface.ErrSigningKeyNotSpecified)
	})
}

func TestUpdateDelegation(t *testing.T) {
	r := createTestRepositoryWithPolicy(t, "")

	targetsSigner := setupSSHKeysForSigning(t, targetsKeyBytes, targetsPubKeyBytes)

	gpgKeyR, err := gpg.LoadGPGKeyFromBytes(gpgKeyBytes)
	if err != nil {
		t.Fatal(err)
	}
	gpgKey := tufv01.NewKeyFromSSLibKey(gpgKeyR)
	targetsKey := tufv01.NewKeyFromSSLibKey(targetsSigner.MetadataKey())

	if err := r.AddPrincipalToTargets(testCtx, targetsSigner, policy.TargetsRoleName, []tuf.Principal{gpgKey, targetsKey}, false); err != nil {
		t.Fatal(err)
	}

	err = r.UpdateDelegation(testCtx, targetsSigner, policy.TargetsRoleName, "protect-main", []string{gpgKey.KeyID, targetsKey.KeyID}, []string{"git:refs/heads/main"}, 1, false)
	assert.NoError(t, err)

	err = r.StagePolicy(testCtx, "", true, false)
	require.NoError(t, err)

	state, err := policy.LoadCurrentState(testCtx, r.r, policy.PolicyStagingRef)
	if err != nil {
		t.Fatal(err)
	}

	targetsMetadata, err := state.GetTargetsMetadata(policy.TargetsRoleName, false)
	if err != nil {
		t.Fatal(err)
	}

	assert.Equal(t, 2, len(targetsMetadata.GetRules()))
	assert.Contains(t, targetsMetadata.GetRules(), &tufv02.Delegation{
		Name:        "protect-main",
		Paths:       []string{"git:refs/heads/main"},
		Terminating: false,
		Role:        tufv02.Role{PrincipalIDs: set.NewSetFromItems(gpgKey.KeyID, targetsKey.KeyID), Threshold: 1},
	})

	// Setting the same delegation again should be a no-op
	policyTip, err := r.r.GetReference(policy.PolicyStagingRef)
	require.NoError(t, err)

	err = r.UpdateDelegation(testCtx, targetsSigner, policy.TargetsRoleName, "protect-main", []string{gpgKey.KeyID, targetsKey.KeyID}, []string{"git:refs/heads/main"}, 1, false)
	require.NoError(t, err)

	currentPolicyTip, err := r.r.GetReference(policy.PolicyStagingRef)
	require.NoError(t, err)
	assert.Equal(t, policyTip, currentPolicyTip)

	// Updating the gittuf allow rule should be rejected
	err = r.UpdateDelegation(testCtx, targetsSigner, policy.TargetsRoleName, tuf.AllowRuleName, []string{targetsKey.KeyID}, []string{"*"}, 1, false)
	assert.ErrorIs(t, err, tuf.ErrCannotManipulateRulesWithGittufPrefix)

	t.Run("invalid rule names and patterns", func(t *testing.T) {
		policyTip, err := r.r.GetReference(policy.PolicyStagingRef)
		require.NoError(t, err)

		tests := map[string]struct {
			ruleName     string
			rulePatterns []string
			expectedErr  error
		}{
			"root":                  {ruleName: policy.RootRoleName, rulePatterns: []string{"git:refs/heads/main"}, expectedErr: ErrInvalidPolicyName},
			"targets":               {ruleName: policy.TargetsRoleName, rulePatterns: []string{"git:refs/heads/main"}, expectedErr: ErrReservedRuleName},
			"empty name":            {ruleName: "", rulePatterns: []string{"git:refs/heads/main"}, expectedErr: ErrEmptyPolicyName},
			"forward slash":         {ruleName: "team/backend", rulePatterns: []string{"git:refs/heads/main"}, expectedErr: ErrInvalidCharacterInPolicyName},
			"backslash":             {ruleName: "team\\backend", rulePatterns: []string{"git:refs/heads/main"}, expectedErr: ErrInvalidCharacterInPolicyName},
			"NUL character":         {ruleName: "team\x00backend", rulePatterns: []string{"git:refs/heads/main"}, expectedErr: ErrInvalidCharacterInPolicyName},
			"empty pattern":         {ruleName: "protect-main", rulePatterns: []string{""}, expectedErr: ErrEmptyRulePattern},
			"empty pattern in list": {ruleName: "protect-main", rulePatterns: []string{"git:refs/heads/main", ""}, expectedErr: ErrEmptyRulePattern},
		}

		for name, test := range tests {
			t.Run(name, func(t *testing.T) {
				err := r.UpdateDelegation(testCtx, targetsSigner, policy.TargetsRoleName, test.ruleName, []string{gpgKey.KeyID}, test.rulePatterns, 1, false)
				assert.ErrorIs(t, err, test.expectedErr)

				// Nothing must be written to the policy staging ref
				currentPolicyTip, err := r.r.GetReference(policy.PolicyStagingRef)
				require.NoError(t, err)
				assert.Equal(t, policyTip, currentPolicyTip)
			})
		}
	})

	t.Run("miscellaneous error checking", func(t *testing.T) {
		tempDir := t.TempDir()
		repo := gitinterface.CreateTestGitRepository(t, tempDir, false)
		nr := &Repository{r: newStorer(repo)}

		// Test signCommit
		err := repo.SetGitConfig("user.signingkey", "")
		if err != nil {
			t.Fatal(err)
		}

		err = nr.UpdateDelegation(testCtx, targetsSigner, policy.TargetsRoleName, "protect-main", []string{gpgKey.KeyID, targetsKey.KeyID}, []string{"git:refs/heads/main"}, 1, true)
		assert.ErrorIs(t, err, gitinterface.ErrSigningKeyNotSpecified)
	})
}

func TestReorderDelegations(t *testing.T) {
	targetsSigner := setupSSHKeysForSigning(t, targetsKeyBytes, targetsPubKeyBytes)
	targetsKey := tufv01.NewKeyFromSSLibKey(targetsSigner.MetadataKey())

	r := createTestRepositoryWithPolicy(t, "")

	if err := r.AddPrincipalToTargets(testCtx, targetsSigner, policy.TargetsRoleName, []tuf.Principal{targetsKey}, false); err != nil {
		t.Fatal(err)
	}

	ruleNames := []string{"rule-1", "rule-2", "rule-3"}
	for _, ruleName := range ruleNames {
		err := r.AddDelegation(testCtx, targetsSigner, policy.TargetsRoleName, ruleName, []string{targetsKey.KeyID}, []string{ruleName}, 1, false)
		if err != nil {
			t.Fatal(err)
		}
	}

	// Valid Input
	newOrder := []string{"rule-3", "rule-1", "rule-2", "protect-main"}
	err := r.ReorderDelegations(testCtx, targetsSigner, policy.TargetsRoleName, newOrder, false)
	if err != nil {
		t.Fatal(err)
	}

	err = r.StagePolicy(testCtx, "", true, false)
	require.NoError(t, err)

	state, err := policy.LoadCurrentState(testCtx, r.r, policy.PolicyStagingRef)
	if err != nil {
		t.Fatal(err)
	}
	targetsMetadata, err := state.GetTargetsMetadata(policy.TargetsRoleName, false)
	if err != nil {
		t.Fatal(err)
	}

	finalOrder := []string{}
	for _, role := range targetsMetadata.GetRules() {
		finalOrder = append(finalOrder, role.ID())
	}
	expectedFinalOrder := append([]string{}, newOrder...)
	expectedFinalOrder = append(expectedFinalOrder, tuf.AllowRuleName)
	assert.Equal(t, expectedFinalOrder, finalOrder)

	// Reordering with the same order again should be a no-op
	policyTip, err := r.r.GetReference(policy.PolicyStagingRef)
	require.NoError(t, err)

	err = r.ReorderDelegations(testCtx, targetsSigner, policy.TargetsRoleName, newOrder, false)
	require.NoError(t, err)

	currentPolicyTip, err := r.r.GetReference(policy.PolicyStagingRef)
	require.NoError(t, err)
	assert.Equal(t, policyTip, currentPolicyTip)

	t.Run("miscellaneous error checking", func(t *testing.T) {
		tempDir := t.TempDir()
		repo := gitinterface.CreateTestGitRepository(t, tempDir, false)
		nr := &Repository{r: newStorer(repo)}

		// Test signCommit
		err := repo.SetGitConfig("user.signingkey", "")
		if err != nil {
			t.Fatal(err)
		}

		err = nr.ReorderDelegations(testCtx, targetsSigner, policy.TargetsRoleName, newOrder, true)
		assert.ErrorIs(t, err, gitinterface.ErrSigningKeyNotSpecified)
	})
}

func TestRemoveDelegation(t *testing.T) {
	r := createTestRepositoryWithPolicy(t, "")

	targetsSigner := setupSSHKeysForSigning(t, targetsKeyBytes, targetsPubKeyBytes)
	targetsPubKey := tufv01.NewKeyFromSSLibKey(targetsSigner.MetadataKey())

	ruleName := "test-rule"
	authorizedKeys := []tuf.Principal{targetsPubKey}
	rulePatterns := []string{"git:branch=main"}

	if err := r.AddPrincipalToTargets(testCtx, targetsSigner, policy.TargetsRoleName, authorizedKeys, false); err != nil {
		t.Fatal(err)
	}

	err := r.AddDelegation(testCtx, targetsSigner, policy.TargetsRoleName, ruleName, []string{targetsPubKey.KeyID}, rulePatterns, 1, false)
	assert.NoError(t, err)

	err = r.StagePolicy(testCtx, "", true, false)
	require.NoError(t, err)

	state, err := policy.LoadCurrentState(testCtx, r.r, policy.PolicyStagingRef)
	if err != nil {
		t.Fatal(err)
	}

	targetsMetadata, err := state.GetTargetsMetadata(policy.TargetsRoleName, false)
	assert.NoError(t, err)
	assert.Contains(t, targetsMetadata.GetPrincipals(), targetsPubKey.ID())
	assert.Equal(t, 3, len(targetsMetadata.GetRules()))
	assert.Contains(t, targetsMetadata.GetRules(), &tufv02.Delegation{
		Name:        ruleName,
		Paths:       rulePatterns,
		Terminating: false,
		Role:        tufv02.Role{PrincipalIDs: set.NewSetFromItems(targetsPubKey.KeyID), Threshold: 1},
	})
	assert.Contains(t, targetsMetadata.GetRules(), tufv02.AllowRule())

	err = r.RemoveDelegation(testCtx, targetsSigner, policy.TargetsRoleName, ruleName, false)
	assert.NoError(t, err)

	err = r.StagePolicy(testCtx, "", true, false)
	require.NoError(t, err)

	state, err = policy.LoadCurrentState(testCtx, r.r, policy.PolicyStagingRef)
	if err != nil {
		t.Fatal(err)
	}

	targetsMetadata, err = state.GetTargetsMetadata(policy.TargetsRoleName, false)
	assert.NoError(t, err)
	assert.Contains(t, targetsMetadata.GetPrincipals(), targetsPubKey.ID())
	assert.Equal(t, 2, len(targetsMetadata.GetRules()))
	assert.Contains(t, targetsMetadata.GetRules(), tufv02.AllowRule())

	t.Run("miscellaneous error checking", func(t *testing.T) {
		tempDir := t.TempDir()
		repo := gitinterface.CreateTestGitRepository(t, tempDir, false)
		nr := &Repository{r: newStorer(repo)}

		// Test signCommit
		err := repo.SetGitConfig("user.signingkey", "")
		if err != nil {
			t.Fatal(err)
		}

		err = nr.RemoveDelegation(testCtx, targetsSigner, policy.TargetsRoleName, ruleName, true)
		assert.ErrorIs(t, err, gitinterface.ErrSigningKeyNotSpecified)
	})
}

func TestAddPrincipalToTargets(t *testing.T) {
	r := createTestRepositoryWithPolicy(t, "")

	targetsSigner := setupSSHKeysForSigning(t, targetsKeyBytes, targetsPubKeyBytes)
	targetsPubKey := tufv01.NewKeyFromSSLibKey(targetsSigner.MetadataKey())

	gpgKeyR, err := gpg.LoadGPGKeyFromBytes(gpgPubKeyBytes)
	if err != nil {
		t.Fatal(err)
	}
	gpgKey := tufv01.NewKeyFromSSLibKey(gpgKeyR)

	authorizedKeysBytes := []tuf.Principal{targetsPubKey, gpgKey}

	state, err := policy.LoadCurrentState(testCtx, r.r, policy.PolicyStagingRef)
	if err != nil {
		t.Fatal(err)
	}

	targetsMetadata, err := state.GetTargetsMetadata(policy.TargetsRoleName, false)
	assert.NoError(t, err)
	assert.Contains(t, targetsMetadata.GetPrincipals(), gpgKey.KeyID)
	assert.Equal(t, 1, len(targetsMetadata.GetPrincipals()))

	err = r.AddPrincipalToTargets(testCtx, targetsSigner, policy.TargetsRoleName, authorizedKeysBytes, false)
	assert.NoError(t, err)

	err = r.StagePolicy(testCtx, "", true, false)
	require.NoError(t, err)

	state, err = policy.LoadCurrentState(testCtx, r.r, policy.PolicyStagingRef)
	if err != nil {
		t.Fatal(err)
	}

	targetsMetadata, err = state.GetTargetsMetadata(policy.TargetsRoleName, false)
	assert.NoError(t, err)
	assert.Equal(t, 2, len(targetsMetadata.GetPrincipals()))

	t.Run("miscellaneous error checking", func(t *testing.T) {
		tempDir := t.TempDir()
		repo := gitinterface.CreateTestGitRepository(t, tempDir, false)
		nr := &Repository{r: newStorer(repo)}

		// Test signCommit
		err := repo.SetGitConfig("user.signingkey", "")
		if err != nil {
			t.Fatal(err)
		}

		err = nr.AddPrincipalToTargets(testCtx, targetsSigner, policy.TargetsRoleName, authorizedKeysBytes, true)
		assert.ErrorIs(t, err, gitinterface.ErrSigningKeyNotSpecified)
	})
}

func TestUpdatePrincipalInTargets(t *testing.T) {
	r := createTestRepositoryWithPolicy(t, "")

	targetsSigner := setupSSHKeysForSigning(t, targetsKeyBytes, targetsPubKeyBytes)

	gpgKeyR, err := gpg.LoadGPGKeyFromBytes(gpgPubKeyBytes)
	if err != nil {
		t.Fatal(err)
	}
	gpgKey := tufv01.NewKeyFromSSLibKey(gpgKeyR)

	person := &tufv02.Person{
		PersonID:             "jane.doe",
		PublicKeys:           map[string]*tufv02.Key{gpgKey.KeyID: gpgKey},
		AssociatedIdentities: map[string]string{},
		Custom:               map[string]string{},
	}

	err = r.AddPrincipalToTargets(testCtx, targetsSigner, policy.TargetsRoleName, []tuf.Principal{person}, false)
	require.NoError(t, err)
	err = r.StagePolicy(testCtx, "", true, false)
	require.NoError(t, err)

	state, err := policy.LoadCurrentState(testCtx, r.r, policy.PolicyStagingRef)
	if err != nil {
		t.Fatal(err)
	}
	targetsMetadata, err := state.GetTargetsMetadata(policy.TargetsRoleName, false)
	require.NoError(t, err)

	require.Equal(t, targetsMetadata.GetPrincipals()["jane.doe"], person)
	require.Equal(t, 2, len(targetsMetadata.GetPrincipals()))

	person = &tufv02.Person{
		PersonID:             "jane.doe",
		PublicKeys:           map[string]*tufv02.Key{gpgKey.KeyID: gpgKey},
		AssociatedIdentities: map[string]string{"a": "a"},
		Custom:               map[string]string{},
	}

	err = r.UpdatePrincipalInTargets(testCtx, targetsSigner, policy.TargetsRoleName, person, false)
	assert.NoError(t, err)
	err = r.StagePolicy(testCtx, "", true, false)
	require.NoError(t, err)

	state, err = policy.LoadCurrentState(testCtx, r.r, policy.PolicyStagingRef)
	if err != nil {
		t.Fatal(err)
	}
	targetsMetadata, err = state.GetTargetsMetadata(policy.TargetsRoleName, false)
	require.NoError(t, err)

	assert.Equal(t, targetsMetadata.GetPrincipals()["jane.doe"], person)
	assert.Equal(t, 2, len(targetsMetadata.GetPrincipals()))

	t.Run("miscellaneous error checking", func(t *testing.T) {
		tempDir := t.TempDir()
		repo := gitinterface.CreateTestGitRepository(t, tempDir, false)
		nr := &Repository{r: newStorer(repo)}

		// Test signCommit
		err := repo.SetGitConfig("user.signingkey", "")
		if err != nil {
			t.Fatal(err)
		}

		err = nr.UpdatePrincipalInTargets(testCtx, targetsSigner, policy.TargetsRoleName, person, true)
		assert.ErrorIs(t, err, gitinterface.ErrSigningKeyNotSpecified)
	})
}

func TestRemovePrincipalFromTargets(t *testing.T) {
	r := createTestRepositoryWithPolicy(t, "")

	targetsSigner := setupSSHKeysForSigning(t, targetsKeyBytes, targetsPubKeyBytes)
	targetsPubKey := tufv01.NewKeyFromSSLibKey(targetsSigner.MetadataKey())

	gpgKeyR, err := gpg.LoadGPGKeyFromBytes(gpgPubKeyBytes)
	if err != nil {
		t.Fatal(err)
	}
	gpgKey := tufv01.NewKeyFromSSLibKey(gpgKeyR)

	authorizedKeysBytes := []tuf.Principal{targetsPubKey, gpgKey}

	err = r.AddPrincipalToTargets(testCtx, targetsSigner, policy.TargetsRoleName, authorizedKeysBytes, false)
	assert.NoError(t, err)

	err = r.StagePolicy(testCtx, "", true, false)
	require.NoError(t, err)

	state, err := policy.LoadCurrentState(testCtx, r.r, policy.PolicyStagingRef)
	if err != nil {
		t.Fatal(err)
	}

	targetsMetadata, err := state.GetTargetsMetadata(policy.TargetsRoleName, false)
	assert.NoError(t, err)
	assert.Equal(t, 2, len(targetsMetadata.GetPrincipals()))

	err = r.RemovePrincipalFromTargets(testCtx, targetsSigner, policy.TargetsRoleName, targetsPubKey.ID(), false)
	assert.NoError(t, err)

	err = r.StagePolicy(testCtx, "", true, false)
	require.NoError(t, err)

	state, err = policy.LoadCurrentState(testCtx, r.r, policy.PolicyStagingRef)
	if err != nil {
		t.Fatal(err)
	}

	targetsMetadata, err = state.GetTargetsMetadata(policy.TargetsRoleName, false)
	assert.NoError(t, err)
	assert.Equal(t, 1, len(targetsMetadata.GetPrincipals()))
	assert.Contains(t, targetsMetadata.GetPrincipals(), gpgKey.KeyID)

	t.Run("miscellaneous error checking", func(t *testing.T) {
		tempDir := t.TempDir()
		repo := gitinterface.CreateTestGitRepository(t, tempDir, false)
		nr := &Repository{r: newStorer(repo)}

		// Test signCommit
		err := repo.SetGitConfig("user.signingkey", "")
		if err != nil {
			t.Fatal(err)
		}

		err = nr.RemovePrincipalFromTargets(testCtx, targetsSigner, policy.TargetsRoleName, targetsPubKey.ID(), true)
		assert.ErrorIs(t, err, gitinterface.ErrSigningKeyNotSpecified)
	})
}

func TestSignTargets(t *testing.T) {
	r := createTestRepositoryWithPolicy(t, "")

	// Add root key as a targets key
	rootSigner := setupSSHKeysForSigning(t, rootKeyBytes, rootPubKeyBytes)
	rootPubKey := tufv01.NewKeyFromSSLibKey(rootSigner.MetadataKey())

	if err := r.AddTopLevelTargetsKey(testCtx, rootSigner, rootPubKey, false); err != nil {
		t.Fatal(err)
	}

	// Add signature to targets
	err := r.SignTargets(testCtx, rootSigner, policy.TargetsRoleName, false)
	assert.NoError(t, err)

	err = r.StagePolicy(testCtx, "", true, false)
	require.NoError(t, err)

	state, err := policy.LoadCurrentState(testCtx, r.r, policy.PolicyStagingRef)
	if err != nil {
		t.Fatal(err)
	}

	assert.Equal(t, 2, len(state.Metadata.TargetsEnvelope.Signatures))

	t.Run("miscellaneous error checking", func(t *testing.T) {
		tempDir := t.TempDir()
		repo := gitinterface.CreateTestGitRepository(t, tempDir, false)
		nr := &Repository{r: newStorer(repo)}

		// Test signCommit
		err := repo.SetGitConfig("user.signingkey", "")
		if err != nil {
			t.Fatal(err)
		}

		err = nr.SignTargets(testCtx, rootSigner, policy.TargetsRoleName, true)
		assert.ErrorIs(t, err, gitinterface.ErrSigningKeyNotSpecified)
	})
}

func TestIncrementTargetsVersion(t *testing.T) {
	r := createTestRepositoryWithPolicy(t, "")

	state, err := policy.LoadCurrentState(testCtx, r.r, policy.PolicyRef)
	require.NoError(t, err)

	oldTargetsMetadata, err := state.GetTargetsMetadata(policy.TargetsRoleName, false)
	require.NoError(t, err)

	targetsSigner := setupSSHKeysForSigning(t, targetsKeyBytes, targetsPubKeyBytes)

	err = r.IncrementTargetsVersion(testCtx, targetsSigner, policy.TargetsRoleName, false)
	assert.NoError(t, err)

	err = r.StagePolicy(testCtx, "", true, false)
	require.NoError(t, err)

	state, err = policy.LoadCurrentState(testCtx, r.r, policy.PolicyStagingRef)
	if err != nil {
		t.Fatal(err)
	}

	newTargetsMetadata, err := state.GetTargetsMetadata(policy.TargetsRoleName, false)
	require.NoError(t, err)

	assert.Equal(t, oldTargetsMetadata.GetVersion()+1, newTargetsMetadata.GetVersion())

	// Check that the metadata is the same except for the version number
	newTargetsMetadata.(*tufv02.TargetsMetadata).Version = oldTargetsMetadata.GetVersion()
	assert.Equal(t, oldTargetsMetadata, newTargetsMetadata)

	t.Run("miscellaneous error checking", func(t *testing.T) {
		tempDir := t.TempDir()
		repo := gitinterface.CreateTestGitRepository(t, tempDir, false)
		nr := &Repository{r: newStorer(repo)}

		// Test signCommit
		err := repo.SetGitConfig("user.signingkey", "")
		if err != nil {
			t.Fatal(err)
		}

		err = nr.IncrementTargetsVersion(testCtx, targetsSigner, policy.TargetsRoleName, true)
		assert.ErrorIs(t, err, gitinterface.ErrSigningKeyNotSpecified)
	})
}

func TestFindReusedKeys(t *testing.T) {
	targetsSigner := setupSSHKeysForSigning(t, targetsKeyBytes, targetsPubKeyBytes)
	sshKey := tufv01.NewKeyFromSSLibKey(targetsSigner.MetadataKey())

	gpgKeyR, err := gpg.LoadGPGKeyFromBytes(gpgPubKeyBytes)
	require.NoError(t, err)
	gpgKey := tufv01.NewKeyFromSSLibKey(gpgKeyR)

	person := &tufv02.Person{
		PersonID:   "jane.doe",
		PublicKeys: map[string]*tufv02.Key{sshKey.KeyID: sshKey, gpgKey.KeyID: gpgKey},
	}

	t.Run("keys already held by a person", func(t *testing.T) {
		existingPrincipals := map[string]tuf.Principal{person.ID(): person}

		for _, key := range []*tufv02.Key{sshKey, gpgKey} {
			reusedKeys := findReusedKeys(existingPrincipals, key)
			assert.Equal(t, map[string][]string{key.KeyID: {person.ID()}}, reusedKeys)

			existingPrincipals[key.ID()] = key
		}
	})

	t.Run("person holds keys that are already key principals", func(t *testing.T) {
		existingPrincipals := map[string]tuf.Principal{sshKey.ID(): sshKey, gpgKey.ID(): gpgKey}

		reusedKeys := findReusedKeys(existingPrincipals, person)
		assert.Equal(t, map[string][]string{sshKey.KeyID: {sshKey.ID()}, gpgKey.KeyID: {gpgKey.ID()}}, reusedKeys)
	})

	t.Run("same principal is not reported", func(t *testing.T) {
		existingPrincipals := map[string]tuf.Principal{person.ID(): person}

		assert.Empty(t, findReusedKeys(existingPrincipals, person))
	})

	t.Run("no shared keys", func(t *testing.T) {
		existingPrincipals := map[string]tuf.Principal{gpgKey.ID(): gpgKey}

		assert.Empty(t, findReusedKeys(existingPrincipals, sshKey))
	})
}
