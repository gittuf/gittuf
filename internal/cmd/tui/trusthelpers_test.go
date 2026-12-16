// Copyright The gittuf Authors
// SPDX-License-Identifier: Apache-2.0

package tui

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/gittuf/gittuf/experimental/gittuf"
	"github.com/gittuf/gittuf/internal/dev"
	"github.com/gittuf/gittuf/internal/policy"
	policyopts "github.com/gittuf/gittuf/internal/policy/options/policy"
	artifacts "github.com/gittuf/gittuf/internal/testartifacts"
	"github.com/gittuf/gittuf/internal/tuf"
	"github.com/gittuf/gittuf/pkg/gitinterface"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func setupTrustHelperRepo(t *testing.T) (*gittuf.Repository, *options, string) {
	t.Helper()

	tmpDir := t.TempDir()
	t.Chdir(tmpDir)

	gitinterface.CreateTestGitRepository(t, tmpDir, false)

	keyPath := filepath.Join(tmpDir, "root-key")
	require.NoError(t, os.WriteFile(keyPath, artifacts.SSHED25519Private, 0o600))
	require.NoError(t, os.WriteFile(keyPath+".pub", artifacts.SSHED25519PublicSSH, 0o600))

	repo, err := gittuf.LoadRepository(".")
	require.NoError(t, err)
	signer, err := gittuf.LoadSigner(repo, keyPath)
	require.NoError(t, err)
	require.NoError(t, repo.InitializeRoot(t.Context(), signer, false))
	require.NoError(t, repo.InitializeTargets(t.Context(), signer, policy.TargetsRoleName, false))

	o := &options{
		targetRef:  policy.PolicyStagingRef,
		signingKey: keyPath,
	}
	return repo, o, tmpDir
}

func loadStagedRootMetadata(t *testing.T, repo *gittuf.Repository) tuf.RootMetadata {
	t.Helper()

	stagedState, err := policy.LoadCurrentState(t.Context(), repo.GetGitRepository(), policy.PolicyStagingRef, policyopts.BypassRSL())
	require.NoError(t, err)
	rootMeta, err := stagedState.GetRootMetadata(false)
	require.NoError(t, err)
	return rootMeta
}

func TestTrustHelpersWithoutRepository(t *testing.T) {
	tmpDir := t.TempDir()
	t.Chdir(tmpDir)

	ctx := t.Context()
	o := &options{targetRef: policy.PolicyRef, signingKey: "missing-key"}

	assert.Nil(t, getGlobalRules(ctx, o))
	assert.Nil(t, getGlobalRulesForRef(ctx, nil, policy.PolicyRef))

	assert.Error(t, repoAddGlobalRule(ctx, o, globalRule{ruleName: "r"}))
	assert.Error(t, repoRemoveGlobalRule(ctx, o, globalRule{ruleName: "r"}))
	assert.Error(t, repoUpdateGlobalRule(ctx, o, globalRule{ruleName: "r"}))
	assert.Error(t, repoAddRootKey(ctx, o, "key.pub"))
	assert.Error(t, repoRemoveRootKey(ctx, o, "key-id"))
	assert.Error(t, repoAddPolicyKey(ctx, o, "key.pub"))
	assert.Error(t, repoRemovePolicyKey(ctx, o, "key-id"))
	assert.Error(t, repoUpdateRootThreshold(ctx, o, 1))
	assert.Error(t, repoUpdatePolicyThreshold(ctx, o, 1))
	assert.Error(t, repoStageTrustChanges(ctx, o))
	assert.Error(t, repoSignTrustChanges(ctx, o))
	assert.Error(t, repoApplyTrustChanges(ctx, o))
	_, err := repoListPropagationDirectives(ctx, o)
	assert.Error(t, err)
	assert.Error(t, repoAddPropagationDirective(ctx, o, "d", "u", "r", "p", "dr", "dp"))
	assert.Error(t, repoUpdatePropagationDirective(ctx, o, "d", "u", "r", "p", "dr", "dp"))
	assert.Error(t, repoRemovePropagationDirective(ctx, o, "d"))
	assert.Error(t, repoAddGitHubApp(ctx, o, "app", "app.pub"))
	assert.Error(t, repoRemoveGitHubApp(ctx, o, "app"))
	assert.Error(t, repoTrustGitHubApp(ctx, o, "app"))
	assert.Error(t, repoUntrustGitHubApp(ctx, o, "app"))
	assert.Error(t, repoAddControllerRepository(ctx, o, "ctrl", "https://example.com/ctrl", nil))
	assert.Error(t, repoAddNetworkRepository(ctx, o, "net", "https://example.com/net", nil))
	assert.Error(t, repoSetRepositoryLocation(ctx, o, "https://example.com/repo"))
	assert.Error(t, repoMakeController(ctx, o))
}

func TestTrustHelpersGlobalRules(t *testing.T) {
	_, o, _ := setupTrustHelperRepo(t)
	ctx := t.Context()

	t.Run("validation and unknown type errors", func(t *testing.T) {
		assert.Error(t, repoAddGlobalRule(ctx, o, globalRule{
			ruleName: "empty-threshold",
			ruleType: tuf.GlobalRuleThresholdType,
		}))
		assert.Error(t, repoAddGlobalRule(ctx, o, globalRule{
			ruleName: "empty-block",
			ruleType: tuf.GlobalRuleBlockForcePushesType,
		}))
		assert.Error(t, repoAddGlobalRule(ctx, o, globalRule{
			ruleName: "unknown",
			ruleType: "unknown-type",
		}))

		assert.Error(t, repoUpdateGlobalRule(ctx, o, globalRule{
			ruleName: "empty-threshold",
			ruleType: tuf.GlobalRuleThresholdType,
		}))
		assert.Error(t, repoUpdateGlobalRule(ctx, o, globalRule{
			ruleName: "empty-block",
			ruleType: tuf.GlobalRuleBlockForcePushesType,
		}))
		err := repoUpdateGlobalRule(ctx, o, globalRule{
			ruleName: "unknown",
			ruleType: "unknown-type",
		})
		assert.ErrorIs(t, err, tuf.ErrUnknownGlobalRuleType)
	})

	t.Run("threshold rule add, list, update, remove", func(t *testing.T) {
		require.NoError(t, repoAddGlobalRule(ctx, o, globalRule{
			ruleName:     "threshold-rule",
			ruleType:     tuf.GlobalRuleThresholdType,
			rulePatterns: []string{"git:refs/heads/main"},
			threshold:    1,
		}))

		rules := getGlobalRules(ctx, o)
		require.Len(t, rules, 1)
		assert.Equal(t, "threshold-rule", rules[0].ruleName)
		assert.Equal(t, tuf.GlobalRuleThresholdType, rules[0].ruleType)
		assert.Equal(t, []string{"git:refs/heads/main"}, rules[0].rulePatterns)
		assert.Equal(t, 1, rules[0].threshold)

		require.NoError(t, repoUpdateGlobalRule(ctx, o, globalRule{
			ruleName:     "threshold-rule",
			ruleType:     tuf.GlobalRuleThresholdType,
			rulePatterns: []string{"git:refs/heads/*"},
			threshold:    2,
		}))

		rules = getGlobalRules(ctx, o)
		require.Len(t, rules, 1)
		assert.Equal(t, []string{"git:refs/heads/*"}, rules[0].rulePatterns)
		assert.Equal(t, 2, rules[0].threshold)

		require.NoError(t, repoRemoveGlobalRule(ctx, o, globalRule{ruleName: "threshold-rule"}))
		assert.Empty(t, getGlobalRules(ctx, o))
	})

	t.Run("block force pushes rule add, list, update, remove", func(t *testing.T) {
		require.NoError(t, repoAddGlobalRule(ctx, o, globalRule{
			ruleName:     "block-force-push",
			ruleType:     tuf.GlobalRuleBlockForcePushesType,
			rulePatterns: []string{"git:refs/heads/main"},
		}))

		rules := getGlobalRules(ctx, o)
		require.Len(t, rules, 1)
		assert.Equal(t, tuf.GlobalRuleBlockForcePushesType, rules[0].ruleType)

		require.NoError(t, repoUpdateGlobalRule(ctx, o, globalRule{
			ruleName:     "block-force-push",
			ruleType:     tuf.GlobalRuleBlockForcePushesType,
			rulePatterns: []string{"git:refs/heads/*"},
		}))

		rules = getGlobalRules(ctx, o)
		require.Len(t, rules, 1)
		assert.Equal(t, []string{"git:refs/heads/*"}, rules[0].rulePatterns)

		require.NoError(t, repoRemoveGlobalRule(ctx, o, globalRule{ruleName: "block-force-push"}))
		assert.Empty(t, getGlobalRules(ctx, o))
	})
}

func TestTrustHelpersKeysThresholdsAndLifecycle(t *testing.T) {
	repo, o, tmpDir := setupTrustHelperRepo(t)
	ctx := t.Context()

	rsaPubPath := filepath.Join(tmpDir, "rsa-key.pub")
	require.NoError(t, os.WriteFile(rsaPubPath, artifacts.SSHRSAPublicSSH, 0o600))
	rsaPubKey, err := gittuf.LoadPublicKey(repo, rsaPubPath)
	require.NoError(t, err)

	ecdsaPubPath := filepath.Join(tmpDir, "ecdsa-key.pub")
	require.NoError(t, os.WriteFile(ecdsaPubPath, artifacts.SSHECDSAPublicSSH, 0o600))
	ecdsaPubKey, err := gittuf.LoadPublicKey(repo, ecdsaPubPath)
	require.NoError(t, err)

	assert.Error(t, repoAddRootKey(ctx, o, filepath.Join(tmpDir, "missing.pub")))
	assert.Error(t, repoAddPolicyKey(ctx, o, filepath.Join(tmpDir, "missing.pub")))

	require.NoError(t, repoAddRootKey(ctx, o, rsaPubPath))
	require.NoError(t, repoUpdateRootThreshold(ctx, o, 2))

	rootMeta := loadStagedRootMetadata(t, repo)
	threshold, err := rootMeta.GetRootThreshold()
	require.NoError(t, err)
	assert.Equal(t, 2, threshold)

	require.NoError(t, repoUpdateRootThreshold(ctx, o, 1))
	require.NoError(t, repoRemoveRootKey(ctx, o, rsaPubKey.ID()))

	rootPubKey, err := gittuf.LoadPublicKey(repo, filepath.Join(tmpDir, "root-key.pub"))
	require.NoError(t, err)

	require.NoError(t, repoAddPolicyKey(ctx, o, filepath.Join(tmpDir, "root-key.pub")))
	require.NoError(t, repoAddPolicyKey(ctx, o, ecdsaPubPath))
	require.NoError(t, repoUpdatePolicyThreshold(ctx, o, 2))

	rootMeta = loadStagedRootMetadata(t, repo)
	policyThreshold, err := rootMeta.GetPrimaryRuleFileThreshold()
	require.NoError(t, err)
	assert.Equal(t, 2, policyThreshold)

	require.NoError(t, repoUpdatePolicyThreshold(ctx, o, 1))
	require.NoError(t, repoRemovePolicyKey(ctx, o, ecdsaPubKey.ID()))
	assert.Error(t, repoRemovePolicyKey(ctx, o, rootPubKey.ID()))

	require.NoError(t, repoSignTrustChanges(ctx, o))
	require.NoError(t, repoStageTrustChanges(ctx, o))
	require.NoError(t, repoApplyTrustChanges(ctx, o))

	appliedRules, err := repo.ListGlobalRules(ctx, policy.PolicyRef)
	require.NoError(t, err)
	assert.Empty(t, appliedRules)
}

func TestTrustHelpersGitHubApps(t *testing.T) {
	repo, o, tmpDir := setupTrustHelperRepo(t)
	ctx := t.Context()

	appPubPath := filepath.Join(tmpDir, "github-app.pub")
	require.NoError(t, os.WriteFile(appPubPath, artifacts.SSHRSAPublicSSH, 0o600))

	assert.Error(t, repoAddGitHubApp(ctx, o, "test-app", filepath.Join(tmpDir, "missing.pub")))
	require.NoError(t, repoAddGitHubApp(ctx, o, "test-app", appPubPath))

	require.NoError(t, repoTrustGitHubApp(ctx, o, "test-app"))
	rootMeta := loadStagedRootMetadata(t, repo)
	assert.True(t, rootMeta.IsGitHubAppApprovalTrusted("test-app"))

	require.NoError(t, repoUntrustGitHubApp(ctx, o, "test-app"))
	rootMeta = loadStagedRootMetadata(t, repo)
	assert.False(t, rootMeta.IsGitHubAppApprovalTrusted("test-app"))

	require.NoError(t, repoRemoveGitHubApp(ctx, o, "test-app"))
	rootMeta = loadStagedRootMetadata(t, repo)
	apps, err := rootMeta.GetGitHubAppEntries()
	require.NoError(t, err)
	assert.Empty(t, apps)
}

func TestTrustHelpersMultiRepoAndPropagation(t *testing.T) {
	t.Setenv(dev.DevModeKey, "1")

	repo, o, tmpDir := setupTrustHelperRepo(t)
	ctx := t.Context()

	rsaPubPath := filepath.Join(tmpDir, "net-root.pub")
	require.NoError(t, os.WriteFile(rsaPubPath, artifacts.SSHRSAPublicSSH, 0o600))
	ecdsaPubPath := filepath.Join(tmpDir, "ctrl-root.pub")
	require.NoError(t, os.WriteFile(ecdsaPubPath, artifacts.SSHECDSAPublicSSH, 0o600))

	require.NoError(t, repoSetRepositoryLocation(ctx, o, "https://example.com/repo"))
	require.NoError(t, repoMakeController(ctx, o))

	assert.Error(t, repoAddNetworkRepository(ctx, o, "bad-net", "https://example.com/bad", []string{filepath.Join(tmpDir, "missing.pub")}))
	require.NoError(t, repoAddNetworkRepository(ctx, o, "net-repo", "https://example.com/net", []string{rsaPubPath}))

	assert.Error(t, repoAddControllerRepository(ctx, o, "bad-ctrl", "https://example.com/bad", []string{filepath.Join(tmpDir, "missing.pub")}))
	require.NoError(t, repoAddControllerRepository(ctx, o, "ctrl-repo", "https://example.com/ctrl", []string{ecdsaPubPath}))

	rootMeta := loadStagedRootMetadata(t, repo)
	assert.Equal(t, "https://example.com/repo", rootMeta.GetRepositoryLocation())
	assert.True(t, rootMeta.IsController())
	assert.Len(t, rootMeta.GetNetworkRepositories(), 1)
	assert.Len(t, rootMeta.GetControllerRepositories(), 1)

	require.NoError(t, repoAddPropagationDirective(ctx, o, "sync-docs", "https://example.com/upstream", "refs/heads/main", "docs", "refs/heads/main", "upstream-docs"))

	directives, err := repoListPropagationDirectives(ctx, o)
	require.NoError(t, err)
	require.Len(t, directives, 1)
	assert.Equal(t, "sync-docs", directives[0].name)
	assert.Equal(t, "docs", directives[0].upstreamPath)

	require.NoError(t, repoUpdatePropagationDirective(ctx, o, "sync-docs", "https://example.com/upstream", "refs/heads/main", "specs", "refs/heads/main", "upstream-specs"))

	directives, err = repoListPropagationDirectives(ctx, o)
	require.NoError(t, err)
	require.Len(t, directives, 1)
	assert.Equal(t, "specs", directives[0].upstreamPath)
	assert.Equal(t, "upstream-specs", directives[0].downstreamPath)

	require.NoError(t, repoRemovePropagationDirective(ctx, o, "sync-docs"))
	directives, err = repoListPropagationDirectives(ctx, o)
	require.NoError(t, err)
	assert.Empty(t, directives)
}

func TestRenderDirectives(t *testing.T) {
	t.Parallel()

	screen := &trustPropagationScreen{}
	assert.Equal(t, "No propagation directives configured.", screen.renderDirectives())

	screen.directives = []trustPropagationDirective{
		{
			name:                "sync-docs",
			upstreamRepository:  "https://example.com/upstream",
			upstreamReference:   "refs/heads/main",
			upstreamPath:        "docs",
			downstreamReference: "refs/heads/main",
			downstreamPath:      "vendor/docs",
		},
	}

	rendered := screen.renderDirectives()
	assert.Contains(t, rendered, "Directive: sync-docs")
	assert.Contains(t, rendered, "Upstream Repository: https://example.com/upstream")
	assert.Contains(t, rendered, "Upstream Reference: refs/heads/main")
	assert.Contains(t, rendered, "Upstream Path: docs")
	assert.Contains(t, rendered, "Downstream Reference: refs/heads/main")
	assert.Contains(t, rendered, "Downstream Path: vendor/docs")
}
