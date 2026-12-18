// Copyright The gittuf Authors
// SPDX-License-Identifier: Apache-2.0

package tui

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/charmbracelet/bubbles/list"
	"github.com/gittuf/gittuf/experimental/gittuf"
	rootopts "github.com/gittuf/gittuf/experimental/gittuf/options/root"
	trustpolicyopts "github.com/gittuf/gittuf/experimental/gittuf/options/trustpolicy"
	"github.com/gittuf/gittuf/internal/policy"
	artifacts "github.com/gittuf/gittuf/internal/testartifacts"
	"github.com/gittuf/gittuf/internal/tuf"
	"github.com/gittuf/gittuf/pkg/gitinterface"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetRulesForRefStableKeyOrder(t *testing.T) {
	tmpDir := t.TempDir()
	gitinterface.CreateTestGitRepository(t, tmpDir, false)

	keyPath := filepath.Join(tmpDir, "test-key")
	require.NoError(t, os.WriteFile(keyPath, artifacts.SSHED25519Private, 0o600))
	require.NoError(t, os.WriteFile(keyPath+".pub", artifacts.SSHED25519PublicSSH, 0o600))
	rsaKeyPath := filepath.Join(tmpDir, "rsa-key.pub")
	require.NoError(t, os.WriteFile(rsaKeyPath, artifacts.SSHRSAPublicSSH, 0o600))
	ecdsaKeyPath := filepath.Join(tmpDir, "ecdsa-key.pub")
	require.NoError(t, os.WriteFile(ecdsaKeyPath, artifacts.SSHECDSAPublicSSH, 0o600))

	t.Chdir(tmpDir)

	repo, err := gittuf.LoadRepository(".")
	require.NoError(t, err)
	signer, err := gittuf.LoadSigner(repo, keyPath)
	require.NoError(t, err)
	require.NoError(t, repo.InitializeRoot(t.Context(), signer, false, rootopts.WithRSLEntry()))

	newKey, err := gittuf.LoadPublicKey(repo, keyPath+".pub")
	require.NoError(t, err)
	rsaKey, err := gittuf.LoadPublicKey(repo, rsaKeyPath)
	require.NoError(t, err)
	ecdsaKey, err := gittuf.LoadPublicKey(repo, ecdsaKeyPath)
	require.NoError(t, err)

	require.NoError(t, repo.AddTopLevelTargetsKey(t.Context(), signer, newKey, false, trustpolicyopts.WithRSLEntry()))
	require.NoError(t, repo.InitializeTargets(t.Context(), signer, policy.TargetsRoleName, false, trustpolicyopts.WithRSLEntry()))
	require.NoError(t, repo.AddPrincipalToTargets(t.Context(), signer, policy.TargetsRoleName, []tuf.Principal{newKey, rsaKey, ecdsaKey}, false, trustpolicyopts.WithRSLEntry()))

	keys := []string{newKey.ID(), rsaKey.ID(), ecdsaKey.ID()}
	slices.Sort(keys)

	require.NoError(t, repo.AddDelegation(t.Context(), signer, policy.TargetsRoleName, "multi-key-rule", keys, []string{"git:refs/heads/main"}, 1, false, trustpolicyopts.WithRSLEntry()))
	require.NoError(t, repo.ApplyPolicy(t.Context(), "", true, false))

	expectedKeys := strings.Join(keys, ", ")
	expectedDesc := fmt.Sprintf("Pattern: git:refs/heads/main, Key: %s, Threshold: 1", expectedKeys)

	// Map iteration order is random, so run a few times to verify stable key ordering.
	for range 10 {
		rules := getRulesForRef(t.Context(), repo, policy.PolicyRef)
		require.Len(t, rules, 1)
		assert.Equal(t, expectedKeys, rules[0].key)

		s := &policyRulesScreen{
			ruleList: newMenuList("Policy Rules", []list.Item{}, newDelegate(4)),
		}
		s.refreshRules(t.Context(), &options{targetRef: policy.PolicyRef})
		require.Len(t, s.rules, 1)
		assert.Equal(t, expectedKeys, s.rules[0].key)
		items := s.ruleList.Items()
		require.Len(t, items, 1)
		itemEntry, ok := items[0].(item)
		require.True(t, ok)
		assert.Equal(t, expectedDesc, itemEntry.Description())
	}
}
