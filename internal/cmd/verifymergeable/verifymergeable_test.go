// Copyright The gittuf Authors
// SPDX-License-Identifier: Apache-2.0

package verifymergeable

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/gittuf/gittuf/experimental/gittuf"
	attestopts "github.com/gittuf/gittuf/experimental/gittuf/options/attest"
	rootopts "github.com/gittuf/gittuf/experimental/gittuf/options/root"
	rslopts "github.com/gittuf/gittuf/experimental/gittuf/options/rsl"
	trustpolicyopts "github.com/gittuf/gittuf/experimental/gittuf/options/trustpolicy"
	"github.com/gittuf/gittuf/internal/cmd"
	"github.com/gittuf/gittuf/internal/policy"
	artifacts "github.com/gittuf/gittuf/internal/testartifacts"
	"github.com/gittuf/gittuf/internal/tuf"
	"github.com/gittuf/gittuf/pkg/gitinterface"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestVerifyMergeable(t *testing.T) {
	t.Run("no repository", func(t *testing.T) {
		tmpDir := t.TempDir()
		t.Chdir(tmpDir)

		_, _, _, err := cmd.ExecuteCommandC(New(), "--base-branch", "main", "--feature-branch", "feature")
		assert.ErrorContains(t, err, "unable to identify git directory")
	})

	t.Run("missing required flags", func(t *testing.T) {
		tmpDir := t.TempDir()
		t.Chdir(tmpDir)

		gitinterface.CreateTestGitRepository(t, tmpDir, false)

		// Test missing feature-branch
		_, _, _, err := cmd.ExecuteCommandC(New(), "--base-branch", "main")
		assert.ErrorContains(t, err, "required flag(s)")
		assert.ErrorContains(t, err, "feature-branch")

		// Test missing base-branch
		_, _, _, err = cmd.ExecuteCommandC(New(), "--feature-branch", "feature")
		assert.ErrorContains(t, err, "required flag(s)")
		assert.ErrorContains(t, err, "base-branch")
	})

	t.Run("uninitialized repository", func(t *testing.T) {
		tmpDir := t.TempDir()
		t.Chdir(tmpDir)

		gitinterface.CreateTestGitRepository(t, tmpDir, false)

		_, _, _, err := cmd.ExecuteCommandC(New(), "--base-branch", "main", "--feature-branch", "feature")
		assert.ErrorIs(t, err, gitinterface.ErrReferenceNotFound)
	})

	t.Run("bypass RSL", func(t *testing.T) {
		tmpDir := t.TempDir()
		t.Chdir(tmpDir)

		gitinterface.CreateTestGitRepository(t, tmpDir, false)

		_, _, _, err := cmd.ExecuteCommandC(New(), "--base-branch", "main", "--feature-branch", "feature", "--bypass-RSL")
		assert.ErrorIs(t, err, gitinterface.ErrReferenceNotFound)
	})

	t.Run("reports who can perform the merge", func(t *testing.T) {
		tmpDir := t.TempDir()
		gitRepo := gitinterface.CreateTestGitRepository(t, tmpDir, false)

		writeKey := func(name string, private, public []byte) string {
			path := filepath.Join(tmpDir, name)
			require.NoError(t, os.WriteFile(path, private, 0o600))
			require.NoError(t, os.WriteFile(path+".pub", public, 0o600))
			return path
		}
		firstKeyPath := writeKey("first", artifacts.SSHED25519Private, artifacts.SSHED25519PublicSSH)
		secondKeyPath := writeKey("second", artifacts.SSHECDSAPrivate, artifacts.SSHECDSAPublicSSH)

		t.Chdir(tmpDir)

		repo, err := gittuf.LoadRepository(".")
		require.NoError(t, err)

		firstSigner, err := gittuf.LoadSigner(repo, firstKeyPath)
		require.NoError(t, err)
		secondSigner, err := gittuf.LoadSigner(repo, secondKeyPath)
		require.NoError(t, err)
		firstKey, err := gittuf.LoadPublicKey(repo, firstKeyPath+".pub")
		require.NoError(t, err)
		secondKey, err := gittuf.LoadPublicKey(repo, secondKeyPath+".pub")
		require.NoError(t, err)

		// Both keys must approve changes to main.
		require.NoError(t, repo.InitializeRoot(t.Context(), firstSigner, false, rootopts.WithRSLEntry()))
		require.NoError(t, repo.AddTopLevelTargetsKey(t.Context(), firstSigner, firstKey, false, trustpolicyopts.WithRSLEntry()))
		require.NoError(t, repo.InitializeTargets(t.Context(), firstSigner, policy.TargetsRoleName, false, trustpolicyopts.WithRSLEntry()))
		require.NoError(t, repo.AddPrincipalToTargets(t.Context(), firstSigner, policy.TargetsRoleName, []tuf.Principal{firstKey, secondKey}, false, trustpolicyopts.WithRSLEntry()))
		require.NoError(t, repo.AddDelegation(t.Context(), firstSigner, policy.TargetsRoleName, "protect-main", []string{firstKey.ID(), secondKey.ID()}, []string{"git:refs/heads/main"}, 2, false, trustpolicyopts.WithRSLEntry()))
		require.NoError(t, repo.ApplyPolicy(t.Context(), "", true, false))

		emptyTreeID, err := gitinterface.NewTreeBuilder(gitRepo).WriteTreeFromEntries(nil)
		require.NoError(t, err)
		baseCommitID, err := gitRepo.Commit(emptyTreeID, "refs/heads/main", "Initial commit\n", false)
		require.NoError(t, err)
		require.NoError(t, repo.RecordRSLEntryForReference(t.Context(), "refs/heads/main", false, rslopts.WithRecordLocalOnly()))

		blobID, err := gitRepo.WriteBlob([]byte("feature"))
		require.NoError(t, err)
		featureTreeID, err := gitinterface.NewTreeBuilder(gitRepo).WriteTreeFromEntries([]gitinterface.TreeEntry{gitinterface.NewEntryBlob("feature", blobID)})
		require.NoError(t, err)
		require.NoError(t, gitRepo.SetReference("refs/heads/feature", baseCommitID))
		_, err = gitRepo.Commit(featureTreeID, "refs/heads/feature", "Feature commit\n", false)
		require.NoError(t, err)
		require.NoError(t, repo.RecordRSLEntryForReference(t.Context(), "refs/heads/feature", false, rslopts.WithRecordLocalOnly()))

		// With one approval, the other authorized key must perform the merge.
		require.NoError(t, repo.AddReferenceAuthorization(t.Context(), firstSigner, "refs/heads/main", "refs/heads/feature", false, attestopts.WithRSLEntry()))

		_, stdout, _, err := cmd.ExecuteCommandC(New(), "--base-branch", "main", "--feature-branch", "feature")
		require.NoError(t, err)
		assert.Equal(t, "feature is mergeable into main, but the merge must be performed by an authorized user who has not already approved it\n", stdout.String())

		// With both approvals, anyone can perform the merge.
		require.NoError(t, repo.AddReferenceAuthorization(t.Context(), secondSigner, "refs/heads/main", "refs/heads/feature", false, attestopts.WithRSLEntry()))

		_, stdout, _, err = cmd.ExecuteCommandC(New(), "--base-branch", "main", "--feature-branch", "feature")
		require.NoError(t, err)
		assert.Equal(t, "feature is mergeable into main, and the merge can be performed by any user\n", stdout.String())
	})
}
