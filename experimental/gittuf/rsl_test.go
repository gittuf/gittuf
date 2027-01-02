// Copyright The gittuf Authors
// SPDX-License-Identifier: Apache-2.0

package gittuf

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	rslopts "github.com/gittuf/gittuf/experimental/gittuf/options/rsl"
	"github.com/gittuf/gittuf/internal/common/set"
	"github.com/gittuf/gittuf/internal/dev"
	"github.com/gittuf/gittuf/internal/policy"
	"github.com/gittuf/gittuf/internal/signerverifier/gitobject"
	"github.com/gittuf/gittuf/internal/signerverifier/ssh"
	artifacts "github.com/gittuf/gittuf/internal/testartifacts"
	"github.com/gittuf/gittuf/internal/tuf"
	tufv01 "github.com/gittuf/gittuf/internal/tuf/v01"
	"github.com/gittuf/gittuf/pkg/githash"
	"github.com/gittuf/gittuf/pkg/gitinterface"
	"github.com/gittuf/gittuf/pkg/rsl"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRecordRSLEntryForReference(t *testing.T) {
	tempDir := t.TempDir()
	r := gitinterface.CreateTestGitRepository(t, tempDir, false)

	repo := &Repository{r: newStorer(r)}

	treeBuilder := gitinterface.NewTreeBuilder(repo.r.Repository)
	emptyTreeHash, err := treeBuilder.WriteTreeFromEntries(nil)
	if err != nil {
		t.Fatal(err)
	}
	commitID, err := repo.r.Commit(emptyTreeHash, "refs/heads/main", "Initial commit\n", false)
	if err != nil {
		t.Fatal(err)
	}

	customFields := map[string]string{"custom.example.com/source": "forge"}
	if err := repo.RecordRSLEntryForReference(testCtx, "refs/heads/main", false, rslopts.WithRecordLocalOnly(), rslopts.WithRecordCustomFields(customFields)); err != nil {
		t.Fatal(err)
	}

	entryT, err := rsl.GetLatestEntry(repo.r)
	if err != nil {
		t.Fatal(err)
	}

	entry, ok := entryT.(*rsl.ReferenceEntry)
	if !ok {
		t.Fatal(fmt.Errorf("invalid entry type"))
	}
	assert.Equal(t, "refs/heads/main", entry.RefName)
	assert.Equal(t, commitID, entry.TargetID)
	assert.Equal(t, customFields, map[string]string(entry.CustomFields))

	newCommitID, err := repo.r.Commit(emptyTreeHash, "refs/heads/main", "Another commit\n", false)
	if err != nil {
		t.Fatal(err)
	}

	if err := repo.RecordRSLEntryForReference(testCtx, "main", false, rslopts.WithRecordLocalOnly()); err != nil {
		t.Fatal(err)
	}

	rslRef, err := repo.r.GetReference(rsl.Ref)
	if err != nil {
		t.Fatal(err)
	}

	entryT, err = rsl.GetEntry(repo.r, rslRef)
	if err != nil {
		t.Fatal(err)
	}

	entry, ok = entryT.(*rsl.ReferenceEntry)
	if !ok {
		t.Fatal(fmt.Errorf("invalid entry type"))
	}
	assert.Equal(t, "refs/heads/main", entry.RefName)
	assert.Equal(t, newCommitID, entry.TargetID)

	err = repo.RecordRSLEntryForReference(testCtx, "main", false, rslopts.WithRecordLocalOnly())
	assert.Nil(t, err)

	entryT, err = rsl.GetLatestEntry(repo.r)
	if err != nil {
		t.Fatal(err)
	}
	// check that a duplicate entry has not been created
	assert.Equal(t, entry.GetID(), entryT.GetID())

	// Record entry for a different dst ref
	err = repo.RecordRSLEntryForReference(testCtx, "refs/heads/main", false, rslopts.WithOverrideRefName("refs/heads/not-main"), rslopts.WithRecordLocalOnly())
	assert.Nil(t, err)

	entryT, err = rsl.GetLatestEntry(repo.r)
	if err != nil {
		t.Fatal(err)
	}
	entry, ok = entryT.(*rsl.ReferenceEntry)
	if !ok {
		t.Fatal(fmt.Errorf("invalid entry type"))
	}

	assert.Equal(t, newCommitID, entry.TargetID)
	assert.Equal(t, "refs/heads/not-main", entry.RefName)

	// Record entry for a different dst ref and skip check for duplicate
	currentEntryID := entry.GetID()
	err = repo.RecordRSLEntryForReference(testCtx, "refs/heads/main", false, rslopts.WithOverrideRefName("refs/heads/not-main"), rslopts.WithSkipCheckForDuplicateEntry(), rslopts.WithRecordLocalOnly())
	assert.Nil(t, err)

	entryT, err = rsl.GetLatestEntry(repo.r)
	if err != nil {
		t.Fatal(err)
	}
	entry, ok = entryT.(*rsl.ReferenceEntry)
	if !ok {
		t.Fatal(fmt.Errorf("invalid entry type"))
	}

	assert.NotEqual(t, currentEntryID, entry.GetID())
	assert.Equal(t, newCommitID, entry.TargetID)
	assert.Equal(t, "refs/heads/not-main", entry.RefName)

	err = repo.RecordRSLEntryForReference(testCtx, "refs/heads/main", false)
	assert.ErrorIs(t, err, ErrRemoteNotSpecified)

	err = repo.RecordRSLEntryForReference(testCtx, "refs/heads/main", false, rslopts.WithRecordRemote("origin"), rslopts.WithRecordLocalOnly())
	assert.ErrorIs(t, err, ErrCannotUseRemoteAndLocalOnly)

	t.Run("sync with remote", func(t *testing.T) {
		remoteName := "origin"
		refName := "refs/heads/main"

		remoteTmpDir := t.TempDir()
		remoteR := gitinterface.CreateTestGitRepository(t, remoteTmpDir, true)
		remoteRepo := &Repository{r: newStorer(remoteR)}

		treeBuilder := gitinterface.NewTreeBuilder(remoteR)
		emptyTreeHash, err := treeBuilder.WriteTreeFromEntries(nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := remoteR.Commit(emptyTreeHash, refName, "Initial commit\n", false); err != nil {
			t.Fatal(err)
		}
		err = remoteRepo.RecordRSLEntryForReference(testCtx, refName, false, rslopts.WithRecordLocalOnly())
		assert.Nil(t, err)

		localTmpDir := t.TempDir()
		localR, err := gitinterface.CloneAndFetchRepository(remoteTmpDir, localTmpDir, refName, []string{rsl.Ref}, true)
		if err != nil {
			t.Fatal(err)
		}
		require.Nil(t, localR.SetGitConfig("user.name", "Jane Doe"))
		require.Nil(t, localR.SetGitConfig("user.email", "jane.doe@example.com"))
		localRepo := &Repository{r: newStorer(localR)}

		blobID, err := localR.WriteBlob([]byte("test"))
		if err != nil {
			t.Fatal(err)
		}
		localTreeBuilder := gitinterface.NewTreeBuilder(localR)
		treeID, err := localTreeBuilder.WriteTreeFromEntries([]gitinterface.TreeEntry{
			gitinterface.NewEntryBlob("test.txt", blobID),
		})
		if err != nil {
			t.Fatal(err)
		}
		newCommitID, err := localR.Commit(treeID, refName, "Local commit\n", false)
		if err != nil {
			t.Fatal(err)
		}
		err = localRepo.RecordRSLEntryForReference(testCtx, refName, false, rslopts.WithRecordRemote(remoteName))
		assert.Nil(t, err)

		assertLocalAndRemoteRefsMatch(t, localR, remoteR, refName)
		assertLocalAndRemoteRefsMatch(t, localR, remoteR, rsl.Ref)

		entry, _, err := rsl.GetLatestReferenceUpdaterEntry(remoteR, rsl.ForReference(refName))
		if err != nil {
			t.Fatal(err)
		}
		assert.Equal(t, refName, entry.GetRefName())
		assert.Equal(t, newCommitID, entry.GetTargetID())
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

		err = nr.RecordRSLEntryForReference(testCtx, "refs/heads/main", true)
		assert.ErrorIs(t, err, gitinterface.ErrSigningKeyNotSpecified)
	})
}

func TestRecordRSLEntryForReferenceAtTarget(t *testing.T) {
	t.Setenv(dev.DevModeKey, "1")

	refName := "refs/heads/main"
	anotherRefName := "refs/heads/feature"

	tests := map[string]struct {
		keyBytes []byte
	}{
		"using GPG key":       {keyBytes: gpgKeyBytes},
		"using RSA SSH key":   {keyBytes: rsaKeyBytes},
		"using ECDSA ssh key": {keyBytes: ecdsaKeyBytes},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			tmpDir := t.TempDir()
			r := gitinterface.CreateTestGitRepository(t, tmpDir, false)
			repo := &Repository{r: newStorer(r)}

			treeBuilder := gitinterface.NewTreeBuilder(repo.r.Repository)
			emptyTreeHash, err := treeBuilder.WriteTreeFromEntries(nil)
			if err != nil {
				t.Fatal(err)
			}
			commitID, err := repo.r.Commit(emptyTreeHash, refName, "Test commit", false)
			if err != nil {
				t.Fatal(err)
			}

			err = repo.RecordRSLEntryForReferenceAtTarget(refName, commitID.String(), test.keyBytes)
			assert.Nil(t, err)

			latestEntry, err := rsl.GetLatestEntry(repo.r)
			if err != nil {
				t.Fatal(err)
			}
			assert.Equal(t, refName, latestEntry.(*rsl.ReferenceEntry).RefName)
			assert.Equal(t, commitID, latestEntry.(*rsl.ReferenceEntry).TargetID)

			// Now checkout another branch, add another commit
			if err := repo.r.SetReference(anotherRefName, commitID); err != nil {
				t.Fatal(err)
			}
			newCommitID, err := repo.r.Commit(emptyTreeHash, anotherRefName, "Commit on feature branch", false)
			if err != nil {
				t.Fatal(err)
			}

			// We record an RSL entry for the commit in the new branch
			err = repo.RecordRSLEntryForReferenceAtTarget(anotherRefName, newCommitID.String(), test.keyBytes)
			assert.Nil(t, err)

			// Let's record a couple more commits and use the older of the two
			commitID, err = repo.r.Commit(emptyTreeHash, refName, "Another commit", false)
			if err != nil {
				t.Fatal(err)
			}
			_, err = repo.r.Commit(emptyTreeHash, refName, "Latest commit", false)
			if err != nil {
				t.Fatal(err)
			}

			err = repo.RecordRSLEntryForReferenceAtTarget(refName, commitID.String(), test.keyBytes)
			assert.Nil(t, err)

			// Let's record a couple more commits and add an entry with a
			// different dstRefName to the first rather than latest commit
			commitID, err = repo.r.Commit(emptyTreeHash, refName, "Another commit", false)
			if err != nil {
				t.Fatal(err)
			}
			_, err = repo.r.Commit(emptyTreeHash, refName, "Latest commit", false)
			if err != nil {
				t.Fatal(err)
			}

			err = repo.RecordRSLEntryForReferenceAtTarget(refName, commitID.String(), test.keyBytes, rslopts.WithOverrideRefName(anotherRefName))
			assert.Nil(t, err)

			latestEntry, err = rsl.GetLatestEntry(repo.r)
			if err != nil {
				t.Fatal(err)
			}
			assert.Equal(t, anotherRefName, latestEntry.(*rsl.ReferenceEntry).RefName)
			assert.Equal(t, commitID, latestEntry.(*rsl.ReferenceEntry).TargetID)
		})
	}
}

func TestRecordRSLAnnotation(t *testing.T) {
	tempDir := t.TempDir()
	r := gitinterface.CreateTestGitRepository(t, tempDir, false)

	repo := &Repository{r: newStorer(r)}

	err := repo.RecordRSLAnnotation(testCtx, []string{}, false, "test annotation", false, rslopts.WithAnnotateLocalOnly())
	assert.ErrorIs(t, err, rsl.ErrInvalidRSLEntry)

	err = repo.RecordRSLAnnotation(testCtx, nil, false, "test annotation", false, rslopts.WithAnnotateLocalOnly())
	assert.ErrorIs(t, err, rsl.ErrInvalidRSLEntry)

	err = repo.RecordRSLAnnotation(testCtx, []string{gitinterface.ZeroHash.String()}, false, "test annotation", false, rslopts.WithAnnotateLocalOnly())
	assert.ErrorIs(t, err, rsl.ErrRSLEntryNotFound)

	treeBuilder := gitinterface.NewTreeBuilder(repo.r.Repository)
	emptyTreeHash, err := treeBuilder.WriteTreeFromEntries(nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = repo.r.Commit(emptyTreeHash, "refs/heads/main", "Initial commit\n", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.RecordRSLEntryForReference(testCtx, "refs/heads/main", false, rslopts.WithRecordLocalOnly()); err != nil {
		t.Fatal(err)
	}

	latestEntry, err := rsl.GetLatestEntry(repo.r)
	if err != nil {
		t.Fatal(err)
	}
	entryID := latestEntry.GetID()

	customFields := map[string]string{"custom.example.com/source": "forge"}
	err = repo.RecordRSLAnnotation(testCtx, []string{entryID.String()}, false, "test annotation", false, rslopts.WithAnnotateLocalOnly(), rslopts.WithAnnotateCustomFields(customFields))
	assert.Nil(t, err)

	latestEntry, err = rsl.GetLatestEntry(repo.r)
	if err != nil {
		t.Fatal(err)
	}
	assert.IsType(t, &rsl.AnnotationEntry{}, latestEntry)

	annotation := latestEntry.(*rsl.AnnotationEntry)
	assert.Equal(t, "test annotation", annotation.Message)
	assert.Equal(t, []githash.Hash{entryID}, annotation.RSLEntryIDs)
	assert.False(t, annotation.Skip)
	assert.Equal(t, customFields, map[string]string(annotation.CustomFields))

	err = repo.RecordRSLAnnotation(testCtx, []string{entryID.String()}, true, "skip annotation", false, rslopts.WithAnnotateLocalOnly())
	assert.Nil(t, err)

	latestEntry, err = rsl.GetLatestEntry(repo.r)
	if err != nil {
		t.Fatal(err)
	}
	assert.IsType(t, &rsl.AnnotationEntry{}, latestEntry)

	annotation = latestEntry.(*rsl.AnnotationEntry)
	assert.Equal(t, "skip annotation", annotation.Message)
	assert.Equal(t, []githash.Hash{entryID}, annotation.RSLEntryIDs)
	assert.True(t, annotation.Skip)

	t.Run("miscellaneous error checking", func(t *testing.T) {
		tempDir := t.TempDir()
		repo := gitinterface.CreateTestGitRepository(t, tempDir, false)
		nr := &Repository{r: newStorer(repo)}

		// Test signCommit
		err := repo.SetGitConfig("user.signingkey", "")
		if err != nil {
			t.Fatal(err)
		}

		err = nr.RecordRSLAnnotation(testCtx, []string{entryID.String()}, true, "skip annotation", true)
		assert.ErrorIs(t, err, gitinterface.ErrSigningKeyNotSpecified)
	})
}

func TestReconcileLocalRSLWithRemote(t *testing.T) {
	remoteName := "origin"
	refName := "refs/heads/main"
	anotherRefName := "refs/heads/feature"

	t.Run("remote has updates for local", func(t *testing.T) {
		tmpDir := t.TempDir()
		remoteR := gitinterface.CreateTestGitRepository(t, tmpDir, false)
		remoteRepo := &Repository{r: newStorer(remoteR)}

		treeBuilder := gitinterface.NewTreeBuilder(remoteR)
		emptyTreeHash, err := treeBuilder.WriteTreeFromEntries(nil)
		if err != nil {
			t.Fatal(err)
		}

		// Simulate remote actions
		if _, err := remoteR.Commit(emptyTreeHash, refName, "Test commit", false); err != nil {
			t.Fatal(err)
		}
		if err := remoteRepo.RecordRSLEntryForReference(testCtx, refName, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}

		// Clone remote repository
		// TODO: this should be handled by the Repository package
		localTmpDir := filepath.Join(os.TempDir(), fmt.Sprintf("local-%s", t.Name()))
		defer os.RemoveAll(localTmpDir) //nolint:errcheck
		localR, err := gitinterface.CloneAndFetchRepository(tmpDir, localTmpDir, refName, []string{rsl.Ref}, true)
		if err != nil {
			t.Fatal(err)
		}
		localRepo := &Repository{r: newStorer(localR)}

		assertLocalAndRemoteRefsMatch(t, localR, remoteR, rsl.Ref)

		// Simulate more remote actions
		if _, err := remoteRepo.r.Commit(emptyTreeHash, refName, "Test commit", false); err != nil {
			t.Fatal(err)
		}
		if err := remoteRepo.RecordRSLEntryForReference(testCtx, refName, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}

		originalRSLTip, err := localRepo.r.GetReference(rsl.Ref)
		if err != nil {
			t.Fatal(err)
		}

		err = localRepo.ReconcileLocalRSLWithRemote(testCtx, remoteName, false)
		assert.Nil(t, err)

		currentRSLTip, err := localRepo.r.GetReference(rsl.Ref)
		if err != nil {
			t.Fatal(err)
		}

		// Local RSL must now be updated to match remote
		assertLocalAndRemoteRefsMatch(t, localR, remoteR, rsl.Ref)
		assert.NotEqual(t, originalRSLTip, currentRSLTip)
	})

	t.Run("remote uses gittuf transport prefix", func(t *testing.T) {
		tmpDir := t.TempDir()
		remoteR := gitinterface.CreateTestGitRepository(t, tmpDir, false)
		remoteRepo := &Repository{r: newStorer(remoteR)}

		treeBuilder := gitinterface.NewTreeBuilder(remoteR)
		emptyTreeHash, err := treeBuilder.WriteTreeFromEntries(nil)
		if err != nil {
			t.Fatal(err)
		}

		// Simulate remote actions
		if _, err := remoteR.Commit(emptyTreeHash, refName, "Test commit", false); err != nil {
			t.Fatal(err)
		}
		if err := remoteRepo.RecordRSLEntryForReference(testCtx, refName, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}

		// Clone remote repository
		// TODO: this should be handled by the Repository package
		localTmpDir := filepath.Join(os.TempDir(), fmt.Sprintf("local-%s", t.Name()))
		defer os.RemoveAll(localTmpDir) //nolint:errcheck
		localR, err := gitinterface.CloneAndFetchRepository(tmpDir, localTmpDir, refName, []string{rsl.Ref}, true)
		if err != nil {
			t.Fatal(err)
		}
		if err := localR.RemoveRemote(remoteName); err != nil {
			t.Fatal(err)
		}
		if err := localR.AddRemote(remoteName, gittufTransportPrefix+tmpDir); err != nil {
			t.Fatal(err)
		}
		localRepo := &Repository{r: newStorer(localR)}

		// Simulate more remote actions
		if _, err := remoteRepo.r.Commit(emptyTreeHash, refName, "Test commit", false); err != nil {
			t.Fatal(err)
		}
		if err := remoteRepo.RecordRSLEntryForReference(testCtx, refName, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}

		originalRSLTip, err := localRepo.r.GetReference(rsl.Ref)
		if err != nil {
			t.Fatal(err)
		}

		err = localRepo.ReconcileLocalRSLWithRemote(testCtx, remoteName, false)
		assert.Nil(t, err)

		currentRSLTip, err := localRepo.r.GetReference(rsl.Ref)
		if err != nil {
			t.Fatal(err)
		}

		assertLocalAndRemoteRefsMatch(t, localR, remoteR, rsl.Ref)
		assert.NotEqual(t, originalRSLTip, currentRSLTip)

		_, err = localR.GetRemoteURL(fmt.Sprintf("check-remote-%s", remoteName))
		assert.ErrorContains(t, err, "No such remote")

		remoteURL, err := localR.GetRemoteURL(remoteName)
		if err != nil {
			t.Fatal(err)
		}
		assert.Equal(t, gittufTransportPrefix+tmpDir, remoteURL)
	})

	t.Run("remote has no updates for local", func(t *testing.T) {
		tmpDir := t.TempDir()
		remoteR := gitinterface.CreateTestGitRepository(t, tmpDir, false)
		remoteRepo := &Repository{r: newStorer(remoteR)}

		treeBuilder := gitinterface.NewTreeBuilder(remoteR)
		emptyTreeHash, err := treeBuilder.WriteTreeFromEntries(nil)
		if err != nil {
			t.Fatal(err)
		}

		// Simulate remote actions
		if _, err := remoteR.Commit(emptyTreeHash, refName, "Test commit", false); err != nil {
			t.Fatal(err)
		}
		if err := remoteRepo.RecordRSLEntryForReference(testCtx, refName, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}

		// Clone remote repository
		// TODO: this should be handled by the Repository package
		localTmpDir := filepath.Join(os.TempDir(), fmt.Sprintf("local-%s", t.Name()))
		defer os.RemoveAll(localTmpDir) //nolint:errcheck
		localR, err := gitinterface.CloneAndFetchRepository(tmpDir, localTmpDir, refName, []string{rsl.Ref}, true)
		if err != nil {
			t.Fatal(err)
		}
		localRepo := &Repository{r: newStorer(localR)}

		originalRSLTip, err := localRepo.r.GetReference(rsl.Ref)
		if err != nil {
			t.Fatal(err)
		}

		err = localRepo.ReconcileLocalRSLWithRemote(testCtx, remoteName, false)
		assert.Nil(t, err)

		currentRSLTip, err := localRepo.r.GetReference(rsl.Ref)
		if err != nil {
			t.Fatal(err)
		}

		assert.Equal(t, originalRSLTip, currentRSLTip)
	})

	t.Run("local is ahead of remote", func(t *testing.T) {
		tmpDir := t.TempDir()
		remoteR := gitinterface.CreateTestGitRepository(t, tmpDir, false)
		remoteRepo := &Repository{r: newStorer(remoteR)}

		treeBuilder := gitinterface.NewTreeBuilder(remoteR)
		emptyTreeHash, err := treeBuilder.WriteTreeFromEntries(nil)
		if err != nil {
			t.Fatal(err)
		}

		// Simulate remote actions
		if _, err := remoteR.Commit(emptyTreeHash, refName, "Test commit", false); err != nil {
			t.Fatal(err)
		}
		if err := remoteRepo.RecordRSLEntryForReference(testCtx, refName, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}

		// Clone remote repository
		// TODO: this should be handled by the Repository package
		localTmpDir := filepath.Join(os.TempDir(), fmt.Sprintf("local-%s", t.Name()))
		defer os.RemoveAll(localTmpDir) //nolint:errcheck
		localR, err := gitinterface.CloneAndFetchRepository(tmpDir, localTmpDir, refName, []string{rsl.Ref}, true)
		if err != nil {
			t.Fatal(err)
		}
		require.Nil(t, localR.SetGitConfig("user.name", "Jane Doe"))
		require.Nil(t, localR.SetGitConfig("user.email", "jane.doe@example.com"))
		localRepo := &Repository{r: newStorer(localR)}

		// Simulate local actions
		if _, err := localR.Commit(emptyTreeHash, refName, "Test commit", false); err != nil {
			t.Fatal(err)
		}
		if err := localRepo.RecordRSLEntryForReference(testCtx, refName, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}

		originalLocalRSLTip, err := localRepo.r.GetReference(rsl.Ref)
		if err != nil {
			t.Fatal(err)
		}
		originalRemoteRSLTip, err := remoteRepo.r.GetReference(rsl.Ref)
		if err != nil {
			t.Fatal(err)
		}

		err = localRepo.ReconcileLocalRSLWithRemote(testCtx, remoteName, false)
		assert.Nil(t, err)

		currentLocalRSLTip, err := localRepo.r.GetReference(rsl.Ref)
		if err != nil {
			t.Fatal(err)
		}
		currentRemoteRSLTip, err := remoteRepo.r.GetReference(rsl.Ref)
		if err != nil {
			t.Fatal(err)
		}

		// No change to local AND no change to remote
		assert.Equal(t, originalLocalRSLTip, currentLocalRSLTip)
		assert.Equal(t, originalRemoteRSLTip, currentRemoteRSLTip)
	})

	t.Run("remote and local have diverged", func(t *testing.T) {
		tmpDir := t.TempDir()
		remoteR := gitinterface.CreateTestGitRepository(t, tmpDir, false)
		remoteRepo := &Repository{r: newStorer(remoteR)}

		treeBuilder := gitinterface.NewTreeBuilder(remoteR)
		emptyTreeHash, err := treeBuilder.WriteTreeFromEntries(nil)
		if err != nil {
			t.Fatal(err)
		}

		// Simulate remote actions
		if _, err := remoteR.Commit(emptyTreeHash, refName, "Test commit", false); err != nil {
			t.Fatal(err)
		}
		if err := remoteRepo.RecordRSLEntryForReference(testCtx, refName, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}

		// Clone remote repository
		// TODO: this should be handled by the Repository package
		localTmpDir := filepath.Join(os.TempDir(), fmt.Sprintf("local-%s", t.Name()))
		defer os.RemoveAll(localTmpDir) //nolint:errcheck
		localR, err := gitinterface.CloneAndFetchRepository(tmpDir, localTmpDir, refName, []string{rsl.Ref}, true)
		if err != nil {
			t.Fatal(err)
		}
		require.Nil(t, localR.SetGitConfig("user.name", "Jane Doe"))
		require.Nil(t, localR.SetGitConfig("user.email", "jane.doe@example.com"))
		localRepo := &Repository{r: newStorer(localR)}

		// Simulate remote actions
		if _, err := remoteRepo.r.Commit(emptyTreeHash, refName, "Test commit", false); err != nil {
			t.Fatal(err)
		}
		if err := remoteRepo.RecordRSLEntryForReference(testCtx, refName, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}

		// Simulate local actions
		if _, err := localRepo.r.Commit(emptyTreeHash, anotherRefName, "Test commit", false); err != nil {
			t.Fatal(err)
		}
		if err := localRepo.RecordRSLEntryForReference(testCtx, anotherRefName, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}

		originalLocalRSLTip, err := localRepo.r.GetReference(rsl.Ref)
		if err != nil {
			t.Fatal(err)
		}
		originalRemoteRSLTip, err := remoteRepo.r.GetReference(rsl.Ref)
		if err != nil {
			t.Fatal(err)
		}

		err = localRepo.ReconcileLocalRSLWithRemote(testCtx, remoteName, false)
		assert.Nil(t, err)

		currentLocalRSLTip, err := localRepo.r.GetReference(rsl.Ref)
		if err != nil {
			t.Fatal(err)
		}
		currentRemoteRSLTip, err := remoteRepo.r.GetReference(rsl.Ref)
		if err != nil {
			t.Fatal(err)
		}

		// Remote must not have changed
		assert.Equal(t, originalRemoteRSLTip, currentRemoteRSLTip)

		// The current remote tip must be the parent of the current
		// local tip
		currentLocalRSLTipInfo, err := localRepo.r.GetCommitInfo(currentLocalRSLTip)
		if err != nil {
			t.Fatal(err)
		}
		assert.Equal(t, currentRemoteRSLTip, currentLocalRSLTipInfo.ParentIDs[0])

		// The current local tip and original local tip must have same
		// entry ref and target ID
		originalEntry, err := rsl.GetEntry(localRepo.r, originalLocalRSLTip)
		if err != nil {
			t.Fatal(err)
		}
		currentEntry, err := rsl.GetEntry(localRepo.r, currentLocalRSLTip)
		if err != nil {
			t.Fatal(err)
		}

		assert.Equal(t, originalEntry.(*rsl.ReferenceEntry).RefName, currentEntry.(*rsl.ReferenceEntry).RefName)
		assert.Equal(t, originalEntry.(*rsl.ReferenceEntry).TargetID, currentEntry.(*rsl.ReferenceEntry).TargetID)
	})

	t.Run("remote and local have diverged, skip annotation on reapplied entry is preserved", func(t *testing.T) {
		tmpDir := t.TempDir()
		remoteR := gitinterface.CreateTestGitRepository(t, tmpDir, false)
		remoteRepo := &Repository{r: newStorer(remoteR)}

		treeBuilder := gitinterface.NewTreeBuilder(remoteR)
		emptyTreeHash, err := treeBuilder.WriteTreeFromEntries(nil)
		if err != nil {
			t.Fatal(err)
		}

		// Simulate remote actions
		if _, err := remoteR.Commit(emptyTreeHash, refName, "Test commit", false); err != nil {
			t.Fatal(err)
		}
		if err := remoteRepo.RecordRSLEntryForReference(testCtx, refName, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}

		// Clone remote repository
		localTmpDir := filepath.Join(os.TempDir(), fmt.Sprintf("local-%s", t.Name()))
		defer os.RemoveAll(localTmpDir) //nolint:errcheck
		localR, err := gitinterface.CloneAndFetchRepository(tmpDir, localTmpDir, refName, []string{rsl.Ref}, true)
		if err != nil {
			t.Fatal(err)
		}
		require.NoError(t, localR.SetGitConfig("user.name", "Jane Doe"))
		require.NoError(t, localR.SetGitConfig("user.email", "jane.doe@example.com"))
		localRepo := &Repository{r: newStorer(localR)}

		// Simulate remote actions on refName, so local and remote diverge
		// without touching the same ref
		if _, err := remoteRepo.r.Commit(emptyTreeHash, refName, "Test commit", false); err != nil {
			t.Fatal(err)
		}
		if err := remoteRepo.RecordRSLEntryForReference(testCtx, refName, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}

		// Simulate local actions: record an entry for a different ref, then
		// immediately skip it via an annotation
		if _, err := localRepo.r.Commit(emptyTreeHash, anotherRefName, "Test commit", false); err != nil {
			t.Fatal(err)
		}
		if err := localRepo.RecordRSLEntryForReference(testCtx, anotherRefName, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}

		skippedEntryID, err := localRepo.r.GetReference(rsl.Ref)
		if err != nil {
			t.Fatal(err)
		}

		if err := localRepo.RecordRSLAnnotation(testCtx, []string{skippedEntryID.String()}, true, "skip bad entry", false, rslopts.WithAnnotateLocalOnly()); err != nil {
			t.Fatal(err)
		}

		// Sanity check: prior to reconciliation, the entry is skipped
		latestBefore, annotationsBefore, err := rsl.GetLatestReferenceUpdaterEntry(localRepo.r, rsl.ForReference(anotherRefName))
		if err != nil {
			t.Fatal(err)
		}
		require.Equal(t, skippedEntryID, latestBefore.GetID())
		require.True(t, latestBefore.(*rsl.ReferenceEntry).SkippedBy(annotationsBefore))

		err = localRepo.ReconcileLocalRSLWithRemote(testCtx, remoteName, false)
		assert.NoError(t, err)

		// After reconciliation, the reapplied entry (which now has a
		// different ID) must still be marked as skipped by the reapplied
		// annotation
		latestAfter, annotationsAfter, err := rsl.GetLatestReferenceUpdaterEntry(localRepo.r, rsl.ForReference(anotherRefName))
		if err != nil {
			t.Fatal(err)
		}
		assert.NotEqual(t, skippedEntryID, latestAfter.GetID(), "test is invalid if entry's ID didn't change on reapply")
		assert.True(t, latestAfter.(*rsl.ReferenceEntry).SkippedBy(annotationsAfter), "skip annotation must still apply to the reapplied entry")
	})

	t.Run("remote and local have diverged, annotation separated from its target is preserved", func(t *testing.T) {
		tmpDir := t.TempDir()
		remoteR := gitinterface.CreateTestGitRepository(t, tmpDir, false)
		remoteRepo := &Repository{r: newStorer(remoteR)}

		treeBuilder := gitinterface.NewTreeBuilder(remoteR)
		emptyTreeHash, err := treeBuilder.WriteTreeFromEntries(nil)
		if err != nil {
			t.Fatal(err)
		}

		// Simulate remote actions
		if _, err := remoteR.Commit(emptyTreeHash, refName, "Test commit", false); err != nil {
			t.Fatal(err)
		}
		if err := remoteRepo.RecordRSLEntryForReference(testCtx, refName, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}

		// Clone remote repository
		localTmpDir := filepath.Join(os.TempDir(), fmt.Sprintf("local-%s", t.Name()))
		defer os.RemoveAll(localTmpDir) //nolint:errcheck
		localR, err := gitinterface.CloneAndFetchRepository(tmpDir, localTmpDir, refName, []string{rsl.Ref}, true)
		if err != nil {
			t.Fatal(err)
		}
		require.NoError(t, localR.SetGitConfig("user.name", "Jane Doe"))
		require.NoError(t, localR.SetGitConfig("user.email", "jane.doe@example.com"))
		localRepo := &Repository{r: newStorer(localR)}

		// Simulate remote actions on refName, so local and remote diverge
		// without touching the same ref
		if _, err := remoteRepo.r.Commit(emptyTreeHash, refName, "Test commit", false); err != nil {
			t.Fatal(err)
		}
		if err := remoteRepo.RecordRSLEntryForReference(testCtx, refName, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}

		// Simulate local actions: record an entry for a different ref...
		if _, err := localRepo.r.Commit(emptyTreeHash, anotherRefName, "Test commit", false); err != nil {
			t.Fatal(err)
		}
		if err := localRepo.RecordRSLEntryForReference(testCtx, anotherRefName, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}
		annotatedEntryID, err := localRepo.r.GetReference(rsl.Ref)
		if err != nil {
			t.Fatal(err)
		}

		// ...then record one more, unrelated entry before annotating the
		// first one, so the annotation is not immediately adjacent to its
		// target in the RSL
		if _, err := localRepo.r.Commit(emptyTreeHash, anotherRefName, "Test commit 2", false); err != nil {
			t.Fatal(err)
		}
		if err := localRepo.RecordRSLEntryForReference(testCtx, anotherRefName, false, rslopts.WithRecordLocalOnly(), rslopts.WithSkipCheckForDuplicateEntry()); err != nil {
			t.Fatal(err)
		}

		// Not a skip, just informational
		if err := localRepo.RecordRSLAnnotation(testCtx, []string{annotatedEntryID.String()}, false, "informational note", false, rslopts.WithAnnotateLocalOnly()); err != nil {
			t.Fatal(err)
		}

		err = localRepo.ReconcileLocalRSLWithRemote(testCtx, remoteName, false)
		assert.NoError(t, err)

		// Walk the reconciled RSL for anotherRefName and confirm the
		// reapplied annotation refers to the reapplied entry it originally
		// annotated, using the entry's new ID rather than the stale one
		firstEntry, _, err := rsl.GetFirstReferenceUpdaterEntryForRef(localRepo.r, anotherRefName)
		if err != nil {
			t.Fatal(err)
		}
		lastEntry, _, err := rsl.GetLatestReferenceUpdaterEntry(localRepo.r, rsl.ForReference(anotherRefName))
		if err != nil {
			t.Fatal(err)
		}
		entries, annotationMap, err := rsl.GetReferenceUpdaterEntriesInRangeForRef(localRepo.r, firstEntry.GetID(), lastEntry.GetID(), anotherRefName)
		if err != nil {
			t.Fatal(err)
		}
		require.Len(t, entries, 2)

		reapplyingEntryID := entries[0].GetID()
		assert.NotEqual(t, annotatedEntryID, reapplyingEntryID, "test is invalid if entry's ID didn't change on reapply")

		annotations, has := annotationMap[reapplyingEntryID.String()]
		require.True(t, has, "reapplied annotation must still refer to the reapplied entry")
		require.Len(t, annotations, 1)
		assert.Equal(t, "informational note", annotations[0].Message)
	})

	t.Run("remote and local have diverged but modify same ref", func(t *testing.T) {
		tmpDir := t.TempDir()
		remoteR := gitinterface.CreateTestGitRepository(t, tmpDir, false)
		remoteRepo := &Repository{r: newStorer(remoteR)}

		treeBuilder := gitinterface.NewTreeBuilder(remoteR)
		emptyTreeHash, err := treeBuilder.WriteTreeFromEntries(nil)
		if err != nil {
			t.Fatal(err)
		}

		// Simulate remote actions
		if _, err := remoteR.Commit(emptyTreeHash, refName, "Test commit", false); err != nil {
			t.Fatal(err)
		}
		if err := remoteRepo.RecordRSLEntryForReference(testCtx, refName, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}

		// Clone remote repository
		// TODO: this should be handled by the Repository package
		localTmpDir := filepath.Join(os.TempDir(), fmt.Sprintf("local-%s", t.Name()))
		defer os.RemoveAll(localTmpDir) //nolint:errcheck
		localR, err := gitinterface.CloneAndFetchRepository(tmpDir, localTmpDir, refName, []string{rsl.Ref}, true)
		if err != nil {
			t.Fatal(err)
		}
		require.Nil(t, localR.SetGitConfig("user.name", "Jane Doe"))
		require.Nil(t, localR.SetGitConfig("user.email", "jane.doe@example.com"))
		localRepo := &Repository{r: newStorer(localR)}

		// Simulate remote actions
		if _, err := remoteRepo.r.Commit(emptyTreeHash, refName, "Test commit", false); err != nil {
			t.Fatal(err)
		}
		if err := remoteRepo.RecordRSLEntryForReference(testCtx, refName, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}

		// Simulate local actions -- NOT anotherRefname here
		if _, err := localRepo.r.Commit(emptyTreeHash, refName, "Test commit", false); err != nil {
			t.Fatal(err)
		}
		if err := localRepo.RecordRSLEntryForReference(testCtx, refName, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}

		originalLocalRSLTip, err := localRepo.r.GetReference(rsl.Ref)
		if err != nil {
			t.Fatal(err)
		}
		originalRemoteRSLTip, err := remoteRepo.r.GetReference(rsl.Ref)
		if err != nil {
			t.Fatal(err)
		}

		err = localRepo.ReconcileLocalRSLWithRemote(testCtx, remoteName, false)
		assert.ErrorContains(t, err, "changes to the same ref")

		currentLocalRSLTip, err := localRepo.r.GetReference(rsl.Ref)
		if err != nil {
			t.Fatal(err)
		}
		currentRemoteRSLTip, err := remoteRepo.r.GetReference(rsl.Ref)
		if err != nil {
			t.Fatal(err)
		}

		// Neither RSL should have changed
		assert.Equal(t, originalRemoteRSLTip, currentRemoteRSLTip)
		assert.Equal(t, originalLocalRSLTip, currentLocalRSLTip)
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

		err = nr.ReconcileLocalRSLWithRemote(testCtx, remoteName, true)
		assert.ErrorIs(t, err, gitinterface.ErrSigningKeyNotSpecified)
	})
}

func TestSync(t *testing.T) {
	remoteName := "origin"
	refName := "refs/heads/main"

	t.Run("local and remote are identical", func(t *testing.T) {
		tmpDir := t.TempDir()
		remoteR := gitinterface.CreateTestGitRepository(t, tmpDir, true)
		remoteRepo := &Repository{r: newStorer(remoteR)}

		treeBuilder := gitinterface.NewTreeBuilder(remoteR)
		emptyTreeHash, err := treeBuilder.WriteTreeFromEntries(nil)
		if err != nil {
			t.Fatal(err)
		}

		// Simulate remote actions
		if _, err := remoteR.Commit(emptyTreeHash, refName, "Test commit", false); err != nil {
			t.Fatal(err)
		}
		if err := remoteRepo.RecordRSLEntryForReference(testCtx, refName, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}

		// Clone remote repository
		localTmpDir := filepath.Join(os.TempDir(), fmt.Sprintf("local-%s", t.Name()))
		defer os.RemoveAll(localTmpDir) //nolint:errcheck
		localR, err := gitinterface.CloneAndFetchRepository(tmpDir, localTmpDir, refName, []string{rsl.Ref}, true)
		if err != nil {
			t.Fatal(err)
		}
		require.Nil(t, localR.SetGitConfig("user.name", "Jane Doe"))
		require.Nil(t, localR.SetGitConfig("user.email", "jane.doe@example.com"))
		localRepo := &Repository{r: newStorer(localR)}

		assertLocalAndRemoteRefsMatch(t, localR, remoteR, rsl.Ref)

		divergedRefs, err := localRepo.Sync(testCtx, remoteName, false, false)
		assert.Nil(t, err)
		assert.Empty(t, divergedRefs)
	})

	t.Run("remote uses gittuf transport prefix", func(t *testing.T) {
		tmpDir := t.TempDir()
		remoteR := gitinterface.CreateTestGitRepository(t, tmpDir, true)
		remoteRepo := &Repository{r: newStorer(remoteR)}

		treeBuilder := gitinterface.NewTreeBuilder(remoteR)
		emptyTreeHash, err := treeBuilder.WriteTreeFromEntries(nil)
		if err != nil {
			t.Fatal(err)
		}

		if _, err := remoteR.Commit(emptyTreeHash, refName, "Test commit", false); err != nil {
			t.Fatal(err)
		}
		if err := remoteRepo.RecordRSLEntryForReference(testCtx, refName, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}

		localTmpDir := filepath.Join(os.TempDir(), fmt.Sprintf("local-%s", t.Name()))
		defer os.RemoveAll(localTmpDir) //nolint:errcheck
		localR, err := gitinterface.CloneAndFetchRepository(tmpDir, localTmpDir, refName, []string{rsl.Ref}, true)
		if err != nil {
			t.Fatal(err)
		}
		require.Nil(t, localR.SetGitConfig("user.name", "Jane Doe"))
		require.Nil(t, localR.SetGitConfig("user.email", "jane.doe@example.com"))
		if err := localR.RemoveRemote(remoteName); err != nil {
			t.Fatal(err)
		}
		if err := localR.AddRemote(remoteName, gittufTransportPrefix+tmpDir); err != nil {
			t.Fatal(err)
		}
		localRepo := &Repository{r: newStorer(localR)}

		divergedRefs, err := localRepo.Sync(testCtx, remoteName, false, false)
		assert.Nil(t, err)
		assert.Empty(t, divergedRefs)

		_, err = localR.GetRemoteURL(fmt.Sprintf("check-remote-%s", remoteName))
		assert.ErrorContains(t, err, "No such remote")

		remoteURL, err := localR.GetRemoteURL(remoteName)
		if err != nil {
			t.Fatal(err)
		}
		assert.Equal(t, gittufTransportPrefix+tmpDir, remoteURL)
		assertLocalAndRemoteRefsMatch(t, localR, remoteR, rsl.Ref)
	})

	t.Run("local is strictly ahead of remote", func(t *testing.T) {
		tmpDir := t.TempDir()
		remoteR := gitinterface.CreateTestGitRepository(t, tmpDir, true)
		remoteRepo := &Repository{r: newStorer(remoteR)}

		treeBuilder := gitinterface.NewTreeBuilder(remoteR)
		emptyTreeHash, err := treeBuilder.WriteTreeFromEntries(nil)
		if err != nil {
			t.Fatal(err)
		}

		// Simulate remote actions
		if _, err := remoteR.Commit(emptyTreeHash, refName, "Test commit", false); err != nil {
			t.Fatal(err)
		}
		if err := remoteRepo.RecordRSLEntryForReference(testCtx, refName, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}

		// Clone remote repository
		localTmpDir := filepath.Join(os.TempDir(), fmt.Sprintf("local-%s", t.Name()))
		defer os.RemoveAll(localTmpDir) //nolint:errcheck
		localR, err := gitinterface.CloneAndFetchRepository(tmpDir, localTmpDir, refName, []string{rsl.Ref}, true)
		if err != nil {
			t.Fatal(err)
		}
		require.Nil(t, localR.SetGitConfig("user.name", "Jane Doe"))
		require.Nil(t, localR.SetGitConfig("user.email", "jane.doe@example.com"))
		localRepo := &Repository{r: newStorer(localR)}

		assertLocalAndRemoteRefsMatch(t, localR, remoteR, rsl.Ref)

		// Simulate local actions
		if _, err := localRepo.r.Commit(emptyTreeHash, refName, "Test commit", false); err != nil {
			t.Fatal(err)
		}
		if err := localRepo.RecordRSLEntryForReference(testCtx, refName, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}

		originalRSLTip, err := remoteRepo.r.GetReference(rsl.Ref)
		if err != nil {
			t.Fatal(err)
		}

		divergedRefs, err := localRepo.Sync(testCtx, remoteName, false, false)
		assert.Nil(t, err)
		assert.Empty(t, divergedRefs)

		currentRSLTip, err := remoteRepo.r.GetReference(rsl.Ref)
		if err != nil {
			t.Fatal(err)
		}

		// Remote RSL must now be updated to match local
		assertLocalAndRemoteRefsMatch(t, localR, remoteR, rsl.Ref)
		assertLocalAndRemoteRefsMatch(t, localR, remoteR, refName)
		assert.NotEqual(t, originalRSLTip, currentRSLTip)
	})

	t.Run("local is strictly behind remote", func(t *testing.T) {
		tmpDir := t.TempDir()
		remoteR := gitinterface.CreateTestGitRepository(t, tmpDir, false)
		remoteRepo := &Repository{r: newStorer(remoteR)}

		treeBuilder := gitinterface.NewTreeBuilder(remoteR)
		emptyTreeHash, err := treeBuilder.WriteTreeFromEntries(nil)
		if err != nil {
			t.Fatal(err)
		}

		// Simulate remote actions
		if _, err := remoteR.Commit(emptyTreeHash, refName, "Test commit", false); err != nil {
			t.Fatal(err)
		}
		if err := remoteRepo.RecordRSLEntryForReference(testCtx, refName, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}

		// Clone remote repository
		localTmpDir := filepath.Join(os.TempDir(), fmt.Sprintf("local-%s", t.Name()))
		defer os.RemoveAll(localTmpDir) //nolint:errcheck
		localR, err := gitinterface.CloneAndFetchRepository(tmpDir, localTmpDir, refName, []string{rsl.Ref}, true)
		if err != nil {
			t.Fatal(err)
		}
		require.Nil(t, localR.SetGitConfig("user.name", "Jane Doe"))
		require.Nil(t, localR.SetGitConfig("user.email", "jane.doe@example.com"))
		localRepo := &Repository{r: newStorer(localR)}

		assertLocalAndRemoteRefsMatch(t, localR, remoteR, rsl.Ref)

		// Simulate more remote actions
		if _, err := remoteRepo.r.Commit(emptyTreeHash, refName, "Test commit", false); err != nil {
			t.Fatal(err)
		}
		if err := remoteRepo.RecordRSLEntryForReference(testCtx, refName, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}

		originalRSLTip, err := localRepo.r.GetReference(rsl.Ref)
		if err != nil {
			t.Fatal(err)
		}

		divergedRefs, err := localRepo.Sync(testCtx, remoteName, false, false)
		assert.Nil(t, err)
		assert.Empty(t, divergedRefs)

		currentRSLTip, err := localRepo.r.GetReference(rsl.Ref)
		if err != nil {
			t.Fatal(err)
		}

		// Local RSL must now be updated to match remote
		assertLocalAndRemoteRefsMatch(t, localR, remoteR, rsl.Ref)
		assertLocalAndRemoteRefsMatch(t, localR, remoteR, refName)
		assert.NotEqual(t, originalRSLTip, currentRSLTip)
	})

	t.Run("local is strictly ahead of remote with propagation entry", func(t *testing.T) {
		propagatedRefName := "refs/heads/propagated"

		tmpDir := t.TempDir()
		remoteR := gitinterface.CreateTestGitRepository(t, tmpDir, true)
		remoteRepo := &Repository{r: newStorer(remoteR)}

		treeBuilder := gitinterface.NewTreeBuilder(remoteR)
		emptyTreeHash, err := treeBuilder.WriteTreeFromEntries(nil)
		if err != nil {
			t.Fatal(err)
		}

		// Simulate remote actions
		if _, err := remoteR.Commit(emptyTreeHash, refName, "Test commit", false); err != nil {
			t.Fatal(err)
		}
		if err := remoteRepo.RecordRSLEntryForReference(testCtx, refName, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}

		// Clone remote repository
		localTmpDir := filepath.Join(os.TempDir(), fmt.Sprintf("local-%s", t.Name()))
		defer os.RemoveAll(localTmpDir) //nolint:errcheck
		localR, err := gitinterface.CloneAndFetchRepository(tmpDir, localTmpDir, refName, []string{rsl.Ref}, true)
		if err != nil {
			t.Fatal(err)
		}
		require.NoError(t, localR.SetGitConfig("user.name", "Jane Doe"))
		require.NoError(t, localR.SetGitConfig("user.email", "jane.doe@example.com"))
		localRepo := &Repository{r: newStorer(localR)}

		// Simulate local propagation into a ref that the remote doesn't have
		propagatedCommitID, err := localRepo.r.Commit(emptyTreeHash, propagatedRefName, "Propagated commit", false)
		if err != nil {
			t.Fatal(err)
		}
		upstreamEntryID, err := localRepo.r.GetReference(rsl.Ref)
		if err != nil {
			t.Fatal(err)
		}
		if err := rsl.NewPropagationEntry(propagatedRefName, propagatedCommitID, "https://example.com/upstream", upstreamEntryID).Commit(localRepo.r, false); err != nil {
			t.Fatal(err)
		}

		divergedRefs, err := localRepo.Sync(testCtx, remoteName, false, false)
		assert.NoError(t, err)
		assert.Empty(t, divergedRefs)

		// Remote must have both the RSL and the propagated ref
		assertLocalAndRemoteRefsMatch(t, localR, remoteR, rsl.Ref)
		assertLocalAndRemoteRefsMatch(t, localR, remoteR, propagatedRefName)
	})

	t.Run("local is strictly behind remote with propagation entry", func(t *testing.T) {
		tmpDir := t.TempDir()
		remoteR := gitinterface.CreateTestGitRepository(t, tmpDir, false)
		remoteRepo := &Repository{r: newStorer(remoteR)}

		treeBuilder := gitinterface.NewTreeBuilder(remoteR)
		emptyTreeHash, err := treeBuilder.WriteTreeFromEntries(nil)
		if err != nil {
			t.Fatal(err)
		}

		// Simulate remote actions
		if _, err := remoteR.Commit(emptyTreeHash, refName, "Test commit", false); err != nil {
			t.Fatal(err)
		}
		if err := remoteRepo.RecordRSLEntryForReference(testCtx, refName, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}

		// Clone remote repository
		localTmpDir := filepath.Join(os.TempDir(), fmt.Sprintf("local-%s", t.Name()))
		defer os.RemoveAll(localTmpDir) //nolint:errcheck
		localR, err := gitinterface.CloneAndFetchRepository(tmpDir, localTmpDir, refName, []string{rsl.Ref}, true)
		if err != nil {
			t.Fatal(err)
		}
		require.NoError(t, localR.SetGitConfig("user.name", "Jane Doe"))
		require.NoError(t, localR.SetGitConfig("user.email", "jane.doe@example.com"))
		localRepo := &Repository{r: newStorer(localR)}

		// Simulate propagation on the remote
		propagatedCommitID, err := remoteRepo.r.Commit(emptyTreeHash, refName, "Propagated commit", false)
		if err != nil {
			t.Fatal(err)
		}
		upstreamEntryID, err := remoteRepo.r.GetReference(rsl.Ref)
		if err != nil {
			t.Fatal(err)
		}
		if err := rsl.NewPropagationEntry(refName, propagatedCommitID, "https://example.com/upstream", upstreamEntryID).Commit(remoteRepo.r, false); err != nil {
			t.Fatal(err)
		}

		divergedRefs, err := localRepo.Sync(testCtx, remoteName, false, false)
		assert.NoError(t, err)
		assert.Empty(t, divergedRefs)

		// Local ref must be updated to the propagated commit
		assertLocalAndRemoteRefsMatch(t, localR, remoteR, rsl.Ref)
		assertLocalAndRemoteRefsMatch(t, localR, remoteR, refName)
	})

	t.Run("local RSL has diverged, not allowed to overwrite", func(t *testing.T) {
		tmpDir := t.TempDir()
		remoteR := gitinterface.CreateTestGitRepository(t, tmpDir, false)
		remoteRepo := &Repository{r: newStorer(remoteR)}

		treeBuilder := gitinterface.NewTreeBuilder(remoteR)
		emptyTreeHash, err := treeBuilder.WriteTreeFromEntries(nil)
		if err != nil {
			t.Fatal(err)
		}

		// Simulate remote actions
		if _, err := remoteR.Commit(emptyTreeHash, refName, "Test commit", false); err != nil {
			t.Fatal(err)
		}
		if err := remoteRepo.RecordRSLEntryForReference(testCtx, refName, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}

		// Clone remote repository
		localTmpDir := filepath.Join(os.TempDir(), fmt.Sprintf("local-%s", t.Name()))
		defer os.RemoveAll(localTmpDir) //nolint:errcheck
		localR, err := gitinterface.CloneAndFetchRepository(tmpDir, localTmpDir, refName, []string{rsl.Ref}, true)
		if err != nil {
			t.Fatal(err)
		}
		require.Nil(t, localR.SetGitConfig("user.name", "Jane Doe"))
		require.Nil(t, localR.SetGitConfig("user.email", "jane.doe@example.com"))
		localRepo := &Repository{r: newStorer(localR)}

		assertLocalAndRemoteRefsMatch(t, localR, remoteR, rsl.Ref)

		// Simulate more remote actions
		if _, err := remoteRepo.r.Commit(emptyTreeHash, refName, "Test commit", false); err != nil {
			t.Fatal(err)
		}
		if err := remoteRepo.RecordRSLEntryForReference(testCtx, refName, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}

		// Simulate local actions
		if _, err := localRepo.r.Commit(emptyTreeHash, refName, "Local test commit", false); err != nil {
			t.Fatal(err)
		}
		if err := localRepo.RecordRSLEntryForReference(testCtx, refName, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}

		divergedRefs, err := localRepo.Sync(testCtx, remoteName, false, false)
		assert.ErrorIs(t, err, ErrDivergedRefs)
		assert.Contains(t, divergedRefs, rsl.Ref)
	})

	t.Run("local ref (not RSL) has diverged, not allowed to overwrite", func(t *testing.T) {
		tmpDir := t.TempDir()
		remoteR := gitinterface.CreateTestGitRepository(t, tmpDir, false)
		remoteRepo := &Repository{r: newStorer(remoteR)}

		treeBuilder := gitinterface.NewTreeBuilder(remoteR)
		emptyTreeHash, err := treeBuilder.WriteTreeFromEntries(nil)
		if err != nil {
			t.Fatal(err)
		}

		// Simulate remote actions
		if _, err := remoteR.Commit(emptyTreeHash, refName, "Test commit", false); err != nil {
			t.Fatal(err)
		}
		if err := remoteRepo.RecordRSLEntryForReference(testCtx, refName, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}

		// Clone remote repository
		localTmpDir := filepath.Join(os.TempDir(), fmt.Sprintf("local-%s", t.Name()))
		defer os.RemoveAll(localTmpDir) //nolint:errcheck
		localR, err := gitinterface.CloneAndFetchRepository(tmpDir, localTmpDir, refName, []string{rsl.Ref}, true)
		if err != nil {
			t.Fatal(err)
		}
		require.Nil(t, localR.SetGitConfig("user.name", "Jane Doe"))
		require.Nil(t, localR.SetGitConfig("user.email", "jane.doe@example.com"))
		localRepo := &Repository{r: newStorer(localR)}

		assertLocalAndRemoteRefsMatch(t, localR, remoteR, rsl.Ref)

		// Simulate more remote actions
		if _, err := remoteRepo.r.Commit(emptyTreeHash, refName, "Test commit", false); err != nil {
			t.Fatal(err)
		}
		if err := remoteRepo.RecordRSLEntryForReference(testCtx, refName, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}

		// Simulate local actions
		if _, err := localRepo.r.Commit(emptyTreeHash, refName, "Local test commit", false); err != nil {
			t.Fatal(err)
		}

		divergedRefs, err := localRepo.Sync(testCtx, remoteName, false, false)
		assert.ErrorIs(t, err, ErrDivergedRefs)
		assert.Contains(t, divergedRefs, refName)
	})

	t.Run("local RSL has diverged, allowed to overwrite", func(t *testing.T) {
		tmpDir := t.TempDir()
		remoteR := gitinterface.CreateTestGitRepository(t, tmpDir, false)
		remoteRepo := &Repository{r: newStorer(remoteR)}

		treeBuilder := gitinterface.NewTreeBuilder(remoteR)
		emptyTreeHash, err := treeBuilder.WriteTreeFromEntries(nil)
		if err != nil {
			t.Fatal(err)
		}

		// Simulate remote actions
		if _, err := remoteR.Commit(emptyTreeHash, refName, "Test commit", false); err != nil {
			t.Fatal(err)
		}
		if err := remoteRepo.RecordRSLEntryForReference(testCtx, refName, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}

		// Clone remote repository
		localTmpDir := filepath.Join(os.TempDir(), fmt.Sprintf("local-%s", t.Name()))
		defer os.RemoveAll(localTmpDir) //nolint:errcheck
		localR, err := gitinterface.CloneAndFetchRepository(tmpDir, localTmpDir, refName, []string{rsl.Ref}, true)
		if err != nil {
			t.Fatal(err)
		}
		require.Nil(t, localR.SetGitConfig("user.name", "Jane Doe"))
		require.Nil(t, localR.SetGitConfig("user.email", "jane.doe@example.com"))
		localRepo := &Repository{r: newStorer(localR)}

		assertLocalAndRemoteRefsMatch(t, localR, remoteR, rsl.Ref)

		// Simulate more remote actions
		if _, err := remoteRepo.r.Commit(emptyTreeHash, refName, "Test commit", false); err != nil {
			t.Fatal(err)
		}
		if err := remoteRepo.RecordRSLEntryForReference(testCtx, refName, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}

		// Simulate local actions
		if _, err := localRepo.r.Commit(emptyTreeHash, refName, "Local test commit", false); err != nil {
			t.Fatal(err)
		}
		if err := localRepo.RecordRSLEntryForReference(testCtx, refName, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}

		divergedRefs, err := localRepo.Sync(testCtx, remoteName, true, false)
		assert.Nil(t, err)
		assert.Empty(t, divergedRefs)

		// Local RSL must now be updated to match remote
		assertLocalAndRemoteRefsMatch(t, localR, remoteR, rsl.Ref)
		assertLocalAndRemoteRefsMatch(t, localR, remoteR, refName)
	})

	t.Run("local ref (not RSL) has diverged, allowed to overwrite", func(t *testing.T) {
		tmpDir := t.TempDir()
		remoteR := gitinterface.CreateTestGitRepository(t, tmpDir, false)
		remoteRepo := &Repository{r: newStorer(remoteR)}

		treeBuilder := gitinterface.NewTreeBuilder(remoteR)
		emptyTreeHash, err := treeBuilder.WriteTreeFromEntries(nil)
		if err != nil {
			t.Fatal(err)
		}

		// Simulate remote actions
		if _, err := remoteR.Commit(emptyTreeHash, refName, "Test commit", false); err != nil {
			t.Fatal(err)
		}
		if err := remoteRepo.RecordRSLEntryForReference(testCtx, refName, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}

		// Clone remote repository
		localTmpDir := filepath.Join(os.TempDir(), fmt.Sprintf("local-%s", t.Name()))
		defer os.RemoveAll(localTmpDir) //nolint:errcheck
		localR, err := gitinterface.CloneAndFetchRepository(tmpDir, localTmpDir, refName, []string{rsl.Ref}, true)
		if err != nil {
			t.Fatal(err)
		}
		require.Nil(t, localR.SetGitConfig("user.name", "Jane Doe"))
		require.Nil(t, localR.SetGitConfig("user.email", "jane.doe@example.com"))
		localRepo := &Repository{r: newStorer(localR)}

		assertLocalAndRemoteRefsMatch(t, localR, remoteR, rsl.Ref)

		// Simulate more remote actions
		if _, err := remoteRepo.r.Commit(emptyTreeHash, refName, "Test commit", false); err != nil {
			t.Fatal(err)
		}
		if err := remoteRepo.RecordRSLEntryForReference(testCtx, refName, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}

		// Simulate local actions
		if _, err := localRepo.r.Commit(emptyTreeHash, refName, "Local test commit", false); err != nil {
			t.Fatal(err)
		}

		divergedRefs, err := localRepo.Sync(testCtx, remoteName, true, false)
		assert.Nil(t, err)
		assert.Empty(t, divergedRefs)

		// Local RSL must now be updated to match remote
		assertLocalAndRemoteRefsMatch(t, localR, remoteR, rsl.Ref)
		assertLocalAndRemoteRefsMatch(t, localR, remoteR, refName)
	})
}

func TestPushRSL(t *testing.T) {
	remoteName := "origin"

	t.Run("successful push", func(t *testing.T) {
		remoteTmpDir := t.TempDir()
		remoteRepoR := gitinterface.CreateTestGitRepository(t, remoteTmpDir, false)

		localRepo := createTestRepositoryWithPolicy(t, "")
		if err := localRepo.r.CreateRemote(remoteName, remoteTmpDir); err != nil {
			t.Fatal(err)
		}

		err := localRepo.PushRSL(remoteName)
		assert.Nil(t, err)

		assertLocalAndRemoteRefsMatch(t, localRepo.r, remoteRepoR, rsl.Ref)

		// No updates, successful push
		err = localRepo.PushRSL(remoteName)
		assert.Nil(t, err)
	})

	t.Run("divergent RSLs, unsuccessful push", func(t *testing.T) {
		remoteTmpDir := t.TempDir()
		remoteRepoR := gitinterface.CreateTestGitRepository(t, remoteTmpDir, false)

		if err := rsl.NewReferenceEntry(policy.PolicyRef, gitinterface.ZeroHash).Commit(remoteRepoR, false); err != nil {
			t.Fatal(err)
		}

		localRepo := createTestRepositoryWithPolicy(t, "")
		if err := localRepo.r.CreateRemote(remoteName, remoteTmpDir); err != nil {
			t.Fatal(err)
		}

		err := localRepo.PushRSL(remoteName)
		assert.ErrorIs(t, err, ErrPushingRSL)
	})
}

func TestPullRSL(t *testing.T) {
	remoteName := "origin"

	t.Run("successful pull", func(t *testing.T) {
		remoteTmpDir := t.TempDir()
		remoteRepo := createTestRepositoryWithPolicy(t, remoteTmpDir)

		localTmpDir := t.TempDir()
		localRepoR := gitinterface.CreateTestGitRepository(t, localTmpDir, false)
		localRepo := &Repository{r: newStorer(localRepoR)}
		if err := localRepo.r.CreateRemote(remoteName, remoteTmpDir); err != nil {
			t.Fatal(err)
		}

		err := localRepo.PullRSL(remoteName)
		assert.Nil(t, err)

		assertLocalAndRemoteRefsMatch(t, localRepo.r, remoteRepo.r, rsl.Ref)

		// No updates, successful pull
		err = localRepo.PullRSL(remoteName)
		assert.Nil(t, err)
	})

	t.Run("divergent RSLs, unsuccessful pull", func(t *testing.T) {
		remoteTmpDir := t.TempDir()
		createTestRepositoryWithPolicy(t, remoteTmpDir)

		localTmpDir := t.TempDir()
		localRepoR := gitinterface.CreateTestGitRepository(t, localTmpDir, false)
		localRepo := &Repository{r: newStorer(localRepoR)}
		if err := localRepo.r.CreateRemote(remoteName, remoteTmpDir); err != nil {
			t.Fatal(err)
		}

		if err := rsl.NewReferenceEntry(policy.PolicyRef, gitinterface.ZeroHash).Commit(localRepo.r, false); err != nil {
			t.Fatal(err)
		}

		err := localRepo.PullRSL(remoteName)
		assert.ErrorIs(t, err, ErrPullingRSL)
	})
}

func TestPropagateChangesFromUpstreamRepositories(t *testing.T) {
	t.Setenv(dev.DevModeKey, "1")

	t.Run("single upstream repo", func(t *testing.T) {
		// Create upstreamRepo
		upstreamRepoLocation := t.TempDir()
		upstreamRepo := createTestRepositoryWithRoot(t, upstreamRepoLocation)

		downstreamRepoLocation := t.TempDir()
		downstreamRepo := createTestRepositoryWithRoot(t, downstreamRepoLocation)

		signer := setupSSHKeysForSigning(t, rootKeyBytes, rootPubKeyBytes)
		refName := "refs/heads/main"
		localPath := "upstream"
		if err := downstreamRepo.AddPropagationDirective(testCtx, signer, "test", upstreamRepoLocation, refName, "", refName, localPath, false); err != nil {
			t.Fatal(err)
		}
		if err := downstreamRepo.StagePolicy(testCtx, "", true, false); err != nil {
			t.Fatal(err)
		}
		if err := downstreamRepo.ApplyPolicy(testCtx, "", true, false); err != nil {
			t.Fatal(err)
		}

		err := downstreamRepo.PropagateChangesFromUpstreamRepositories(testCtx, false)
		assert.NotNil(t, err) // TODO: upstream doesn't have main at all

		// Add things to upstreamRepo
		blobAID, err := upstreamRepo.r.WriteBlob([]byte("a"))
		if err != nil {
			t.Fatal(err)
		}

		blobBID, err := upstreamRepo.r.WriteBlob([]byte("b"))
		if err != nil {
			t.Fatal(err)
		}

		upstreamTreeBuilder := gitinterface.NewTreeBuilder(upstreamRepo.r.Repository)
		upstreamRootTreeID, err := upstreamTreeBuilder.WriteTreeFromEntries([]gitinterface.TreeEntry{
			gitinterface.NewEntryBlob("a", blobAID),
			gitinterface.NewEntryBlob("b", blobBID),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := upstreamRepo.r.Commit(upstreamRootTreeID, refName, "Initial commit\n", false); err != nil {
			t.Fatal(err)
		}
		if err := upstreamRepo.RecordRSLEntryForReference(testCtx, refName, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}
		upstreamEntry, err := rsl.GetLatestEntry(upstreamRepo.r)
		if err != nil {
			t.Fatal(err)
		}

		err = downstreamRepo.PropagateChangesFromUpstreamRepositories(testCtx, false)
		// TODO: should propagation result in a new local ref?
		assert.ErrorIs(t, err, gitinterface.ErrReferenceNotFound)

		// Add things to downstreamRepo
		blobAID, err = downstreamRepo.r.WriteBlob([]byte("a"))
		if err != nil {
			t.Fatal(err)
		}

		blobBID, err = downstreamRepo.r.WriteBlob([]byte("b"))
		if err != nil {
			t.Fatal(err)
		}

		downstreamTreeBuilder := gitinterface.NewTreeBuilder(downstreamRepo.r.Repository)
		downstreamRootTreeID, err := downstreamTreeBuilder.WriteTreeFromEntries([]gitinterface.TreeEntry{
			gitinterface.NewEntryBlob("a", blobAID),
			gitinterface.NewEntryBlob("foo/b", blobBID),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := downstreamRepo.r.Commit(downstreamRootTreeID, refName, "Initial commit\n", false); err != nil {
			t.Fatal(err)
		}
		if err := downstreamRepo.RecordRSLEntryForReference(testCtx, refName, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}

		err = downstreamRepo.PropagateChangesFromUpstreamRepositories(testCtx, false)
		assert.Nil(t, err)

		latestEntry, err := rsl.GetLatestEntry(downstreamRepo.r)
		if err != nil {
			t.Fatal(err)
		}
		propagationEntry, isPropagationEntry := latestEntry.(*rsl.PropagationEntry)
		if !isPropagationEntry {
			t.Fatal("unexpected entry type in downstream repo")
		}
		assert.Equal(t, upstreamRepoLocation, propagationEntry.UpstreamRepository)
		assert.Equal(t, upstreamEntry.GetID(), propagationEntry.UpstreamEntryID)

		downstreamRootCommitInfo, err := downstreamRepo.r.GetCommitInfo(githash.Hash(propagationEntry.TargetID.Bytes()))
		if err != nil {
			t.Fatal(err)
		}
		downstreamRootTreeID = downstreamRootCommitInfo.TreeID
		pathTreeID, err := downstreamRepo.r.GetPathIDInTree(downstreamRootTreeID, localPath)
		if err != nil {
			t.Fatal(err)
		}

		// Check the subtree ID in downstream repo matches upstream root tree ID
		assert.Equal(t, upstreamRootTreeID, pathTreeID)

		// Check the downstream tree still contains other items
		expectedRootTreeID, err := downstreamTreeBuilder.WriteTreeFromEntries([]gitinterface.TreeEntry{
			gitinterface.NewEntryBlob("a", blobAID),
			gitinterface.NewEntryBlob("foo/b", blobBID),
			gitinterface.NewEntryBlob("upstream/a", blobAID),
			gitinterface.NewEntryBlob("upstream/b", blobBID),
		})
		if err != nil {
			t.Fatal(err)
		}
		assert.Equal(t, expectedRootTreeID, downstreamRootTreeID)

		// Nothing to propagate, check that a new entry has not been added in the downstreamRepo
		err = downstreamRepo.PropagateChangesFromUpstreamRepositories(testCtx, false)
		assert.Nil(t, err)

		latestEntry, err = rsl.GetLatestEntry(downstreamRepo.r)
		if err != nil {
			t.Fatal(err)
		}
		assert.Equal(t, propagationEntry.GetID(), latestEntry.GetID())
	})

	t.Run("single upstream repo, multiple upstream refs into same downstream ref", func(t *testing.T) {
		// Create upstreamRepo
		upstreamRepoLocation := t.TempDir()
		upstreamRepo := createTestRepositoryWithRoot(t, upstreamRepoLocation)

		downstreamRepoLocation := t.TempDir()
		downstreamRepo := createTestRepositoryWithRoot(t, downstreamRepoLocation)

		signer := setupSSHKeysForSigning(t, rootKeyBytes, rootPubKeyBytes)
		refName1 := "refs/heads/main"
		refName2 := "refs/heads/feature"
		localPath1 := "main"
		localPath2 := "feature"
		if err := downstreamRepo.AddPropagationDirective(testCtx, signer, "test1", upstreamRepoLocation, refName1, "", refName1, localPath1, false); err != nil {
			t.Fatal(err)
		}
		if err := downstreamRepo.AddPropagationDirective(testCtx, signer, "test2", upstreamRepoLocation, refName2, "", refName1, localPath2, false); err != nil {
			t.Fatal(err)
		}

		if err := downstreamRepo.StagePolicy(testCtx, "", true, false); err != nil {
			t.Fatal(err)
		}
		if err := downstreamRepo.ApplyPolicy(testCtx, "", true, false); err != nil {
			t.Fatal(err)
		}

		err := downstreamRepo.PropagateChangesFromUpstreamRepositories(testCtx, false)
		assert.NotNil(t, err) // TODO: upstream doesn't have main at all

		// Add things to upstreamRepo
		blobAID, err := upstreamRepo.r.WriteBlob([]byte("a"))
		if err != nil {
			t.Fatal(err)
		}

		blobBID, err := upstreamRepo.r.WriteBlob([]byte("b"))
		if err != nil {
			t.Fatal(err)
		}

		upstreamTreeBuilder := gitinterface.NewTreeBuilder(upstreamRepo.r.Repository)
		upstreamRootTreeID, err := upstreamTreeBuilder.WriteTreeFromEntries([]gitinterface.TreeEntry{
			gitinterface.NewEntryBlob("a", blobAID),
			gitinterface.NewEntryBlob("b", blobBID),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := upstreamRepo.r.Commit(upstreamRootTreeID, refName1, "Initial commit\n", false); err != nil {
			t.Fatal(err)
		}
		if err := upstreamRepo.RecordRSLEntryForReference(testCtx, refName1, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}
		if _, err := upstreamRepo.r.Commit(upstreamRootTreeID, refName2, "Initial commit\n", false); err != nil {
			t.Fatal(err)
		}
		if err := upstreamRepo.RecordRSLEntryForReference(testCtx, refName2, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}
		upstreamEntry2, err := rsl.GetLatestEntry(upstreamRepo.r)
		if err != nil {
			t.Fatal(err)
		}
		upstreamEntry1, err := rsl.GetParentForEntry(upstreamRepo.r, upstreamEntry2)
		if err != nil {
			t.Fatal(err)
		}

		err = downstreamRepo.PropagateChangesFromUpstreamRepositories(testCtx, false)
		// TODO: should propagation result in a new local ref?
		assert.ErrorIs(t, err, gitinterface.ErrReferenceNotFound)

		// Add things to downstreamRepo
		blobAID, err = downstreamRepo.r.WriteBlob([]byte("a"))
		if err != nil {
			t.Fatal(err)
		}

		blobBID, err = downstreamRepo.r.WriteBlob([]byte("b"))
		if err != nil {
			t.Fatal(err)
		}

		downstreamTreeBuilder := gitinterface.NewTreeBuilder(downstreamRepo.r.Repository)
		downstreamRootTreeID, err := downstreamTreeBuilder.WriteTreeFromEntries([]gitinterface.TreeEntry{
			gitinterface.NewEntryBlob("a", blobAID),
			gitinterface.NewEntryBlob("foo/b", blobBID),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := downstreamRepo.r.Commit(downstreamRootTreeID, refName1, "Initial commit\n", false); err != nil {
			t.Fatal(err)
		}
		if err := downstreamRepo.RecordRSLEntryForReference(testCtx, refName1, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}

		err = downstreamRepo.PropagateChangesFromUpstreamRepositories(testCtx, false)
		assert.Nil(t, err)

		latestEntry, err := rsl.GetLatestEntry(downstreamRepo.r)
		if err != nil {
			t.Fatal(err)
		}
		priorEntry, err := rsl.GetParentForEntry(downstreamRepo.r, latestEntry)
		if err != nil {
			t.Fatal(err)
		}
		propagationEntry2, isPropagationEntry := latestEntry.(*rsl.PropagationEntry)
		if !isPropagationEntry {
			t.Fatal("unexpected entry type in downstream repo")
		}
		propagationEntry1, isPropagationEntry := priorEntry.(*rsl.PropagationEntry)
		if !isPropagationEntry {
			t.Fatal("unexpected entry type in downstream repo")
		}
		assert.Equal(t, upstreamRepoLocation, propagationEntry1.UpstreamRepository)
		assert.Equal(t, upstreamRepoLocation, propagationEntry2.UpstreamRepository)
		assert.Equal(t, upstreamEntry1.GetID(), propagationEntry1.UpstreamEntryID)
		assert.Equal(t, upstreamEntry2.GetID(), propagationEntry2.UpstreamEntryID)

		downstreamRootCommitInfo, err := downstreamRepo.r.GetCommitInfo(githash.Hash(propagationEntry2.TargetID.Bytes()))
		if err != nil {
			t.Fatal(err)
		}
		downstreamRootTreeID = downstreamRootCommitInfo.TreeID
		pathTree1ID, err := downstreamRepo.r.GetPathIDInTree(downstreamRootTreeID, localPath1)
		if err != nil {
			t.Fatal(err)
		}
		pathTree2ID, err := downstreamRepo.r.GetPathIDInTree(downstreamRootTreeID, localPath2)
		if err != nil {
			t.Fatal(err)
		}

		// Check the subtree IDs in downstream repo matches upstream root tree IDs
		assert.Equal(t, upstreamRootTreeID, pathTree1ID)
		assert.Equal(t, upstreamRootTreeID, pathTree2ID)

		// Check the downstream tree still contains other items
		expectedRootTreeID, err := downstreamTreeBuilder.WriteTreeFromEntries([]gitinterface.TreeEntry{
			gitinterface.NewEntryBlob("a", blobAID),
			gitinterface.NewEntryBlob("foo/b", blobBID),
			gitinterface.NewEntryBlob("main/a", blobAID),
			gitinterface.NewEntryBlob("main/b", blobBID),
			gitinterface.NewEntryBlob("feature/a", blobAID),
			gitinterface.NewEntryBlob("feature/b", blobBID),
		})
		if err != nil {
			t.Fatal(err)
		}
		assert.Equal(t, expectedRootTreeID, downstreamRootTreeID)

		// Nothing to propagate, check that a new entry has not been added in the downstreamRepo
		err = downstreamRepo.PropagateChangesFromUpstreamRepositories(testCtx, false)
		assert.Nil(t, err)

		latestEntry, err = rsl.GetLatestEntry(downstreamRepo.r)
		if err != nil {
			t.Fatal(err)
		}
		assert.Equal(t, propagationEntry2.GetID(), latestEntry.GetID())
	})

	t.Run("single upstream repo, multiple upstream refs into different downstream refs", func(t *testing.T) {
		// Create upstreamRepo
		upstreamRepoLocation := t.TempDir()
		upstreamRepo := createTestRepositoryWithRoot(t, upstreamRepoLocation)

		downstreamRepoLocation := t.TempDir()
		downstreamRepo := createTestRepositoryWithRoot(t, downstreamRepoLocation)

		signer := setupSSHKeysForSigning(t, rootKeyBytes, rootPubKeyBytes)
		refName1 := "refs/heads/main"
		refName2 := "refs/heads/feature"
		localPath := "upstream"
		if err := downstreamRepo.AddPropagationDirective(testCtx, signer, "test1", upstreamRepoLocation, refName1, "", refName1, localPath, false); err != nil {
			t.Fatal(err)
		}
		if err := downstreamRepo.AddPropagationDirective(testCtx, signer, "test2", upstreamRepoLocation, refName2, "", refName2, localPath, false); err != nil {
			t.Fatal(err)
		}

		if err := downstreamRepo.StagePolicy(testCtx, "", true, false); err != nil {
			t.Fatal(err)
		}
		if err := downstreamRepo.ApplyPolicy(testCtx, "", true, false); err != nil {
			t.Fatal(err)
		}

		err := downstreamRepo.PropagateChangesFromUpstreamRepositories(testCtx, false)
		assert.NotNil(t, err) // TODO: upstream doesn't have main at all

		// Add things to upstreamRepo
		blobAID, err := upstreamRepo.r.WriteBlob([]byte("a"))
		if err != nil {
			t.Fatal(err)
		}

		blobBID, err := upstreamRepo.r.WriteBlob([]byte("b"))
		if err != nil {
			t.Fatal(err)
		}

		upstreamTreeBuilder := gitinterface.NewTreeBuilder(upstreamRepo.r.Repository)
		upstreamRootTreeID, err := upstreamTreeBuilder.WriteTreeFromEntries([]gitinterface.TreeEntry{
			gitinterface.NewEntryBlob("a", blobAID),
			gitinterface.NewEntryBlob("b", blobBID),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := upstreamRepo.r.Commit(upstreamRootTreeID, refName1, "Initial commit\n", false); err != nil {
			t.Fatal(err)
		}
		if err := upstreamRepo.RecordRSLEntryForReference(testCtx, refName1, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}
		if _, err := upstreamRepo.r.Commit(upstreamRootTreeID, refName2, "Initial commit\n", false); err != nil {
			t.Fatal(err)
		}
		if err := upstreamRepo.RecordRSLEntryForReference(testCtx, refName2, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}
		upstreamEntry2, err := rsl.GetLatestEntry(upstreamRepo.r)
		if err != nil {
			t.Fatal(err)
		}
		upstreamEntry1, err := rsl.GetParentForEntry(upstreamRepo.r, upstreamEntry2)
		if err != nil {
			t.Fatal(err)
		}

		err = downstreamRepo.PropagateChangesFromUpstreamRepositories(testCtx, false)
		// TODO: should propagation result in a new local ref?
		assert.ErrorIs(t, err, gitinterface.ErrReferenceNotFound)

		// Add things to downstreamRepo
		blobAID, err = downstreamRepo.r.WriteBlob([]byte("a"))
		if err != nil {
			t.Fatal(err)
		}

		blobBID, err = downstreamRepo.r.WriteBlob([]byte("b"))
		if err != nil {
			t.Fatal(err)
		}

		downstreamTreeBuilder := gitinterface.NewTreeBuilder(downstreamRepo.r.Repository)
		downstreamRootTreeID, err := downstreamTreeBuilder.WriteTreeFromEntries([]gitinterface.TreeEntry{
			gitinterface.NewEntryBlob("a", blobAID),
			gitinterface.NewEntryBlob("foo/b", blobBID),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := downstreamRepo.r.Commit(downstreamRootTreeID, refName1, "Initial commit\n", false); err != nil {
			t.Fatal(err)
		}
		if err := downstreamRepo.RecordRSLEntryForReference(testCtx, refName1, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}
		if _, err := downstreamRepo.r.Commit(downstreamRootTreeID, refName2, "Initial commit\n", false); err != nil {
			t.Fatal(err)
		}
		if err := downstreamRepo.RecordRSLEntryForReference(testCtx, refName2, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}

		err = downstreamRepo.PropagateChangesFromUpstreamRepositories(testCtx, false)
		assert.Nil(t, err)

		latestEntry, err := rsl.GetLatestEntry(downstreamRepo.r)
		if err != nil {
			t.Fatal(err)
		}
		priorEntry, err := rsl.GetParentForEntry(downstreamRepo.r, latestEntry)
		if err != nil {
			t.Fatal(err)
		}
		propagationEntry2, isPropagationEntry := latestEntry.(*rsl.PropagationEntry)
		if !isPropagationEntry {
			t.Fatal("unexpected entry type in downstream repo")
		}
		propagationEntry1, isPropagationEntry := priorEntry.(*rsl.PropagationEntry)
		if !isPropagationEntry {
			t.Fatal("unexpected entry type in downstream repo")
		}
		assert.Equal(t, upstreamRepoLocation, propagationEntry1.UpstreamRepository)
		assert.Equal(t, upstreamRepoLocation, propagationEntry2.UpstreamRepository)
		assert.Equal(t, upstreamEntry1.GetID(), propagationEntry1.UpstreamEntryID)
		assert.Equal(t, upstreamEntry2.GetID(), propagationEntry2.UpstreamEntryID)
		assert.Equal(t, refName1, propagationEntry1.RefName)
		assert.Equal(t, refName2, propagationEntry2.RefName)

		// Check the downstream tree still contains other items
		expectedRootTreeID, err := downstreamTreeBuilder.WriteTreeFromEntries([]gitinterface.TreeEntry{
			gitinterface.NewEntryBlob("a", blobAID),
			gitinterface.NewEntryBlob("foo/b", blobBID),
			gitinterface.NewEntryBlob("upstream/a", blobAID),
			gitinterface.NewEntryBlob("upstream/b", blobBID),
		})
		if err != nil {
			t.Fatal(err)
		}

		downstreamRootCommitInfo, err := downstreamRepo.r.GetCommitInfo(githash.Hash(propagationEntry2.TargetID.Bytes()))
		if err != nil {
			t.Fatal(err)
		}
		downstreamRootTreeID = downstreamRootCommitInfo.TreeID
		pathTreeID, err := downstreamRepo.r.GetPathIDInTree(downstreamRootTreeID, localPath)
		if err != nil {
			t.Fatal(err)
		}

		// Check the subtree ID in downstream repo matches upstream root tree ID
		assert.Equal(t, upstreamRootTreeID, pathTreeID)
		// Check the tree as a whole is as expected
		assert.Equal(t, expectedRootTreeID, downstreamRootTreeID)

		// Do the same thing for the other propagation entry's tree (this is a different ref!)
		downstreamRootCommitInfo, err = downstreamRepo.r.GetCommitInfo(githash.Hash(propagationEntry1.TargetID.Bytes()))
		if err != nil {
			t.Fatal(err)
		}
		downstreamRootTreeID = downstreamRootCommitInfo.TreeID
		pathTreeID, err = downstreamRepo.r.GetPathIDInTree(downstreamRootTreeID, localPath)
		if err != nil {
			t.Fatal(err)
		}

		// Check the subtree ID in downstream repo matches upstream root tree ID
		assert.Equal(t, upstreamRootTreeID, pathTreeID)
		// Check the tree as a whole is as expected
		assert.Equal(t, expectedRootTreeID, downstreamRootTreeID)

		// Nothing to propagate, check that a new entry has not been added in the downstreamRepo
		err = downstreamRepo.PropagateChangesFromUpstreamRepositories(testCtx, false)
		assert.Nil(t, err)

		latestEntry, err = rsl.GetLatestEntry(downstreamRepo.r)
		if err != nil {
			t.Fatal(err)
		}
		assert.Equal(t, propagationEntry2.GetID(), latestEntry.GetID())
	})

	t.Run("multiple upstream repos", func(t *testing.T) {
		// Create upstreamRepos
		upstreamRepo1Location := t.TempDir()
		upstreamRepo1 := createTestRepositoryWithRoot(t, upstreamRepo1Location)

		upstreamRepo2Location := t.TempDir()
		upstreamRepo2 := createTestRepositoryWithRoot(t, upstreamRepo2Location)

		downstreamRepoLocation := t.TempDir()
		downstreamRepo := createTestRepositoryWithRoot(t, downstreamRepoLocation)

		signer := setupSSHKeysForSigning(t, rootKeyBytes, rootPubKeyBytes)
		refName := "refs/heads/main"
		localPath1 := "upstream1"
		localPath2 := "upstream2"
		if err := downstreamRepo.AddPropagationDirective(testCtx, signer, "test-1", upstreamRepo1Location, refName, "", refName, localPath1, false); err != nil {
			t.Fatal(err)
		}
		if err := downstreamRepo.AddPropagationDirective(testCtx, signer, "test-2", upstreamRepo2Location, refName, "", refName, localPath2, false); err != nil {
			t.Fatal(err)
		}

		if err := downstreamRepo.StagePolicy(testCtx, "", true, false); err != nil {
			t.Fatal(err)
		}
		if err := downstreamRepo.ApplyPolicy(testCtx, "", true, false); err != nil {
			t.Fatal(err)
		}

		err := downstreamRepo.PropagateChangesFromUpstreamRepositories(testCtx, false)
		assert.NotNil(t, err) // TODO: upstream repos don't have main at all

		// Add things to upstreamRepos
		blobAID, err := upstreamRepo1.r.WriteBlob([]byte("a"))
		if err != nil {
			t.Fatal(err)
		}

		blobBID, err := upstreamRepo1.r.WriteBlob([]byte("b"))
		if err != nil {
			t.Fatal(err)
		}

		upstreamTreeBuilder1 := gitinterface.NewTreeBuilder(upstreamRepo1.r.Repository)
		upstreamRootTree1ID, err := upstreamTreeBuilder1.WriteTreeFromEntries([]gitinterface.TreeEntry{
			gitinterface.NewEntryBlob("a", blobAID),
			gitinterface.NewEntryBlob("b", blobBID),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := upstreamRepo1.r.Commit(upstreamRootTree1ID, refName, "Initial commit\n", false); err != nil {
			t.Fatal(err)
		}
		if err := upstreamRepo1.RecordRSLEntryForReference(testCtx, refName, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}
		upstreamEntry1, err := rsl.GetLatestEntry(upstreamRepo1.r)
		if err != nil {
			t.Fatal(err)
		}

		blobCID, err := upstreamRepo2.r.WriteBlob([]byte("c"))
		if err != nil {
			t.Fatal(err)
		}

		blobDID, err := upstreamRepo2.r.WriteBlob([]byte("d"))
		if err != nil {
			t.Fatal(err)
		}

		upstreamTreeBuilder2 := gitinterface.NewTreeBuilder(upstreamRepo2.r.Repository)
		upstreamRootTree2ID, err := upstreamTreeBuilder2.WriteTreeFromEntries([]gitinterface.TreeEntry{
			gitinterface.NewEntryBlob("c", blobCID),
			gitinterface.NewEntryBlob("d", blobDID),
		})
		if err != nil {
			t.Fatal(err)
		}

		if _, err := upstreamRepo2.r.Commit(upstreamRootTree2ID, refName, "Initial commit\n", false); err != nil {
			t.Fatal(err)
		}
		if err := upstreamRepo2.RecordRSLEntryForReference(testCtx, refName, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}

		upstreamEntry2, err := rsl.GetLatestEntry(upstreamRepo2.r)
		if err != nil {
			t.Fatal(err)
		}

		err = downstreamRepo.PropagateChangesFromUpstreamRepositories(testCtx, false)
		// TODO: should propagation result in a new local ref?
		assert.ErrorIs(t, err, gitinterface.ErrReferenceNotFound)

		// Add things to downstreamRepo
		blobAID, err = downstreamRepo.r.WriteBlob([]byte("a"))
		if err != nil {
			t.Fatal(err)
		}

		blobBID, err = downstreamRepo.r.WriteBlob([]byte("b"))
		if err != nil {
			t.Fatal(err)
		}

		downstreamTreeBuilder := gitinterface.NewTreeBuilder(downstreamRepo.r.Repository)
		downstreamRootTreeID, err := downstreamTreeBuilder.WriteTreeFromEntries([]gitinterface.TreeEntry{
			gitinterface.NewEntryBlob("a", blobAID),
			gitinterface.NewEntryBlob("foo/b", blobBID),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := downstreamRepo.r.Commit(downstreamRootTreeID, refName, "Initial commit\n", false); err != nil {
			t.Fatal(err)
		}
		if err := downstreamRepo.RecordRSLEntryForReference(testCtx, refName, false, rslopts.WithRecordLocalOnly()); err != nil {
			t.Fatal(err)
		}

		err = downstreamRepo.PropagateChangesFromUpstreamRepositories(testCtx, false)
		assert.Nil(t, err)

		latestEntry, err := rsl.GetLatestEntry(downstreamRepo.r)
		if err != nil {
			t.Fatal(err)
		}
		propagationEntry2, isPropagationEntry := latestEntry.(*rsl.PropagationEntry)
		if !isPropagationEntry {
			t.Fatal("unexpected entry type in downstream repo")
		}
		priorEntry, err := rsl.GetParentForEntry(downstreamRepo.r, latestEntry)
		if err != nil {
			t.Fatal(err)
		}
		propagationEntry1, isPropagationEntry := priorEntry.(*rsl.PropagationEntry)
		if !isPropagationEntry {
			t.Fatal("unexpected entry type in downstream repo")
		}

		// Check the two propagation entries are right
		// We empty a set of items because the order of repos may change,
		// sometimes we may propagate repo A then repo B, and vice versa.
		// So instead, we empty the set of expected items based on what we see
		// in the propagation entries and ensure the set is empty so there's a
		// propagation entry for each expected item.
		expectedLocations := set.NewSetFromItems(upstreamRepo1Location, upstreamRepo2Location)
		expectedLocations.Remove(propagationEntry1.UpstreamRepository)
		expectedLocations.Remove(propagationEntry2.UpstreamRepository)
		assert.Equal(t, 0, expectedLocations.Len())
		expectedUpstreamIDs := set.NewSetFromItems(upstreamEntry1.GetID().String(), upstreamEntry2.GetID().String())
		expectedUpstreamIDs.Remove(propagationEntry1.UpstreamEntryID.String())
		expectedUpstreamIDs.Remove(propagationEntry2.UpstreamEntryID.String())
		assert.Equal(t, 0, expectedUpstreamIDs.Len())

		downstreamRootCommitInfo, err := downstreamRepo.r.GetCommitInfo(githash.Hash(propagationEntry2.TargetID.Bytes()))
		if err != nil {
			t.Fatal(err)
		}
		downstreamRootTreeID = downstreamRootCommitInfo.TreeID
		pathTree1ID, err := downstreamRepo.r.GetPathIDInTree(downstreamRootTreeID, localPath1)
		if err != nil {
			t.Fatal(err)
		}
		pathTree2ID, err := downstreamRepo.r.GetPathIDInTree(downstreamRootTreeID, localPath2)
		if err != nil {
			t.Fatal(err)
		}

		// Check the subtree IDs in downstream repo matches upstream root tree IDs
		assert.Equal(t, upstreamRootTree1ID, pathTree1ID)
		assert.Equal(t, upstreamRootTree2ID, pathTree2ID)

		// Check the downstream tree still contains other items
		expectedRootTreeID, err := downstreamTreeBuilder.WriteTreeFromEntries([]gitinterface.TreeEntry{
			gitinterface.NewEntryBlob("a", blobAID),
			gitinterface.NewEntryBlob("foo/b", blobBID),
			gitinterface.NewEntryBlob("upstream1/a", blobAID),
			gitinterface.NewEntryBlob("upstream1/b", blobBID),
			gitinterface.NewEntryBlob("upstream2/c", blobCID),
			gitinterface.NewEntryBlob("upstream2/d", blobDID),
		})
		if err != nil {
			t.Fatal(err)
		}
		assert.Equal(t, expectedRootTreeID, downstreamRootTreeID)

		// Nothing to propagate, check that a new entry has not been added in the downstreamRepo
		err = downstreamRepo.PropagateChangesFromUpstreamRepositories(testCtx, false)
		assert.Nil(t, err)

		latestEntry, err = rsl.GetLatestEntry(downstreamRepo.r)
		if err != nil {
			t.Fatal(err)
		}
		assert.Equal(t, propagationEntry2.GetID(), latestEntry.GetID())
	})

	t.Run("controller repository metadata is propagated", func(t *testing.T) {
		controllerRepoLocation := t.TempDir()
		controllerRepo := createTestRepositoryWithRoot(t, controllerRepoLocation)

		downstreamRepoLocation := t.TempDir()
		downstreamRepo := createTestRepositoryWithRoot(t, downstreamRepoLocation)

		signer := setupSSHKeysForSigning(t, rootKeyBytes, rootPubKeyBytes)
		require.NoError(t, controllerRepo.EnableController(testCtx, signer, false))
		require.NoError(t, controllerRepo.StagePolicy(testCtx, "", true, false))
		require.NoError(t, controllerRepo.ApplyPolicy(testCtx, "", true, false))

		initialRootPrincipals := []tuf.Principal{tufv01.NewKeyFromSSLibKey(signer.MetadataKey())}
		err := downstreamRepo.AddControllerRepository(testCtx, signer, "controller", controllerRepoLocation, initialRootPrincipals, false)
		if err != nil {
			t.Fatal(err)
		}
		if err := downstreamRepo.StagePolicy(testCtx, "", true, false); err != nil {
			t.Fatal(err)
		}
		if err := downstreamRepo.ApplyPolicy(testCtx, "", true, false); err != nil {
			t.Fatal(err)
		}

		err = downstreamRepo.PropagateChangesFromUpstreamRepositories(testCtx, false)
		if err != nil {
			t.Fatal(err)
		}

		latestEntry, err := rsl.GetLatestEntry(downstreamRepo.r)
		if err != nil {
			t.Fatal(err)
		}

		propagationEntry, isPropagationEntry := latestEntry.(*rsl.PropagationEntry)
		if !isPropagationEntry {
			t.Fatal("unexpected entry type in downstream repo")
		}
		assert.Equal(t, controllerRepoLocation, propagationEntry.UpstreamRepository)
		assert.Equal(t, policy.PolicyRef, propagationEntry.RefName)

		controllerPolicyEntry, _, err := rsl.GetLatestReferenceUpdaterEntry(controllerRepo.r, rsl.ForReference(policy.PolicyRef), rsl.IsUnskipped())
		if err != nil {
			t.Fatal(err)
		}
		assert.Equal(t, controllerPolicyEntry.GetID(), propagationEntry.UpstreamEntryID)

		controllerPolicyCommitInfo, err := controllerRepo.r.GetCommitInfo(githash.Hash(controllerPolicyEntry.GetTargetID().Bytes()))
		if err != nil {
			t.Fatal(err)
		}
		controllerPolicyTreeID := controllerPolicyCommitInfo.TreeID
		controllerMetadataTreeID, err := controllerRepo.r.GetPathIDInTree(controllerPolicyTreeID, "metadata")
		if err != nil {
			t.Fatal(err)
		}

		downstreamPolicyEntry, _, err := rsl.GetLatestReferenceUpdaterEntry(downstreamRepo.r, rsl.ForReference(policy.PolicyRef), rsl.IsUnskipped())
		if err != nil {
			t.Fatal(err)
		}
		downstreamPolicyCommitInfo, err := downstreamRepo.r.GetCommitInfo(githash.Hash(downstreamPolicyEntry.GetTargetID().Bytes()))
		if err != nil {
			t.Fatal(err)
		}
		downstreamPolicyTreeID := downstreamPolicyCommitInfo.TreeID

		encodedLocation := base64.URLEncoding.EncodeToString([]byte(controllerRepoLocation))
		controllerPath := fmt.Sprintf("%s/controller-%s", tuf.GittufControllerPrefix, encodedLocation)
		propagatedControllerTreeID, err := downstreamRepo.r.GetPathIDInTree(downstreamPolicyTreeID, controllerPath)
		if err != nil {
			t.Fatal(err)
		}
		assert.Equal(t, controllerMetadataTreeID, propagatedControllerTreeID)
	})

	t.Run("transitive controller repository metadata is resolved and propagated", func(t *testing.T) {
		leafControllerRepoLocation := t.TempDir()
		leafControllerRepo := createTestRepositoryWithRoot(t, leafControllerRepoLocation)

		directControllerRepoLocation := t.TempDir()
		directControllerRepo := createTestRepositoryWithRoot(t, directControllerRepoLocation)

		signer := setupSSHKeysForSigning(t, rootKeyBytes, rootPubKeyBytes)
		require.NoError(t, leafControllerRepo.EnableController(testCtx, signer, false))
		require.NoError(t, leafControllerRepo.StagePolicy(testCtx, "", true, false))
		require.NoError(t, leafControllerRepo.ApplyPolicy(testCtx, "", true, false))
		require.NoError(t, directControllerRepo.EnableController(testCtx, signer, false))

		initialRootPrincipals := []tuf.Principal{tufv01.NewKeyFromSSLibKey(signer.MetadataKey())}
		err := directControllerRepo.AddControllerRepository(testCtx, signer, "leaf-controller", leafControllerRepoLocation, initialRootPrincipals, false)
		if err != nil {
			t.Fatal(err)
		}
		if err := directControllerRepo.StagePolicy(testCtx, "", true, false); err != nil {
			t.Fatal(err)
		}
		if err := directControllerRepo.ApplyPolicy(testCtx, "", true, false); err != nil {
			t.Fatal(err)
		}

		downstreamRepoLocation := t.TempDir()
		downstreamRepo := createTestRepositoryWithRoot(t, downstreamRepoLocation)

		err = downstreamRepo.AddControllerRepository(testCtx, signer, "direct-controller", directControllerRepoLocation, initialRootPrincipals, false)
		if err != nil {
			t.Fatal(err)
		}
		if err := downstreamRepo.StagePolicy(testCtx, "", true, false); err != nil {
			t.Fatal(err)
		}
		if err := downstreamRepo.ApplyPolicy(testCtx, "", true, false); err != nil {
			t.Fatal(err)
		}

		previousLatestEntry, err := rsl.GetLatestEntry(downstreamRepo.r)
		if err != nil {
			t.Fatal(err)
		}

		err = downstreamRepo.PropagateChangesFromUpstreamRepositories(testCtx, false)
		if err != nil {
			t.Fatal(err)
		}

		latestEntry, err := rsl.GetLatestEntry(downstreamRepo.r)
		if err != nil {
			t.Fatal(err)
		}

		propagationEntries := []*rsl.PropagationEntry{}
		for !latestEntry.GetID().Equal(previousLatestEntry.GetID().Bytes()) {
			propagationEntry, isPropagationEntry := latestEntry.(*rsl.PropagationEntry)
			if !isPropagationEntry {
				t.Fatal("unexpected entry type in downstream repo")
			}
			propagationEntries = append(propagationEntries, propagationEntry)

			latestEntry, err = rsl.GetParentForEntry(downstreamRepo.r, latestEntry)
			if err != nil {
				t.Fatal(err)
			}
		}

		assert.Equal(t, 2, len(propagationEntries))
		expectedLocations := set.NewSetFromItems(directControllerRepoLocation, leafControllerRepoLocation)
		for _, propagationEntry := range propagationEntries {
			expectedLocations.Remove(propagationEntry.UpstreamRepository)
			assert.Equal(t, policy.PolicyRef, propagationEntry.RefName)
		}
		assert.Equal(t, 0, expectedLocations.Len())

		downstreamPolicyEntry, _, err := rsl.GetLatestReferenceUpdaterEntry(downstreamRepo.r, rsl.ForReference(policy.PolicyRef), rsl.IsUnskipped())
		if err != nil {
			t.Fatal(err)
		}
		downstreamPolicyCommitInfo, err := downstreamRepo.r.GetCommitInfo(githash.Hash(downstreamPolicyEntry.GetTargetID().Bytes()))
		if err != nil {
			t.Fatal(err)
		}
		downstreamPolicyTreeID := downstreamPolicyCommitInfo.TreeID

		encodedDirectControllerLocation := base64.URLEncoding.EncodeToString([]byte(directControllerRepoLocation))
		directControllerPath := fmt.Sprintf("%s/direct-controller-%s", tuf.GittufControllerPrefix, encodedDirectControllerLocation)
		_, err = downstreamRepo.r.GetPathIDInTree(downstreamPolicyTreeID, directControllerPath)
		if err != nil {
			t.Fatal(err)
		}

		encodedLeafControllerLocation := base64.URLEncoding.EncodeToString([]byte(leafControllerRepoLocation))
		leafControllerPath := fmt.Sprintf("%s/leaf-controller-%s", tuf.GittufControllerPrefix, encodedLeafControllerLocation)
		propagatedLeafControllerTreeID, err := downstreamRepo.r.GetPathIDInTree(downstreamPolicyTreeID, leafControllerPath)
		if err != nil {
			t.Fatal(err)
		}

		leafControllerPolicyEntry, _, err := rsl.GetLatestReferenceUpdaterEntry(leafControllerRepo.r, rsl.ForReference(policy.PolicyRef), rsl.IsUnskipped())
		if err != nil {
			t.Fatal(err)
		}
		leafControllerPolicyCommitInfo, err := leafControllerRepo.r.GetCommitInfo(githash.Hash(leafControllerPolicyEntry.GetTargetID().Bytes()))
		if err != nil {
			t.Fatal(err)
		}
		leafControllerPolicyTreeID := leafControllerPolicyCommitInfo.TreeID
		leafControllerMetadataTreeID, err := leafControllerRepo.r.GetPathIDInTree(leafControllerPolicyTreeID, "metadata")
		if err != nil {
			t.Fatal(err)
		}
		assert.Equal(t, leafControllerMetadataTreeID, propagatedLeafControllerTreeID)
	})
}

func TestPropagateChangesFromDisabledController(t *testing.T) {
	t.Setenv(dev.DevModeKey, "1")

	rootSigner := setupSSHKeysForSigning(t, rootKeyBytes, rootPubKeyBytes)
	targetsSigner := setupSSHKeysForSigning(t, targetsKeyBytes, targetsPubKeyBytes)
	rootPrincipals := []tuf.Principal{tufv01.NewKeyFromSSLibKey(rootSigner.MetadataKey())}
	targetsPrincipals := []tuf.Principal{tufv01.NewKeyFromSSLibKey(targetsSigner.MetadataKey())}

	stageAndApply := func(t *testing.T, repo *Repository) {
		t.Helper()
		require.NoError(t, repo.StagePolicy(testCtx, "", true, false))
		require.NoError(t, repo.ApplyPolicy(testCtx, "", true, false))
	}

	// getControllerRoot returns the controller's root metadata that was
	// propagated into the repository
	getControllerRoot := func(t *testing.T, repo *Repository, name, location string) tuf.RootMetadata {
		t.Helper()
		state, err := policy.LoadCurrentState(testCtx, repo.r, policy.PolicyRef)
		require.NoError(t, err)
		rootMetadata, err := state.GetControllerRootMetadata(fmt.Sprintf("%s-%s", name, base64.URLEncoding.EncodeToString([]byte(location))))
		require.NoError(t, err)
		return rootMetadata
	}

	t.Run("repository was never enabled as a controller", func(t *testing.T) {
		upstreamLocation := t.TempDir()
		createTestRepositoryWithRoot(t, upstreamLocation)

		networkRepo := createTestRepositoryWithRoot(t, "")
		require.NoError(t, networkRepo.AddControllerRepository(testCtx, rootSigner, "controller", upstreamLocation, rootPrincipals, false))
		stageAndApply(t, networkRepo)

		err := networkRepo.PropagateChangesFromUpstreamRepositories(testCtx, false)
		assert.ErrorIs(t, err, ErrControllerNotEnabled)

		state, err := policy.LoadCurrentState(testCtx, networkRepo.r, policy.PolicyRef)
		require.NoError(t, err)
		assert.Empty(t, state.ControllerMetadata)

		// Sync must continue even though the repository is not a controller
		remoteLocation := t.TempDir()
		gitinterface.CreateTestGitRepository(t, remoteLocation, true)
		require.NoError(t, networkRepo.r.CreateRemote("origin", remoteLocation))
		require.NoError(t, networkRepo.r.Push("origin", []string{rsl.Ref, policy.PolicyRef, policy.PolicyStagingRef}))
		_, err = networkRepo.Sync(testCtx, "origin", false, false)
		assert.NoError(t, err)
	})

	t.Run("controller is disabled and enabled again", func(t *testing.T) {
		controllerLocation := t.TempDir()
		controllerRepo := createTestRepositoryWithRoot(t, controllerLocation)
		require.NoError(t, controllerRepo.EnableController(testCtx, rootSigner, false))
		require.NoError(t, controllerRepo.AddGlobalRuleThreshold(testCtx, rootSigner, "require-approvals", []string{"git:refs/heads/main"}, 2, false))
		stageAndApply(t, controllerRepo)

		networkRepo := createTestRepositoryWithRoot(t, "")
		require.NoError(t, networkRepo.AddControllerRepository(testCtx, rootSigner, "controller", controllerLocation, rootPrincipals, false))
		stageAndApply(t, networkRepo)
		require.NoError(t, networkRepo.PropagateChangesFromUpstreamRepositories(testCtx, false))

		// Disable the controller and remove its rule
		require.NoError(t, controllerRepo.DisableController(testCtx, rootSigner, false))
		require.NoError(t, controllerRepo.RemoveGlobalRule(testCtx, rootSigner, "require-approvals", false))
		stageAndApply(t, controllerRepo)

		rslTip, err := networkRepo.r.GetReference(rsl.Ref)
		require.NoError(t, err)
		require.NoError(t, networkRepo.PropagateChangesFromUpstreamRepositories(testCtx, false))

		// Nothing was propagated and the old rule is kept
		newRSLTip, err := networkRepo.r.GetReference(rsl.Ref)
		require.NoError(t, err)
		assert.Equal(t, rslTip, newRSLTip)
		controllerRoot := getControllerRoot(t, networkRepo, "controller", controllerLocation)
		assert.True(t, controllerRoot.IsController())
		assert.Len(t, controllerRoot.GetGlobalRules(), 1)

		// Enable the controller again, updates must resume
		require.NoError(t, controllerRepo.EnableController(testCtx, rootSigner, false))
		stageAndApply(t, controllerRepo)
		require.NoError(t, networkRepo.PropagateChangesFromUpstreamRepositories(testCtx, false))
		controllerRoot = getControllerRoot(t, networkRepo, "controller", controllerLocation)
		assert.True(t, controllerRoot.IsController())
		assert.Empty(t, controllerRoot.GetGlobalRules())
	})

	t.Run("controller that is not enabled does not affect other controllers", func(t *testing.T) {
		controllerLocation := t.TempDir()
		controllerRepo := createTestRepositoryWithRoot(t, controllerLocation)
		require.NoError(t, controllerRepo.EnableController(testCtx, rootSigner, false))
		stageAndApply(t, controllerRepo)

		// Two controllers cannot have the same root keys
		otherLocation := t.TempDir()
		otherRepo := &Repository{r: newStorer(gitinterface.CreateTestGitRepository(t, otherLocation, false))}
		require.NoError(t, otherRepo.InitializeRoot(testCtx, targetsSigner, false))
		stageAndApply(t, otherRepo)

		networkRepo := createTestRepositoryWithRoot(t, "")
		require.NoError(t, networkRepo.AddControllerRepository(testCtx, rootSigner, "other", otherLocation, targetsPrincipals, false))
		require.NoError(t, networkRepo.AddControllerRepository(testCtx, rootSigner, "controller", controllerLocation, rootPrincipals, false))
		stageAndApply(t, networkRepo)

		// Propagate twice to check that the policy can still be loaded after
		// the first time
		for range 2 {
			err := networkRepo.PropagateChangesFromUpstreamRepositories(testCtx, false)
			assert.ErrorIs(t, err, ErrControllerNotEnabled)

			state, err := policy.LoadCurrentState(testCtx, networkRepo.r, policy.PolicyRef)
			require.NoError(t, err)
			assert.Len(t, state.ControllerMetadata, 1)
		}
	})

	t.Run("transitive controller is updated only through an enabled controller", func(t *testing.T) {
		// The network repository follows controllers B and C, and both follow D
		dLocation := t.TempDir()
		dRepo := createTestRepositoryWithRoot(t, dLocation)
		require.NoError(t, dRepo.EnableController(testCtx, rootSigner, false))
		stageAndApply(t, dRepo)

		bLocation := t.TempDir()
		bRepo := createTestRepositoryWithRoot(t, bLocation)
		require.NoError(t, bRepo.EnableController(testCtx, rootSigner, false))
		require.NoError(t, bRepo.AddControllerRepository(testCtx, rootSigner, "d", dLocation, rootPrincipals, false))
		stageAndApply(t, bRepo)

		cLocation := t.TempDir()
		cRepo := &Repository{r: newStorer(gitinterface.CreateTestGitRepository(t, cLocation, false))}
		require.NoError(t, cRepo.InitializeRoot(testCtx, targetsSigner, false))
		require.NoError(t, cRepo.EnableController(testCtx, targetsSigner, false))
		require.NoError(t, cRepo.AddControllerRepository(testCtx, targetsSigner, "d", dLocation, rootPrincipals, false))
		stageAndApply(t, cRepo)

		networkRepo := createTestRepositoryWithRoot(t, "")
		require.NoError(t, networkRepo.AddControllerRepository(testCtx, rootSigner, "b", bLocation, rootPrincipals, false))
		require.NoError(t, networkRepo.AddControllerRepository(testCtx, rootSigner, "c", cLocation, targetsPrincipals, false))
		stageAndApply(t, networkRepo)
		require.NoError(t, networkRepo.PropagateChangesFromUpstreamRepositories(testCtx, false))

		// Disable B: D is still updated through C
		require.NoError(t, bRepo.DisableController(testCtx, rootSigner, false))
		stageAndApply(t, bRepo)
		require.NoError(t, dRepo.AddGlobalRuleThreshold(testCtx, rootSigner, "rule-1", []string{"git:refs/heads/main"}, 2, false))
		stageAndApply(t, dRepo)
		require.NoError(t, networkRepo.PropagateChangesFromUpstreamRepositories(testCtx, false))
		assert.True(t, getControllerRoot(t, networkRepo, "b", bLocation).IsController())
		assert.Len(t, getControllerRoot(t, networkRepo, "d", dLocation).GetGlobalRules(), 1)

		// Disable C too: D is no longer updated, but its old rule is kept
		require.NoError(t, cRepo.DisableController(testCtx, targetsSigner, false))
		stageAndApply(t, cRepo)
		require.NoError(t, dRepo.AddGlobalRuleThreshold(testCtx, rootSigner, "rule-2", []string{"git:refs/heads/dev"}, 2, false))
		stageAndApply(t, dRepo)
		require.NoError(t, networkRepo.PropagateChangesFromUpstreamRepositories(testCtx, false))
		assert.Len(t, getControllerRoot(t, networkRepo, "d", dLocation).GetGlobalRules(), 1)
	})
}

func TestRecordRSLEntryForReferenceWithSigningKeyBytes(t *testing.T) {
	// signCommit=true with no per-repo signing config would normally fail in
	// CanSign(). WithRecordSigningKeyBytes skips CanSign and signs the RSL
	// entry commit with the supplied PEM key directly, the same path
	// CommitUsingSpecificKey takes.
	tempDir := t.TempDir()
	r := gitinterface.CreateTestGitRepository(t, tempDir, false)
	repo := &Repository{r: newStorer(r)}

	treeBuilder := gitinterface.NewTreeBuilder(repo.r.Repository)
	emptyTreeHash, err := treeBuilder.WriteTreeFromEntries(nil)
	require.NoError(t, err)
	_, err = repo.r.Commit(emptyTreeHash, "refs/heads/main", "Initial commit\n", false)
	require.NoError(t, err)

	err = repo.RecordRSLEntryForReference(
		testCtx,
		"refs/heads/main",
		true,
		rslopts.WithRecordLocalOnly(),
		rslopts.WithRecordSigningKeyBytes(artifacts.SSHED25519Private),
	)
	require.NoError(t, err)

	entryT, err := rsl.GetLatestEntry(repo.r)
	require.NoError(t, err)
	entry, ok := entryT.(*rsl.ReferenceEntry)
	require.True(t, ok)
	assert.Equal(t, "refs/heads/main", entry.RefName)

	keyPath := filepath.Join(tempDir, "ssh-key.pub")
	require.NoError(t, os.WriteFile(keyPath, artifacts.SSHED25519PublicSSH, 0o600))
	publicKey, err := ssh.NewKeyFromFile(keyPath)
	require.NoError(t, err)

	payload, signature, err := repo.r.GetObjectSignature(entry.GetID())
	require.NoError(t, err)
	require.NoError(t, gitobject.Verify(testCtx, publicKey, payload, signature))
}

func TestRecordRSLAnnotationWithSigningKeyBytes(t *testing.T) {
	// Mirror the entry test for annotations.
	tempDir := t.TempDir()
	r := gitinterface.CreateTestGitRepository(t, tempDir, false)
	repo := &Repository{r: newStorer(r)}

	treeBuilder := gitinterface.NewTreeBuilder(repo.r.Repository)
	emptyTreeHash, err := treeBuilder.WriteTreeFromEntries(nil)
	require.NoError(t, err)
	_, err = repo.r.Commit(emptyTreeHash, "refs/heads/main", "Initial commit\n", false)
	require.NoError(t, err)

	require.NoError(t, repo.RecordRSLEntryForReference(
		testCtx,
		"refs/heads/main",
		false,
		rslopts.WithRecordLocalOnly(),
	))
	entryT, err := rsl.GetLatestEntry(repo.r)
	require.NoError(t, err)
	entryID := entryT.GetID()

	err = repo.RecordRSLAnnotation(
		testCtx,
		[]string{entryID.String()},
		false,
		"test annotation",
		true,
		rslopts.WithAnnotateLocalOnly(),
		rslopts.WithAnnotateSigningKeyBytes(artifacts.SSHED25519Private),
	)
	require.NoError(t, err)

	annT, err := rsl.GetLatestEntry(repo.r)
	require.NoError(t, err)
	ann, ok := annT.(*rsl.AnnotationEntry)
	require.True(t, ok)
	assert.Equal(t, "test annotation", ann.Message)

	keyPath := filepath.Join(tempDir, "ssh-key.pub")
	require.NoError(t, os.WriteFile(keyPath, artifacts.SSHED25519PublicSSH, 0o600))
	publicKey, err := ssh.NewKeyFromFile(keyPath)
	require.NoError(t, err)

	payload, signature, err := repo.r.GetObjectSignature(ann.GetID())
	require.NoError(t, err)
	require.NoError(t, gitobject.Verify(testCtx, publicKey, payload, signature))
}

func TestRecordRSLEntryForReferenceSigningKeyBytesIgnoredWhenUnsigned(t *testing.T) {
	// signCommit=false is the master switch: passing SigningKeyBytes alongside
	// it leaves the entry unsigned. This keeps the API contract aligned with
	// the existing flag rather than letting key presence silently override it.
	tempDir := t.TempDir()
	r := gitinterface.CreateTestGitRepository(t, tempDir, false)
	repo := &Repository{r: newStorer(r)}

	treeBuilder := gitinterface.NewTreeBuilder(repo.r.Repository)
	emptyTreeHash, err := treeBuilder.WriteTreeFromEntries(nil)
	require.NoError(t, err)
	_, err = repo.r.Commit(emptyTreeHash, "refs/heads/main", "Initial commit\n", false)
	require.NoError(t, err)

	require.NoError(t, repo.RecordRSLEntryForReference(
		testCtx,
		"refs/heads/main",
		false,
		rslopts.WithRecordLocalOnly(),
		rslopts.WithRecordSigningKeyBytes(artifacts.SSHED25519Private),
	))

	entryT, err := rsl.GetLatestEntry(repo.r)
	require.NoError(t, err)
	entry, ok := entryT.(*rsl.ReferenceEntry)
	require.True(t, ok)

	keyPath := filepath.Join(tempDir, "ssh-key.pub")
	require.NoError(t, os.WriteFile(keyPath, artifacts.SSHED25519PublicSSH, 0o600))
	publicKey, err := ssh.NewKeyFromFile(keyPath)
	require.NoError(t, err)

	payload, signature, err := repo.r.GetObjectSignature(entry.GetID())
	require.NoError(t, err)
	err = gitobject.Verify(testCtx, publicKey, payload, signature)
	assert.Error(t, err, "entry must not be signed when signCommit=false")
}
