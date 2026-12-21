// Copyright The gittuf Authors
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/gittuf/gittuf/internal/attestations"
	authorizationsv01 "github.com/gittuf/gittuf/internal/attestations/authorizations/v01"
	authorizationsv02 "github.com/gittuf/gittuf/internal/attestations/authorizations/v02"
	"github.com/gittuf/gittuf/internal/common"
	"github.com/gittuf/gittuf/internal/common/set"
	"github.com/gittuf/gittuf/internal/gogitstore"
	"github.com/gittuf/gittuf/internal/propagation"
	"github.com/gittuf/gittuf/internal/signerverifier/dsse"
	"github.com/gittuf/gittuf/internal/signerverifier/ssh"
	sslibdsse "github.com/gittuf/gittuf/internal/third_party/go-securesystemslib/dsse"
	"github.com/gittuf/gittuf/internal/tuf"
	tufv01 "github.com/gittuf/gittuf/internal/tuf/v01"
	"github.com/gittuf/gittuf/pkg/githash"
	"github.com/gittuf/gittuf/pkg/gitinterface"
	"github.com/gittuf/gittuf/pkg/gitstore"
	"github.com/gittuf/gittuf/pkg/rsl"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// FIXME: the verification tests do not check for expected failures. More
// broadly, we need to rework the test setup here starting with
// createTestRepository and the state creation helpers.

func TestVerifyRef(t *testing.T) {
	repo, _ := createTestRepository(t, createTestStateWithPolicy)
	refName := "refs/heads/main"

	commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
	entry := rsl.NewReferenceEntry(refName, commitIDs[0])
	common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)

	verifier := NewPolicyVerifier(repo)

	report, err := verifier.VerifyRef(testCtx, refName)
	assert.NoError(t, err)
	assert.Equal(t, commitIDs[0], report.ExpectedTip)
}

func TestVerifyRefFull(t *testing.T) {
	// FIXME: currently this test is identical to the one for VerifyRef.
	// This is because it's not trivial to create a bunch of test policy / RSL
	// states cleanly. We need something that is easy to maintain and add cases
	// to.
	repo, _ := createTestRepository(t, createTestStateWithPolicy)
	refName := "refs/heads/main"

	commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
	entry := rsl.NewReferenceEntry(refName, commitIDs[0])
	common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)

	verifier := NewPolicyVerifier(repo)

	report, err := verifier.VerifyRefFull(testCtx, refName)
	assert.NoError(t, err)
	assert.Equal(t, commitIDs[0], report.ExpectedTip)
}

func TestVerifyRefFromEntry(t *testing.T) {
	t.Run("reference starting entry", func(t *testing.T) {
		// Test no RSL
		tmpDir := t.TempDir()
		repo := gitinterface.CreateTestGitRepository(t, tmpDir, false)

		verifier := NewPolicyVerifier(repo)

		_, err := verifier.VerifyRefFromEntry(testCtx, "main", gitinterface.ZeroHash)
		assert.ErrorContains(t, err, rsl.ErrRSLEntryNotFound.Error())

		repo, _ = createTestRepository(t, createTestStateWithPolicy)
		refName := "refs/heads/main"

		// Policy violation
		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 3, gpgUnauthorizedKeyBytes)
		entry := rsl.NewReferenceEntry(refName, commitIDs[2])
		common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgUnauthorizedKeyBytes)

		// Not policy violation by itself
		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 3, gpgKeyBytes)
		entry = rsl.NewReferenceEntry(refName, commitIDs[2])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)

		// Not policy violation by itself
		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 2, gpgKeyBytes)
		entry = rsl.NewReferenceEntry(refName, commitIDs[1])
		common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)

		verifier = NewPolicyVerifier(repo)

		// Verification passes because it's from a non-violating state only
		report, err := verifier.VerifyRefFromEntry(testCtx, refName, entryID)
		assert.NoError(t, err)
		assert.Equal(t, commitIDs[1], report.ExpectedTip)
	})

	t.Run("non-reference starting entry", func(t *testing.T) {
		tmpDir := t.TempDir()
		repo := gitinterface.CreateTestGitRepository(t, tmpDir, false)
		verifier := NewPolicyVerifier(repo)

		refName := "refs/heads/main"
		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)

		entry := rsl.NewReferenceEntry(refName, commitIDs[0])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)

		annotation := rsl.NewAnnotationEntry([]githash.Hash{entryID}, false, "test annotation")
		annotationID := common.CreateTestRSLAnnotationEntryCommit(t, repo, annotation, gpgKeyBytes)

		report, err := verifier.VerifyRefFromEntry(testCtx, refName, annotationID)
		assert.ErrorContains(t, err, "starting entry is not an RSL reference entry")
		assert.Nil(t, report)
	})
}

func TestVerifyRelativeForRefUsingPersons(t *testing.T) {
	t.Run("no recovery", func(t *testing.T) {
		repo, _ := createTestRepository(t, createTestStateWithPolicyUsingPersons)
		refName := "refs/heads/main"

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		firstEntry := rsl.NewReferenceEntry(refName, commitIDs[0])
		firstEntryID := common.CreateTestRSLReferenceEntryCommit(t, repo, firstEntry, gpgKeyBytes)
		firstEntry.ID = firstEntryID

		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		entry := rsl.NewReferenceEntry(refName, commitIDs[0])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		verifier := NewPolicyVerifier(repo)
		report, err := verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.NoError(t, err)
		assert.Equal(t, firstEntry.GetID(), report.FirstRSLEntryVerified)
		assert.Equal(t, entry.GetID(), report.LastRSLEntryVerified)

		report, err = verifier.VerifyRelativeForRef(testCtx, entry, firstEntry, refName)
		assert.ErrorIs(t, err, rsl.ErrRSLEntryNotFound)
		assert.Nil(t, report)
	})

	t.Run("no recovery, first entry is the very first entry", func(t *testing.T) {
		repo, _ := createTestRepository(t, createTestStateWithPolicyUsingPersons)
		refName := "refs/heads/main"

		firstEntry, _, err := rsl.GetFirstEntry(repo)
		if err != nil {
			t.Fatal(err)
		}

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		entry := rsl.NewReferenceEntry(refName, commitIDs[0])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		verifier := NewPolicyVerifier(repo)
		report, err := verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.NoError(t, err)
		assert.Equal(t, firstEntry.GetID(), report.FirstRSLEntryVerified)
		assert.Equal(t, entry.GetID(), report.LastRSLEntryVerified)

		report, err = verifier.VerifyRelativeForRef(testCtx, entry, firstEntry, refName)
		assert.ErrorIs(t, err, rsl.ErrRSLEntryNotFound)
		assert.Nil(t, report)
	})

	t.Run("no recovery, first entry is the very first entry but policy is not applied", func(t *testing.T) {
		repo, _ := createTestRepository(t, createTestStateWithPolicyUsingPersons)
		currentRSLTip, err := repo.GetReference(rsl.Ref)
		if err != nil {
			t.Fatal(err)
		}
		currentRSLTipInfo, err := repo.GetCommitInfo(currentRSLTip)
		if err != nil {
			t.Fatal(err)
		}
		if err := repo.SetReference(rsl.Ref, currentRSLTipInfo.ParentIDs[0]); err != nil {
			// Set to parent -> this is policy staging
			t.Fatal(err)
		}

		refName := "refs/heads/main"

		firstEntry, _, err := rsl.GetFirstEntry(repo)
		if err != nil {
			t.Fatal(err)
		}

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		entry := rsl.NewReferenceEntry(refName, commitIDs[0])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		verifier := NewPolicyVerifier(repo)
		report, err := verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.ErrorIs(t, err, ErrPolicyNotFound)
		assert.Nil(t, report)
	})

	t.Run("with recovery, commit-same, recovered by authorized user", func(t *testing.T) {
		repo, _ := createTestRepository(t, createTestStateWithPolicyUsingPersons)
		refName := "refs/heads/main"

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		firstEntry := rsl.NewReferenceEntry(refName, commitIDs[0])
		firstEntryID := common.CreateTestRSLReferenceEntryCommit(t, repo, firstEntry, gpgKeyBytes)
		firstEntry.ID = firstEntryID

		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		entry := rsl.NewReferenceEntry(refName, commitIDs[0])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		verifier := NewPolicyVerifier(repo)
		report, err := verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.NoError(t, err)
		assert.Equal(t, firstEntry.GetID(), report.FirstRSLEntryVerified)
		assert.Equal(t, entry.GetID(), report.LastRSLEntryVerified)

		validCommitID := commitIDs[0] // track this for later
		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 5, gpgUnauthorizedKeyBytes)
		entry = rsl.NewReferenceEntry(refName, commitIDs[len(commitIDs)-1])
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgUnauthorizedKeyBytes)
		entry.ID = entryID

		// It's in an invalid state right now, error out
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)

		// Fix using the known-good commit
		if err := repo.SetReference(refName, validCommitID); err != nil {
			t.Fatal(err)
		}
		// Create a skip annotation for the invalid entry
		annotation := rsl.NewAnnotationEntry([]githash.Hash{entryID}, true, "invalid entry")
		annotationID := common.CreateTestRSLAnnotationEntryCommit(t, repo, annotation, gpgKeyBytes)
		annotation.ID = annotationID
		// Create a new entry moving branch back to valid commit
		entry = rsl.NewReferenceEntry(refName, validCommitID)
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		// No error anymore
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.NoError(t, err)
		assert.Equal(t, firstEntry.GetID(), report.FirstRSLEntryVerified)
		assert.Equal(t, entry.GetID(), report.LastRSLEntryVerified)
	})

	t.Run("with recovery, commit-same, recovered by unauthorized user", func(t *testing.T) {
		repo, _ := createTestRepository(t, createTestStateWithPolicyUsingPersons)
		refName := "refs/heads/main"

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		firstEntry := rsl.NewReferenceEntry(refName, commitIDs[0])
		firstEntryID := common.CreateTestRSLReferenceEntryCommit(t, repo, firstEntry, gpgKeyBytes)
		firstEntry.ID = firstEntryID

		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		entry := rsl.NewReferenceEntry(refName, commitIDs[0])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		verifier := NewPolicyVerifier(repo)
		report, err := verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.NoError(t, err)
		assert.Equal(t, firstEntry.GetID(), report.FirstRSLEntryVerified)
		assert.Equal(t, entry.GetID(), report.LastRSLEntryVerified)

		validCommitID := commitIDs[0] // track this for later
		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 5, gpgUnauthorizedKeyBytes)
		entry = rsl.NewReferenceEntry(refName, commitIDs[len(commitIDs)-1])
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgUnauthorizedKeyBytes)
		entry.ID = entryID

		// It's in an invalid state right now, error out
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)

		// Fix using the known-good commit
		if err := repo.SetReference(refName, validCommitID); err != nil {
			t.Fatal(err)
		}
		// Create a skip annotation for the invalid entry
		annotation := rsl.NewAnnotationEntry([]githash.Hash{entryID}, true, "invalid entry")
		annotationID := common.CreateTestRSLAnnotationEntryCommit(t, repo, annotation, gpgUnauthorizedKeyBytes)
		annotation.ID = annotationID
		// Create a new entry moving branch back to valid commit
		entry = rsl.NewReferenceEntry(refName, validCommitID)
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgUnauthorizedKeyBytes)
		entry.ID = entryID

		// No error anymore
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.NoError(t, err)
		assert.Equal(t, firstEntry.GetID(), report.FirstRSLEntryVerified)
		assert.Equal(t, entry.GetID(), report.LastRSLEntryVerified)
	})

	t.Run("with recovery, tree-same, recovered by authorized user", func(t *testing.T) {
		repo, _ := createTestRepository(t, createTestStateWithPolicyUsingPersons)
		refName := "refs/heads/main"

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		firstEntry := rsl.NewReferenceEntry(refName, commitIDs[0])
		firstEntryID := common.CreateTestRSLReferenceEntryCommit(t, repo, firstEntry, gpgKeyBytes)
		firstEntry.ID = firstEntryID

		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		entry := rsl.NewReferenceEntry(refName, commitIDs[0])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		verifier := NewPolicyVerifier(repo)
		report, err := verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.NoError(t, err)
		assert.Equal(t, firstEntry.GetID(), report.FirstRSLEntryVerified)
		assert.Equal(t, entry.GetID(), report.LastRSLEntryVerified)

		validCommitID := commitIDs[0] // track this for later
		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 5, gpgUnauthorizedKeyBytes)
		entry = rsl.NewReferenceEntry(refName, commitIDs[len(commitIDs)-1])
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgUnauthorizedKeyBytes)
		entry.ID = entryID

		// It's in an invalid state right now, error out
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)

		// Fix using the known-good commit's tree
		validCommitInfo, err := repo.GetCommitInfo(validCommitID)
		if err != nil {
			t.Fatal(err)
		}
		validTreeID := validCommitInfo.TreeID

		newCommitID, err := repo.CommitUsingSpecificKey(validTreeID, refName, "Revert invalid commit\n", gpgKeyBytes)
		if err != nil {
			t.Fatal(err)
		}

		// Create a skip annotation for the invalid entry
		annotation := rsl.NewAnnotationEntry([]githash.Hash{entryID}, true, "invalid entry")
		annotationID := common.CreateTestRSLAnnotationEntryCommit(t, repo, annotation, gpgKeyBytes)
		annotation.ID = annotationID
		// Create a new entry moving branch back to valid commit
		entry = rsl.NewReferenceEntry(refName, newCommitID)
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		// No error anymore
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.NoError(t, err)
		assert.Equal(t, firstEntry.GetID(), report.FirstRSLEntryVerified)
		assert.Equal(t, entry.GetID(), report.LastRSLEntryVerified)
	})

	t.Run("with recovery, tree-same, recovered by unauthorized user", func(t *testing.T) {
		repo, _ := createTestRepository(t, createTestStateWithPolicyUsingPersons)
		refName := "refs/heads/main"

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		firstEntry := rsl.NewReferenceEntry(refName, commitIDs[0])
		firstEntryID := common.CreateTestRSLReferenceEntryCommit(t, repo, firstEntry, gpgKeyBytes)
		firstEntry.ID = firstEntryID

		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		entry := rsl.NewReferenceEntry(refName, commitIDs[0])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		verifier := NewPolicyVerifier(repo)
		report, err := verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.NoError(t, err)
		assert.Equal(t, firstEntry.GetID(), report.FirstRSLEntryVerified)
		assert.Equal(t, entry.GetID(), report.LastRSLEntryVerified)

		validCommitID := commitIDs[0] // track this for later
		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 5, gpgUnauthorizedKeyBytes)
		entry = rsl.NewReferenceEntry(refName, commitIDs[len(commitIDs)-1])
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgUnauthorizedKeyBytes)
		entry.ID = entryID

		// It's in an invalid state right now, error out
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)

		// Fix using the known-good commit's tree
		validCommitInfo, err := repo.GetCommitInfo(validCommitID)
		if err != nil {
			t.Fatal(err)
		}
		validTreeID := validCommitInfo.TreeID

		newCommitID, err := repo.CommitUsingSpecificKey(validTreeID, refName, "Revert invalid commit\n", gpgUnauthorizedKeyBytes)
		if err != nil {
			t.Fatal(err)
		}

		// Create a skip annotation for the invalid entry
		annotation := rsl.NewAnnotationEntry([]githash.Hash{entryID}, true, "invalid entry")
		annotationID := common.CreateTestRSLAnnotationEntryCommit(t, repo, annotation, gpgUnauthorizedKeyBytes)
		annotation.ID = annotationID
		// Create a new entry moving branch back to valid commit
		entry = rsl.NewReferenceEntry(refName, newCommitID)
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgUnauthorizedKeyBytes)
		entry.ID = entryID

		// No error anymore
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.NoError(t, err)
		assert.Equal(t, firstEntry.GetID(), report.FirstRSLEntryVerified)
		assert.Equal(t, entry.GetID(), report.LastRSLEntryVerified)
	})

	t.Run("with recovery, commit-same, multiple invalid entries, recovered by authorized user", func(t *testing.T) {
		repo, _ := createTestRepository(t, createTestStateWithPolicyUsingPersons)
		refName := "refs/heads/main"

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		firstEntry := rsl.NewReferenceEntry(refName, commitIDs[0])
		firstEntryID := common.CreateTestRSLReferenceEntryCommit(t, repo, firstEntry, gpgKeyBytes)
		firstEntry.ID = firstEntryID

		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		entry := rsl.NewReferenceEntry(refName, commitIDs[0])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		verifier := NewPolicyVerifier(repo)
		report, err := verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.NoError(t, err)
		assert.Equal(t, firstEntry.GetID(), report.FirstRSLEntryVerified)
		assert.Equal(t, entry.GetID(), report.LastRSLEntryVerified)

		validCommitID := commitIDs[0] // track this for later
		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgUnauthorizedKeyBytes)
		entry = rsl.NewReferenceEntry(refName, commitIDs[0])
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgUnauthorizedKeyBytes)
		entry.ID = entryID

		// It's in an invalid state right now, error out
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)

		invalidEntryIDs := []githash.Hash{entryID}

		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 5, gpgUnauthorizedKeyBytes)
		entry = rsl.NewReferenceEntry(refName, commitIDs[len(commitIDs)-1])
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgUnauthorizedKeyBytes)
		entry.ID = entryID

		// It's still in an invalid state right now, error out
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)

		invalidEntryIDs = append(invalidEntryIDs, entryID)

		// Fix using the known-good commit
		if err := repo.SetReference(refName, validCommitID); err != nil {
			t.Fatal(err)
		}
		// Create a skip annotation for the invalid entries
		annotation := rsl.NewAnnotationEntry(invalidEntryIDs, true, "invalid entry")
		annotationID := common.CreateTestRSLAnnotationEntryCommit(t, repo, annotation, gpgKeyBytes)
		annotation.ID = annotationID
		// Create a new entry moving branch back to valid commit
		entry = rsl.NewReferenceEntry(refName, validCommitID)
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		// No error anymore
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.NoError(t, err)
		assert.Equal(t, firstEntry.GetID(), report.FirstRSLEntryVerified)
		assert.Equal(t, entry.GetID(), report.LastRSLEntryVerified)
	})

	t.Run("with recovery, commit-same, unskipped invalid entries, recovered by authorized user", func(t *testing.T) {
		repo, _ := createTestRepository(t, createTestStateWithPolicyUsingPersons)
		refName := "refs/heads/main"

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		firstEntry := rsl.NewReferenceEntry(refName, commitIDs[0])
		firstEntryID := common.CreateTestRSLReferenceEntryCommit(t, repo, firstEntry, gpgKeyBytes)
		firstEntry.ID = firstEntryID

		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		entry := rsl.NewReferenceEntry(refName, commitIDs[0])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		verifier := NewPolicyVerifier(repo)
		report, err := verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.NoError(t, err)
		assert.Equal(t, firstEntry.GetID(), report.FirstRSLEntryVerified)
		assert.Equal(t, entry.GetID(), report.LastRSLEntryVerified)

		validCommitID := commitIDs[0] // track this for later
		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgUnauthorizedKeyBytes)
		entry = rsl.NewReferenceEntry(refName, commitIDs[0])
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgUnauthorizedKeyBytes)
		entry.ID = entryID

		// It's in an invalid state right now, error out
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)

		invalidEntryIDs := []githash.Hash{entryID}

		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 5, gpgUnauthorizedKeyBytes)
		entry = rsl.NewReferenceEntry(refName, commitIDs[len(commitIDs)-1])
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgUnauthorizedKeyBytes)
		entry.ID = entryID

		// It's still in an invalid state right now, error out
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)

		// Fix using the known-good commit
		if err := repo.SetReference(refName, validCommitID); err != nil {
			t.Fatal(err)
		}
		// Create a skip annotation for only one invalid entry
		annotation := rsl.NewAnnotationEntry(invalidEntryIDs, true, "invalid entry")
		annotationID := common.CreateTestRSLAnnotationEntryCommit(t, repo, annotation, gpgKeyBytes)
		annotation.ID = annotationID
		// Create a new entry moving branch back to valid commit
		entry = rsl.NewReferenceEntry(refName, validCommitID)
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		// An invalid entry is not marked as skipped
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.ErrorIs(t, err, ErrInvalidEntryNotSkipped)
		assert.Nil(t, report)
	})

	t.Run("with recovery, commit-same, recovered by authorized user, last good state is due to recovery", func(t *testing.T) {
		repo, _ := createTestRepository(t, createTestStateWithPolicyUsingPersons)
		refName := "refs/heads/main"

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		firstEntry := rsl.NewReferenceEntry(refName, commitIDs[0])
		firstEntryID := common.CreateTestRSLReferenceEntryCommit(t, repo, firstEntry, gpgKeyBytes)
		firstEntry.ID = firstEntryID

		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		entry := rsl.NewReferenceEntry(refName, commitIDs[0])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		verifier := NewPolicyVerifier(repo)
		report, err := verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.NoError(t, err)
		assert.Equal(t, firstEntry.GetID(), report.FirstRSLEntryVerified)
		assert.Equal(t, entry.GetID(), report.LastRSLEntryVerified)

		validCommitID := commitIDs[0] // track this for later
		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 5, gpgUnauthorizedKeyBytes)
		entry = rsl.NewReferenceEntry(refName, commitIDs[len(commitIDs)-1])
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgUnauthorizedKeyBytes)
		entry.ID = entryID

		// It's in an invalid state right now, error out
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)

		// Fix using the known-good commit
		if err := repo.SetReference(refName, validCommitID); err != nil {
			t.Fatal(err)
		}
		// Create a skip annotation for the invalid entry
		annotation := rsl.NewAnnotationEntry([]githash.Hash{entryID}, true, "invalid entry")
		annotationID := common.CreateTestRSLAnnotationEntryCommit(t, repo, annotation, gpgKeyBytes)
		annotation.ID = annotationID
		// Create a new entry moving branch back to valid commit
		entry = rsl.NewReferenceEntry(refName, validCommitID)
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		// No error anymore
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.NoError(t, err)
		assert.Equal(t, firstEntry.GetID(), report.FirstRSLEntryVerified)
		assert.Equal(t, entry.GetID(), report.LastRSLEntryVerified)

		// Send it into invalid state again
		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 5, gpgUnauthorizedKeyBytes)
		entry = rsl.NewReferenceEntry(refName, commitIDs[len(commitIDs)-1])
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgUnauthorizedKeyBytes)
		entry.ID = entryID

		// It's in an invalid state right now, error out
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)

		// Fix using the known-good commit
		if err := repo.SetReference(refName, validCommitID); err != nil {
			t.Fatal(err)
		}
		// Create a skip annotation for the invalid entry
		annotation = rsl.NewAnnotationEntry([]githash.Hash{entryID}, true, "invalid entry")
		annotationID = common.CreateTestRSLAnnotationEntryCommit(t, repo, annotation, gpgKeyBytes)
		annotation.ID = annotationID
		// Create a new entry moving branch back to valid commit
		entry = rsl.NewReferenceEntry(refName, validCommitID)
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		// No error anymore
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.NoError(t, err)
		assert.Equal(t, firstEntry.GetID(), report.FirstRSLEntryVerified)
		assert.Equal(t, entry.GetID(), report.LastRSLEntryVerified)
	})

	t.Run("with recovery, error because recovery goes back too far, recovered by authorized user", func(t *testing.T) {
		repo, _ := createTestRepository(t, createTestStateWithPolicyUsingPersons)
		refName := "refs/heads/main"

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		firstEntry := rsl.NewReferenceEntry(refName, commitIDs[0])
		firstEntryID := common.CreateTestRSLReferenceEntryCommit(t, repo, firstEntry, gpgKeyBytes)
		firstEntry.ID = firstEntryID

		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 5, gpgKeyBytes)
		entry := rsl.NewReferenceEntry(refName, commitIDs[len(commitIDs)-1])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		verifier := NewPolicyVerifier(repo)
		report, err := verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.NoError(t, err)
		assert.Equal(t, firstEntry.GetID(), report.FirstRSLEntryVerified)
		assert.Equal(t, entry.GetID(), report.LastRSLEntryVerified)

		invalidLastGoodCommitID := commitIDs[len(commitIDs)-1]

		// Add more commits, change the number of commits to have different trees
		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 4, gpgKeyBytes)
		entry = rsl.NewReferenceEntry(refName, commitIDs[len(commitIDs)-1])
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.NoError(t, err)
		assert.Equal(t, firstEntry.GetID(), report.FirstRSLEntryVerified)
		assert.Equal(t, entry.GetID(), report.LastRSLEntryVerified)

		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 3, gpgUnauthorizedKeyBytes)
		entry = rsl.NewReferenceEntry(refName, commitIDs[len(commitIDs)-1])
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgUnauthorizedKeyBytes)
		entry.ID = entryID

		// It's in an invalid state right now, error out
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)

		// Fix using the invalid last good commit
		if err := repo.SetReference(refName, invalidLastGoodCommitID); err != nil {
			t.Fatal(err)
		}
		// Create a skip annotation for the invalid entry
		annotation := rsl.NewAnnotationEntry([]githash.Hash{entryID}, true, "invalid entry")
		annotationID := common.CreateTestRSLAnnotationEntryCommit(t, repo, annotation, gpgKeyBytes)
		annotation.ID = annotationID
		// Create a new entry moving branch back to invalid last good commit
		entry = rsl.NewReferenceEntry(refName, invalidLastGoodCommitID)
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		// No error anymore
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)
	})

	t.Run("with recovery but recovered entry is also skipped, tree-same, recovered by authorized user", func(t *testing.T) {
		repo, _ := createTestRepository(t, createTestStateWithPolicyUsingPersons)
		refName := "refs/heads/main"

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		firstEntry := rsl.NewReferenceEntry(refName, commitIDs[0])
		firstEntryID := common.CreateTestRSLReferenceEntryCommit(t, repo, firstEntry, gpgKeyBytes)
		firstEntry.ID = firstEntryID

		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		entry := rsl.NewReferenceEntry(refName, commitIDs[0])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		verifier := NewPolicyVerifier(repo)
		report, err := verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.NoError(t, err)
		assert.Equal(t, firstEntry.GetID(), report.FirstRSLEntryVerified)
		assert.Equal(t, entry.GetID(), report.LastRSLEntryVerified)

		validCommitID := commitIDs[0] // track this for later
		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 5, gpgUnauthorizedKeyBytes)
		entry = rsl.NewReferenceEntry(refName, commitIDs[len(commitIDs)-1])
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgUnauthorizedKeyBytes)
		entry.ID = entryID

		// It's in an invalid state right now, error out
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)

		// Fix using the known-good commit's tree
		validCommitInfo, err := repo.GetCommitInfo(validCommitID)
		if err != nil {
			t.Fatal(err)
		}
		validTreeID := validCommitInfo.TreeID

		newCommitID, err := repo.CommitUsingSpecificKey(validTreeID, refName, "Revert invalid commit\n", gpgKeyBytes)
		if err != nil {
			t.Fatal(err)
		}

		// Create a skip annotation for the invalid entry
		annotation := rsl.NewAnnotationEntry([]githash.Hash{entryID}, true, "invalid entry")
		annotationID := common.CreateTestRSLAnnotationEntryCommit(t, repo, annotation, gpgKeyBytes)
		annotation.ID = annotationID
		// Create a new entry moving branch back to valid commit
		entry = rsl.NewReferenceEntry(refName, newCommitID)
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		// No error anymore
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.NoError(t, err)
		assert.Equal(t, firstEntry.GetID(), report.FirstRSLEntryVerified)
		assert.Equal(t, entry.GetID(), report.LastRSLEntryVerified)

		// Skip the recovery entry as well
		annotation = rsl.NewAnnotationEntry([]githash.Hash{entryID}, true, "invalid entry")
		annotationID = common.CreateTestRSLAnnotationEntryCommit(t, repo, annotation, gpgKeyBytes)
		annotation.ID = annotationID
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)
	})

	t.Run("with annotation but no fix entry", func(t *testing.T) {
		repo, _ := createTestRepository(t, createTestStateWithPolicyUsingPersons)
		refName := "refs/heads/main"

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		firstEntry := rsl.NewReferenceEntry(refName, commitIDs[0])
		firstEntryID := common.CreateTestRSLReferenceEntryCommit(t, repo, firstEntry, gpgKeyBytes)
		firstEntry.ID = firstEntryID

		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		entry := rsl.NewReferenceEntry(refName, commitIDs[0])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		verifier := NewPolicyVerifier(repo)
		report, err := verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.NoError(t, err)
		assert.Equal(t, firstEntry.GetID(), report.FirstRSLEntryVerified)
		assert.Equal(t, entry.GetID(), report.LastRSLEntryVerified)

		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 5, gpgUnauthorizedKeyBytes)
		entry = rsl.NewReferenceEntry(refName, commitIDs[len(commitIDs)-1])
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgUnauthorizedKeyBytes)
		entry.ID = entryID

		// It's in an invalid state right now, error out
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)

		// Create a skip annotation for the invalid entry
		annotation := rsl.NewAnnotationEntry([]githash.Hash{entryID}, true, "invalid entry")
		annotationID := common.CreateTestRSLAnnotationEntryCommit(t, repo, annotation, gpgKeyBytes)
		annotation.ID = annotationID

		// No fix entry, error out
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)
	})
}

func TestVerifyMergeable(t *testing.T) {
	refName := "refs/heads/main"
	featureRefName := "refs/heads/feature"
	t.Run("base commit zero, mergeable using GitHub approval, RSL entry signature required", func(t *testing.T) {
		repo, _ := createTestRepository(t, createTestStateWithThresholdPolicyAndGitHubAppTrust)

		// We need to change the directory for this test because we `checkout`
		// for older Git versions, modifying the worktree. This chdir ensures
		// that the temporary directory is used as the worktree.
		t.Chdir(filepath.Join(repo.GetGitDir(), ".."))

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, featureRefName, 1, gpgKeyBytes)
		entry := rsl.NewReferenceEntry(featureRefName, commitIDs[0])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		commitInfo, err := repo.GetCommitInfo(commitIDs[0])
		if err != nil {
			t.Fatal(err)
		}
		commitTreeID := commitInfo.TreeID

		// Set up approval attestation with "john.doe"
		githubAppApproval, err := attestations.NewGitHubPullRequestApprovalAttestation(refName, gitinterface.ZeroHash.String(), commitTreeID.String(), []string{"john.doe"}, nil)
		if err != nil {
			t.Fatal(err)
		}

		// This signer for the GitHub app is trusted in the root setup by the
		// policy state creator helper
		signer := setupSSHKeysForSigning(t, targets1KeyBytes, targets1PubKeyBytes)

		env, err := dsse.CreateEnvelope(githubAppApproval)
		if err != nil {
			t.Fatal(err)
		}
		env, err = dsse.SignEnvelope(testCtx, env, signer)
		if err != nil {
			t.Fatal(err)
		}

		currentAttestations, err := attestations.LoadCurrentAttestations(repo)
		if err != nil {
			t.Fatal(err)
		}

		if err := currentAttestations.SetGitHubPullRequestApprovalAttestation(repo, env, "https://github.com", 1, tuf.GitHubAppRoleName, refName, gitinterface.ZeroHash.String(), commitTreeID.String()); err != nil {
			t.Fatal(err)
		}
		if err := currentAttestations.Commit(repo, "Add GitHub pull request approval", true, false); err != nil {
			t.Fatal(err)
		}

		verifier := NewPolicyVerifier(repo)
		rslSignatureRequired, err := verifier.VerifyMergeable(testCtx, refName, featureRefName)
		assert.NoError(t, err)
		assert.True(t, rslSignatureRequired)
	})

	t.Run("base commit zero, mergeable using mixed approvals, RSL entry signature required", func(t *testing.T) {
		repo, _ := createTestRepository(t, createTestStateWithThresholdPolicyAndGitHubAppTrustForMixedAttestations)

		// We need to change the directory for this test because we `checkout`
		// for older Git versions, modifying the worktree. This chdir ensures
		// that the temporary directory is used as the worktree.
		t.Chdir(filepath.Join(repo.GetGitDir(), ".."))

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, featureRefName, 1, gpgKeyBytes)
		entry := rsl.NewReferenceEntry(featureRefName, commitIDs[0])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		commitInfo, err := repo.GetCommitInfo(commitIDs[0])
		if err != nil {
			t.Fatal(err)
		}
		commitTreeID := commitInfo.TreeID

		currentAttestations, err := attestations.LoadCurrentAttestations(repo)
		if err != nil {
			t.Fatal(err)
		}

		// Set up approval attestation with "jill.doe"
		githubAppApproval, err := attestations.NewGitHubPullRequestApprovalAttestation(refName, gitinterface.ZeroHash.String(), commitTreeID.String(), []string{"jill.doe"}, nil)
		if err != nil {
			t.Fatal(err)
		}

		// This signer for the GitHub app is trusted in the root setup by the
		// policy state creator helper
		signer := setupSSHKeysForSigning(t, targets1KeyBytes, targets1PubKeyBytes)

		env, err := dsse.CreateEnvelope(githubAppApproval)
		if err != nil {
			t.Fatal(err)
		}
		env, err = dsse.SignEnvelope(testCtx, env, signer)
		if err != nil {
			t.Fatal(err)
		}

		if err := currentAttestations.SetGitHubPullRequestApprovalAttestation(repo, env, "https://github.com", 1, tuf.GitHubAppRoleName, refName, gitinterface.ZeroHash.String(), commitTreeID.String()); err != nil {
			t.Fatal(err)
		}

		// Set up reference authorization from "john.doe"
		refAuthorization, err := attestations.NewReferenceAuthorizationForCommit(refName, gitinterface.ZeroHash.String(), commitTreeID.String())
		if err != nil {
			t.Fatal(err)
		}

		// This signer is for the SSH keys associated with john.doe
		signer = setupSSHKeysForSigning(t, targets2KeyBytes, targets2PubKeyBytes)

		env, err = dsse.CreateEnvelope(refAuthorization)
		if err != nil {
			t.Fatal(err)
		}
		env, err = dsse.SignEnvelope(testCtx, env, signer)
		if err != nil {
			t.Fatal(err)
		}

		if err := currentAttestations.SetReferenceAuthorization(repo, env, refName, gitinterface.ZeroHash.String(), commitTreeID.String()); err != nil {
			t.Fatal(err)
		}

		if err := currentAttestations.Commit(repo, "Add GitHub pull request approval and reference authorization", true, false); err != nil {
			t.Fatal(err)
		}

		verifier := NewPolicyVerifier(repo)
		rslSignatureRequired, err := verifier.VerifyMergeable(testCtx, refName, featureRefName)
		assert.NoError(t, err)
		assert.True(t, rslSignatureRequired)
	})

	t.Run("base commit zero, mergeable using GitHub approval, RSL entry signature not required", func(t *testing.T) {
		repo, _ := createTestRepository(t, createTestStateWithThresholdPolicyAndGitHubAppTrust)

		// We need to change the directory for this test because we `checkout`
		// for older Git versions, modifying the worktree. This chdir ensures
		// that the temporary directory is used as the worktree.
		t.Chdir(filepath.Join(repo.GetGitDir(), ".."))

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, featureRefName, 1, gpgKeyBytes)
		entry := rsl.NewReferenceEntry(featureRefName, commitIDs[0])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		commitInfo, err := repo.GetCommitInfo(commitIDs[0])
		if err != nil {
			t.Fatal(err)
		}
		commitTreeID := commitInfo.TreeID

		// Add approval with "jane.doe" and "john.doe"
		githubAppApproval, err := attestations.NewGitHubPullRequestApprovalAttestation(refName, gitinterface.ZeroHash.String(), commitTreeID.String(), []string{"jane.doe", "john.doe"}, nil)
		if err != nil {
			t.Fatal(err)
		}

		// This signer for the GitHub app is trusted in the root setup by the
		// policy state creator helper
		signer := setupSSHKeysForSigning(t, targets1KeyBytes, targets1PubKeyBytes)

		env, err := dsse.CreateEnvelope(githubAppApproval)
		if err != nil {
			t.Fatal(err)
		}
		env, err = dsse.SignEnvelope(testCtx, env, signer)
		if err != nil {
			t.Fatal(err)
		}

		currentAttestations, err := attestations.LoadCurrentAttestations(repo)
		if err != nil {
			t.Fatal(err)
		}

		if err := currentAttestations.SetGitHubPullRequestApprovalAttestation(repo, env, "https://github.com", 1, tuf.GitHubAppRoleName, refName, gitinterface.ZeroHash.String(), commitTreeID.String()); err != nil {
			t.Fatal(err)
		}
		if err := currentAttestations.Commit(repo, "Add GitHub pull request approval", true, false); err != nil {
			t.Fatal(err)
		}

		verifier := NewPolicyVerifier(repo)
		rslSignatureRequired, err := verifier.VerifyMergeable(testCtx, refName, featureRefName)
		assert.NoError(t, err)
		assert.False(t, rslSignatureRequired)
	})

	t.Run("base commit zero, not mergeable", func(t *testing.T) {
		repo, _ := createTestRepository(t, createTestStateWithThresholdPolicyAndGitHubAppTrust)

		// We need to change the directory for this test because we `checkout`
		// for older Git versions, modifying the worktree. This chdir ensures
		// that the temporary directory is used as the worktree.
		t.Chdir(filepath.Join(repo.GetGitDir(), ".."))

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, featureRefName, 1, gpgKeyBytes)
		entry := rsl.NewReferenceEntry(featureRefName, commitIDs[0])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		commitInfo, err := repo.GetCommitInfo(commitIDs[0])
		if err != nil {
			t.Fatal(err)
		}
		commitTreeID := commitInfo.TreeID

		// Add approval with "alice" and "bob"
		// These are untrusted identities
		githubAppApproval, err := attestations.NewGitHubPullRequestApprovalAttestation(refName, gitinterface.ZeroHash.String(), commitTreeID.String(), []string{"alice", "bob"}, nil)
		if err != nil {
			t.Fatal(err)
		}

		// This signer for the GitHub app is trusted in the root setup by the
		// policy state creator helper
		signer := setupSSHKeysForSigning(t, targets1KeyBytes, targets1PubKeyBytes)

		env, err := dsse.CreateEnvelope(githubAppApproval)
		if err != nil {
			t.Fatal(err)
		}
		env, err = dsse.SignEnvelope(testCtx, env, signer)
		if err != nil {
			t.Fatal(err)
		}

		currentAttestations, err := attestations.LoadCurrentAttestations(repo)
		if err != nil {
			t.Fatal(err)
		}

		if err := currentAttestations.SetGitHubPullRequestApprovalAttestation(repo, env, "https://github.com", 1, tuf.GitHubAppRoleName, refName, gitinterface.ZeroHash.String(), commitTreeID.String()); err != nil {
			t.Fatal(err)
		}
		if err := currentAttestations.Commit(repo, "Add GitHub pull request approval", true, false); err != nil {
			t.Fatal(err)
		}

		verifier := NewPolicyVerifier(repo)
		rslSignatureRequired, err := verifier.VerifyMergeable(testCtx, refName, featureRefName)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.False(t, rslSignatureRequired)
	})

	t.Run("base commit not zero, mergeable using GitHub approval, RSL entry signature required", func(t *testing.T) {
		repo, _ := createTestRepository(t, createTestStateWithThresholdPolicyAndGitHubAppTrust)

		// We need to change the directory for this test because we `checkout`
		// for older Git versions, modifying the worktree. This chdir ensures
		// that the temporary directory is used as the worktree.
		t.Chdir(filepath.Join(repo.GetGitDir(), ".."))

		baseCommitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 2, gpgKeyBytes)
		baseEntry := rsl.NewReferenceEntry(refName, baseCommitIDs[1])
		baseEntryID := common.CreateTestRSLReferenceEntryCommit(t, repo, baseEntry, gpgKeyBytes)
		baseEntry.ID = baseEntryID

		if err := repo.SetReference("HEAD", baseCommitIDs[1]); err != nil {
			t.Fatal(err)
		}
		repo.RestoreWorktree(t)

		// Set feature to the same commit as main
		if err := repo.SetReference(featureRefName, baseCommitIDs[1]); err != nil {
			t.Fatal(err)
		}

		featureCommitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, featureRefName, 2, gpgKeyBytes)
		featureEntry := rsl.NewReferenceEntry(featureRefName, featureCommitIDs[1]) // latest commit
		featureEntryID := common.CreateTestRSLReferenceEntryCommit(t, repo, featureEntry, gpgKeyBytes)
		featureEntry.ID = featureEntryID

		commitInfo, err := repo.GetCommitInfo(featureCommitIDs[1]) // latest commit
		if err != nil {
			t.Fatal(err)
		}
		commitTreeID := commitInfo.TreeID

		// Set up approval attestation with "john.doe"
		githubAppApproval, err := attestations.NewGitHubPullRequestApprovalAttestation(refName, baseCommitIDs[1].String(), commitTreeID.String(), []string{"john.doe"}, nil)
		if err != nil {
			t.Fatal(err)
		}

		// This signer for the GitHub app is trusted in the root setup by the
		// policy state creator helper
		signer := setupSSHKeysForSigning(t, targets1KeyBytes, targets1PubKeyBytes)

		env, err := dsse.CreateEnvelope(githubAppApproval)
		if err != nil {
			t.Fatal(err)
		}
		env, err = dsse.SignEnvelope(testCtx, env, signer)
		if err != nil {
			t.Fatal(err)
		}

		currentAttestations, err := attestations.LoadCurrentAttestations(repo)
		if err != nil {
			t.Fatal(err)
		}

		if err := currentAttestations.SetGitHubPullRequestApprovalAttestation(repo, env, "https://github.com", 1, tuf.GitHubAppRoleName, refName, baseCommitIDs[1].String(), commitTreeID.String()); err != nil {
			t.Fatal(err)
		}
		if err := currentAttestations.Commit(repo, "Add GitHub pull request approval", true, false); err != nil {
			t.Fatal(err)
		}

		verifier := NewPolicyVerifier(repo)
		rslSignatureRequired, err := verifier.VerifyMergeable(testCtx, refName, featureRefName)
		assert.NoError(t, err)
		assert.True(t, rslSignatureRequired)
	})

	t.Run("base commit not zero, mergeable using mixed approvals, RSL entry signature required", func(t *testing.T) {
		repo, _ := createTestRepository(t, createTestStateWithThresholdPolicyAndGitHubAppTrustForMixedAttestations)

		// We need to change the directory for this test because we `checkout`
		// for older Git versions, modifying the worktree. This chdir ensures
		// that the temporary directory is used as the worktree.
		t.Chdir(filepath.Join(repo.GetGitDir(), ".."))

		baseCommitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 2, gpgKeyBytes)
		baseEntry := rsl.NewReferenceEntry(refName, baseCommitIDs[1])
		baseEntryID := common.CreateTestRSLReferenceEntryCommit(t, repo, baseEntry, gpgKeyBytes)
		baseEntry.ID = baseEntryID

		if err := repo.SetReference("HEAD", baseCommitIDs[1]); err != nil {
			t.Fatal(err)
		}
		repo.RestoreWorktree(t)

		// Set feature to the same commit as main
		if err := repo.SetReference(featureRefName, baseCommitIDs[1]); err != nil {
			t.Fatal(err)
		}

		featureCommitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, featureRefName, 2, gpgKeyBytes)
		featureEntry := rsl.NewReferenceEntry(featureRefName, featureCommitIDs[1]) // latest commit
		featureEntryID := common.CreateTestRSLReferenceEntryCommit(t, repo, featureEntry, gpgKeyBytes)
		featureEntry.ID = featureEntryID

		commitInfo, err := repo.GetCommitInfo(featureCommitIDs[1]) // latest commit
		if err != nil {
			t.Fatal(err)
		}
		commitTreeID := commitInfo.TreeID

		currentAttestations, err := attestations.LoadCurrentAttestations(repo)
		if err != nil {
			t.Fatal(err)
		}

		// Set up approval attestation with "jill.doe"
		githubAppApproval, err := attestations.NewGitHubPullRequestApprovalAttestation(refName, baseCommitIDs[1].String(), commitTreeID.String(), []string{"jill.doe"}, nil)
		if err != nil {
			t.Fatal(err)
		}

		// This signer for the GitHub app is trusted in the root setup by the
		// policy state creator helper
		signer := setupSSHKeysForSigning(t, targets1KeyBytes, targets1PubKeyBytes)

		env, err := dsse.CreateEnvelope(githubAppApproval)
		if err != nil {
			t.Fatal(err)
		}
		env, err = dsse.SignEnvelope(testCtx, env, signer)
		if err != nil {
			t.Fatal(err)
		}

		if err := currentAttestations.SetGitHubPullRequestApprovalAttestation(repo, env, "https://github.com", 1, tuf.GitHubAppRoleName, refName, baseCommitIDs[1].String(), commitTreeID.String()); err != nil {
			t.Fatal(err)
		}

		// Set up reference authorization from "john.doe"
		refAuthorization, err := attestations.NewReferenceAuthorizationForCommit(refName, baseCommitIDs[1].String(), commitTreeID.String())
		if err != nil {
			t.Fatal(err)
		}

		// This is the key associated with john.doe
		signer = setupSSHKeysForSigning(t, targets2KeyBytes, targets2PubKeyBytes)

		env, err = dsse.CreateEnvelope(refAuthorization)
		if err != nil {
			t.Fatal(err)
		}
		env, err = dsse.SignEnvelope(testCtx, env, signer)
		if err != nil {
			t.Fatal(err)
		}

		if err := currentAttestations.SetReferenceAuthorization(repo, env, refName, baseCommitIDs[1].String(), commitTreeID.String()); err != nil {
			t.Fatal(err)
		}

		if err := currentAttestations.Commit(repo, "Add GitHub pull request approval and reference authorization", true, false); err != nil {
			t.Fatal(err)
		}

		verifier := NewPolicyVerifier(repo)
		rslSignatureRequired, err := verifier.VerifyMergeable(testCtx, refName, featureRefName)
		assert.NoError(t, err)
		assert.True(t, rslSignatureRequired)
	})

	t.Run("base commit not zero, mergeable using GitHub approval, RSL entry signature not required", func(t *testing.T) {
		repo, _ := createTestRepository(t, createTestStateWithThresholdPolicyAndGitHubAppTrust)

		// We need to change the directory for this test because we `checkout`
		// for older Git versions, modifying the worktree. This chdir ensures
		// that the temporary directory is used as the worktree.
		t.Chdir(filepath.Join(repo.GetGitDir(), ".."))

		baseCommitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 2, gpgKeyBytes)
		baseEntry := rsl.NewReferenceEntry(refName, baseCommitIDs[1])
		baseEntryID := common.CreateTestRSLReferenceEntryCommit(t, repo, baseEntry, gpgKeyBytes)
		baseEntry.ID = baseEntryID

		if err := repo.SetReference("HEAD", baseCommitIDs[1]); err != nil {
			t.Fatal(err)
		}
		repo.RestoreWorktree(t)

		// Set feature to the same commit as main
		if err := repo.SetReference(featureRefName, baseCommitIDs[1]); err != nil {
			t.Fatal(err)
		}

		featureCommitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, featureRefName, 2, gpgKeyBytes)
		featureEntry := rsl.NewReferenceEntry(featureRefName, featureCommitIDs[1]) // latest commit
		featureEntryID := common.CreateTestRSLReferenceEntryCommit(t, repo, featureEntry, gpgKeyBytes)
		featureEntry.ID = featureEntryID

		commitInfo, err := repo.GetCommitInfo(featureCommitIDs[1]) // latest commit
		if err != nil {
			t.Fatal(err)
		}
		commitTreeID := commitInfo.TreeID

		// Add approval with "jane.doe" and "john.doe"
		githubAppApproval, err := attestations.NewGitHubPullRequestApprovalAttestation(refName, baseCommitIDs[1].String(), commitTreeID.String(), []string{"john.doe", "jane.doe"}, nil)
		if err != nil {
			t.Fatal(err)
		}

		// This signer for the GitHub app is trusted in the root setup by the
		// policy state creator helper
		signer := setupSSHKeysForSigning(t, targets1KeyBytes, targets1PubKeyBytes)

		env, err := dsse.CreateEnvelope(githubAppApproval)
		if err != nil {
			t.Fatal(err)
		}
		env, err = dsse.SignEnvelope(testCtx, env, signer)
		if err != nil {
			t.Fatal(err)
		}

		currentAttestations, err := attestations.LoadCurrentAttestations(repo)
		if err != nil {
			t.Fatal(err)
		}

		if err := currentAttestations.SetGitHubPullRequestApprovalAttestation(repo, env, "https://github.com", 1, tuf.GitHubAppRoleName, refName, baseCommitIDs[1].String(), commitTreeID.String()); err != nil {
			t.Fatal(err)
		}
		if err := currentAttestations.Commit(repo, "Add GitHub pull request approval", true, false); err != nil {
			t.Fatal(err)
		}

		verifier := NewPolicyVerifier(repo)
		rslSignatureRequired, err := verifier.VerifyMergeable(testCtx, refName, featureRefName)
		assert.NoError(t, err)
		assert.False(t, rslSignatureRequired)
	})

	t.Run("base commit not zero, not mergeable", func(t *testing.T) {
		repo, _ := createTestRepository(t, createTestStateWithThresholdPolicyAndGitHubAppTrust)

		// We need to change the directory for this test because we `checkout`
		// for older Git versions, modifying the worktree. This chdir ensures
		// that the temporary directory is used as the worktree.
		t.Chdir(filepath.Join(repo.GetGitDir(), ".."))

		baseCommitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 2, gpgKeyBytes)
		baseEntry := rsl.NewReferenceEntry(refName, baseCommitIDs[1])
		baseEntryID := common.CreateTestRSLReferenceEntryCommit(t, repo, baseEntry, gpgKeyBytes)
		baseEntry.ID = baseEntryID

		if err := repo.SetReference("HEAD", baseCommitIDs[1]); err != nil {
			t.Fatal(err)
		}
		repo.RestoreWorktree(t)

		// Set feature to the same commit as main
		if err := repo.SetReference(featureRefName, baseCommitIDs[1]); err != nil {
			t.Fatal(err)
		}

		featureCommitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, featureRefName, 2, gpgKeyBytes)
		featureEntry := rsl.NewReferenceEntry(featureRefName, featureCommitIDs[1]) // latest commit
		featureEntryID := common.CreateTestRSLReferenceEntryCommit(t, repo, featureEntry, gpgKeyBytes)
		featureEntry.ID = featureEntryID

		commitInfo, err := repo.GetCommitInfo(featureCommitIDs[1]) // latest commit
		if err != nil {
			t.Fatal(err)
		}
		commitTreeID := commitInfo.TreeID

		// Add approval with "alice" and "bob"
		// These are untrusted approvals
		githubAppApproval, err := attestations.NewGitHubPullRequestApprovalAttestation(refName, baseCommitIDs[1].String(), commitTreeID.String(), []string{"alice", "bob"}, nil)
		if err != nil {
			t.Fatal(err)
		}

		// This signer for the GitHub app is trusted in the root setup by the
		// policy state creator helper
		signer := setupSSHKeysForSigning(t, targets1KeyBytes, targets1PubKeyBytes)

		env, err := dsse.CreateEnvelope(githubAppApproval)
		if err != nil {
			t.Fatal(err)
		}
		env, err = dsse.SignEnvelope(testCtx, env, signer)
		if err != nil {
			t.Fatal(err)
		}

		currentAttestations, err := attestations.LoadCurrentAttestations(repo)
		if err != nil {
			t.Fatal(err)
		}

		if err := currentAttestations.SetGitHubPullRequestApprovalAttestation(repo, env, "https://github.com", 1, tuf.GitHubAppRoleName, refName, baseCommitIDs[1].String(), commitTreeID.String()); err != nil {
			t.Fatal(err)
		}
		if err := currentAttestations.Commit(repo, "Add GitHub pull request approval", true, false); err != nil {
			t.Fatal(err)
		}

		verifier := NewPolicyVerifier(repo)
		rslSignatureRequired, err := verifier.VerifyMergeable(testCtx, refName, featureRefName)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.False(t, rslSignatureRequired)
	})

	t.Run("unprotected base branch", func(t *testing.T) {
		refName := "refs/heads/unprotected" // overriding refName

		repo, _ := createTestRepository(t, createTestStateWithPolicy)

		baseCommitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 2, gpgKeyBytes)
		baseEntry := rsl.NewReferenceEntry(refName, baseCommitIDs[1])
		baseEntryID := common.CreateTestRSLReferenceEntryCommit(t, repo, baseEntry, gpgKeyBytes)
		baseEntry.ID = baseEntryID

		if err := repo.SetReference("HEAD", baseCommitIDs[1]); err != nil {
			t.Fatal(err)
		}

		// Set feature to the same commit as base
		if err := repo.SetReference(featureRefName, baseCommitIDs[1]); err != nil {
			t.Fatal(err)
		}

		featureCommitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, featureRefName, 2, gpgKeyBytes)
		featureEntry := rsl.NewReferenceEntry(featureRefName, featureCommitIDs[1]) // latest commit
		featureEntryID := common.CreateTestRSLReferenceEntryCommit(t, repo, featureEntry, gpgKeyBytes)
		featureEntry.ID = featureEntryID

		verifier := NewPolicyVerifier(repo)
		rslSignatureRequired, err := verifier.VerifyMergeable(testCtx, refName, featureRefName)
		assert.NoError(t, err)
		assert.False(t, rslSignatureRequired)
	})
}

func TestVerifyMergeableForCommit(t *testing.T) {
	refName := "refs/heads/main"
	featureRefName := "refs/heads/feature"

	t.Run("base commit zero, mergeable using GitHub approval, RSL entry signature required", func(t *testing.T) {
		repo, _ := createTestRepository(t, createTestStateWithThresholdPolicyAndGitHubAppTrust)

		// We need to change the directory for this test because we `checkout`
		// for older Git versions, modifying the worktree. This chdir ensures
		// that the temporary directory is used as the worktree.
		t.Chdir(filepath.Join(repo.GetGitDir(), ".."))

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, featureRefName, 1, gpgKeyBytes)
		featureID := commitIDs[0]

		commitInfo, err := repo.GetCommitInfo(featureID)
		if err != nil {
			t.Fatal(err)
		}
		commitTreeID := commitInfo.TreeID

		// Set up approval attestation with "john.doe"
		githubAppApproval, err := attestations.NewGitHubPullRequestApprovalAttestation(refName, gitinterface.ZeroHash.String(), commitTreeID.String(), []string{"john.doe"}, nil)
		if err != nil {
			t.Fatal(err)
		}

		// This signer for the GitHub app is trusted in the root setup by the
		// policy state creator helper
		signer := setupSSHKeysForSigning(t, targets1KeyBytes, targets1PubKeyBytes)

		env, err := dsse.CreateEnvelope(githubAppApproval)
		if err != nil {
			t.Fatal(err)
		}
		env, err = dsse.SignEnvelope(testCtx, env, signer)
		if err != nil {
			t.Fatal(err)
		}

		currentAttestations, err := attestations.LoadCurrentAttestations(repo)
		if err != nil {
			t.Fatal(err)
		}

		if err := currentAttestations.SetGitHubPullRequestApprovalAttestation(repo, env, "https://github.com", 1, tuf.GitHubAppRoleName, refName, gitinterface.ZeroHash.String(), commitTreeID.String()); err != nil {
			t.Fatal(err)
		}
		if err := currentAttestations.Commit(repo, "Add GitHub pull request approval", true, false); err != nil {
			t.Fatal(err)
		}

		verifier := NewPolicyVerifier(repo)
		rslSignatureRequired, err := verifier.VerifyMergeableForCommit(testCtx, refName, featureID)
		assert.NoError(t, err)
		assert.True(t, rslSignatureRequired)
	})

	t.Run("base commit zero, mergeable using mixed approvals, RSL entry signature required", func(t *testing.T) {
		repo, _ := createTestRepository(t, createTestStateWithThresholdPolicyAndGitHubAppTrustForMixedAttestations)

		// We need to change the directory for this test because we `checkout`
		// for older Git versions, modifying the worktree. This chdir ensures
		// that the temporary directory is used as the worktree.
		t.Chdir(filepath.Join(repo.GetGitDir(), ".."))

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, featureRefName, 1, gpgKeyBytes)
		featureID := commitIDs[0]

		commitInfo, err := repo.GetCommitInfo(featureID)
		if err != nil {
			t.Fatal(err)
		}
		commitTreeID := commitInfo.TreeID

		currentAttestations, err := attestations.LoadCurrentAttestations(repo)
		if err != nil {
			t.Fatal(err)
		}

		// Set up approval attestation with "jill.doe"
		githubAppApproval, err := attestations.NewGitHubPullRequestApprovalAttestation(refName, gitinterface.ZeroHash.String(), commitTreeID.String(), []string{"jill.doe"}, nil)
		if err != nil {
			t.Fatal(err)
		}

		// This signer for the GitHub app is trusted in the root setup by the
		// policy state creator helper
		signer := setupSSHKeysForSigning(t, targets1KeyBytes, targets1PubKeyBytes)

		env, err := dsse.CreateEnvelope(githubAppApproval)
		if err != nil {
			t.Fatal(err)
		}
		env, err = dsse.SignEnvelope(testCtx, env, signer)
		if err != nil {
			t.Fatal(err)
		}

		if err := currentAttestations.SetGitHubPullRequestApprovalAttestation(repo, env, "https://github.com", 1, tuf.GitHubAppRoleName, refName, gitinterface.ZeroHash.String(), commitTreeID.String()); err != nil {
			t.Fatal(err)
		}

		// Set up reference authorization from "john.doe"
		refAuthorization, err := attestations.NewReferenceAuthorizationForCommit(refName, gitinterface.ZeroHash.String(), commitTreeID.String())
		if err != nil {
			t.Fatal(err)
		}

		// This signer is for the SSH keys associated with john.doe
		signer = setupSSHKeysForSigning(t, targets2KeyBytes, targets2PubKeyBytes)

		env, err = dsse.CreateEnvelope(refAuthorization)
		if err != nil {
			t.Fatal(err)
		}
		env, err = dsse.SignEnvelope(testCtx, env, signer)
		if err != nil {
			t.Fatal(err)
		}

		if err := currentAttestations.SetReferenceAuthorization(repo, env, refName, gitinterface.ZeroHash.String(), commitTreeID.String()); err != nil {
			t.Fatal(err)
		}

		if err := currentAttestations.Commit(repo, "Add GitHub pull request approval and reference authorization", true, false); err != nil {
			t.Fatal(err)
		}

		verifier := NewPolicyVerifier(repo)
		rslSignatureRequired, err := verifier.VerifyMergeableForCommit(testCtx, refName, featureID)
		assert.NoError(t, err)
		assert.True(t, rslSignatureRequired)
	})

	t.Run("base commit zero, mergeable using GitHub approval, RSL entry signature not required", func(t *testing.T) {
		repo, _ := createTestRepository(t, createTestStateWithThresholdPolicyAndGitHubAppTrust)

		// We need to change the directory for this test because we `checkout`
		// for older Git versions, modifying the worktree. This chdir ensures
		// that the temporary directory is used as the worktree.
		t.Chdir(filepath.Join(repo.GetGitDir(), ".."))

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, featureRefName, 1, gpgKeyBytes)
		featureID := commitIDs[0]

		commitInfo, err := repo.GetCommitInfo(featureID)
		if err != nil {
			t.Fatal(err)
		}
		commitTreeID := commitInfo.TreeID

		// Add approval with "jane.doe" and "john.doe"
		githubAppApproval, err := attestations.NewGitHubPullRequestApprovalAttestation(refName, gitinterface.ZeroHash.String(), commitTreeID.String(), []string{"jane.doe", "john.doe"}, nil)
		if err != nil {
			t.Fatal(err)
		}

		// This signer for the GitHub app is trusted in the root setup by the
		// policy state creator helper
		signer := setupSSHKeysForSigning(t, targets1KeyBytes, targets1PubKeyBytes)

		env, err := dsse.CreateEnvelope(githubAppApproval)
		if err != nil {
			t.Fatal(err)
		}
		env, err = dsse.SignEnvelope(testCtx, env, signer)
		if err != nil {
			t.Fatal(err)
		}

		currentAttestations, err := attestations.LoadCurrentAttestations(repo)
		if err != nil {
			t.Fatal(err)
		}

		if err := currentAttestations.SetGitHubPullRequestApprovalAttestation(repo, env, "https://github.com", 1, tuf.GitHubAppRoleName, refName, gitinterface.ZeroHash.String(), commitTreeID.String()); err != nil {
			t.Fatal(err)
		}
		if err := currentAttestations.Commit(repo, "Add GitHub pull request approval", true, false); err != nil {
			t.Fatal(err)
		}

		verifier := NewPolicyVerifier(repo)
		rslSignatureRequired, err := verifier.VerifyMergeableForCommit(testCtx, refName, featureID)
		assert.NoError(t, err)
		assert.False(t, rslSignatureRequired)
	})

	t.Run("base commit zero, not mergeable", func(t *testing.T) {
		repo, _ := createTestRepository(t, createTestStateWithThresholdPolicyAndGitHubAppTrust)

		// We need to change the directory for this test because we `checkout`
		// for older Git versions, modifying the worktree. This chdir ensures
		// that the temporary directory is used as the worktree.
		t.Chdir(filepath.Join(repo.GetGitDir(), ".."))

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, featureRefName, 1, gpgKeyBytes)
		featureID := commitIDs[0]

		commitInfo, err := repo.GetCommitInfo(featureID)
		if err != nil {
			t.Fatal(err)
		}
		commitTreeID := commitInfo.TreeID

		// Add approval with "alice" and "bob"
		// These are untrusted identities
		githubAppApproval, err := attestations.NewGitHubPullRequestApprovalAttestation(refName, gitinterface.ZeroHash.String(), commitTreeID.String(), []string{"alice", "bob"}, nil)
		if err != nil {
			t.Fatal(err)
		}

		// This signer for the GitHub app is trusted in the root setup by the
		// policy state creator helper
		signer := setupSSHKeysForSigning(t, targets1KeyBytes, targets1PubKeyBytes)

		env, err := dsse.CreateEnvelope(githubAppApproval)
		if err != nil {
			t.Fatal(err)
		}
		env, err = dsse.SignEnvelope(testCtx, env, signer)
		if err != nil {
			t.Fatal(err)
		}

		currentAttestations, err := attestations.LoadCurrentAttestations(repo)
		if err != nil {
			t.Fatal(err)
		}

		if err := currentAttestations.SetGitHubPullRequestApprovalAttestation(repo, env, "https://github.com", 1, tuf.GitHubAppRoleName, refName, gitinterface.ZeroHash.String(), commitTreeID.String()); err != nil {
			t.Fatal(err)
		}
		if err := currentAttestations.Commit(repo, "Add GitHub pull request approval", true, false); err != nil {
			t.Fatal(err)
		}

		verifier := NewPolicyVerifier(repo)
		rslSignatureRequired, err := verifier.VerifyMergeableForCommit(testCtx, refName, featureID)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.False(t, rslSignatureRequired)
	})

	t.Run("base commit not zero, mergeable using GitHub approval, RSL entry signature required", func(t *testing.T) {
		repo, _ := createTestRepository(t, createTestStateWithThresholdPolicyAndGitHubAppTrust)

		// We need to change the directory for this test because we `checkout`
		// for older Git versions, modifying the worktree. This chdir ensures
		// that the temporary directory is used as the worktree.
		t.Chdir(filepath.Join(repo.GetGitDir(), ".."))

		baseCommitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 2, gpgKeyBytes)
		baseEntry := rsl.NewReferenceEntry(refName, baseCommitIDs[1])
		baseEntryID := common.CreateTestRSLReferenceEntryCommit(t, repo, baseEntry, gpgKeyBytes)
		baseEntry.ID = baseEntryID

		if err := repo.SetReference("HEAD", baseCommitIDs[1]); err != nil {
			t.Fatal(err)
		}
		repo.RestoreWorktree(t)

		// Set feature to the same commit as main
		if err := repo.SetReference(featureRefName, baseCommitIDs[1]); err != nil {
			t.Fatal(err)
		}

		featureCommitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, featureRefName, 2, gpgKeyBytes)
		featureID := featureCommitIDs[1]

		commitInfo, err := repo.GetCommitInfo(featureID) // latest commit
		if err != nil {
			t.Fatal(err)
		}
		commitTreeID := commitInfo.TreeID

		// Set up approval attestation with "john.doe"
		githubAppApproval, err := attestations.NewGitHubPullRequestApprovalAttestation(refName, baseCommitIDs[1].String(), commitTreeID.String(), []string{"john.doe"}, nil)
		if err != nil {
			t.Fatal(err)
		}

		// This signer for the GitHub app is trusted in the root setup by the
		// policy state creator helper
		signer := setupSSHKeysForSigning(t, targets1KeyBytes, targets1PubKeyBytes)

		env, err := dsse.CreateEnvelope(githubAppApproval)
		if err != nil {
			t.Fatal(err)
		}
		env, err = dsse.SignEnvelope(testCtx, env, signer)
		if err != nil {
			t.Fatal(err)
		}

		currentAttestations, err := attestations.LoadCurrentAttestations(repo)
		if err != nil {
			t.Fatal(err)
		}

		if err := currentAttestations.SetGitHubPullRequestApprovalAttestation(repo, env, "https://github.com", 1, tuf.GitHubAppRoleName, refName, baseCommitIDs[1].String(), commitTreeID.String()); err != nil {
			t.Fatal(err)
		}
		if err := currentAttestations.Commit(repo, "Add GitHub pull request approval", true, false); err != nil {
			t.Fatal(err)
		}

		verifier := NewPolicyVerifier(repo)
		rslSignatureRequired, err := verifier.VerifyMergeableForCommit(testCtx, refName, featureID)
		assert.NoError(t, err)
		assert.True(t, rslSignatureRequired)
	})

	t.Run("base commit not zero, mergeable using mixed approvals, RSL entry signature required", func(t *testing.T) {
		repo, _ := createTestRepository(t, createTestStateWithThresholdPolicyAndGitHubAppTrustForMixedAttestations)

		// We need to change the directory for this test because we `checkout`
		// for older Git versions, modifying the worktree. This chdir ensures
		// that the temporary directory is used as the worktree.
		t.Chdir(filepath.Join(repo.GetGitDir(), ".."))

		baseCommitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 2, gpgKeyBytes)
		baseEntry := rsl.NewReferenceEntry(refName, baseCommitIDs[1])
		baseEntryID := common.CreateTestRSLReferenceEntryCommit(t, repo, baseEntry, gpgKeyBytes)
		baseEntry.ID = baseEntryID

		if err := repo.SetReference("HEAD", baseCommitIDs[1]); err != nil {
			t.Fatal(err)
		}
		repo.RestoreWorktree(t)

		// Set feature to the same commit as main
		if err := repo.SetReference(featureRefName, baseCommitIDs[1]); err != nil {
			t.Fatal(err)
		}

		featureCommitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, featureRefName, 2, gpgKeyBytes)
		featureID := featureCommitIDs[1]

		commitInfo, err := repo.GetCommitInfo(featureID) // latest commit
		if err != nil {
			t.Fatal(err)
		}
		commitTreeID := commitInfo.TreeID

		currentAttestations, err := attestations.LoadCurrentAttestations(repo)
		if err != nil {
			t.Fatal(err)
		}

		// Set up approval attestation with "jill.doe"
		githubAppApproval, err := attestations.NewGitHubPullRequestApprovalAttestation(refName, baseCommitIDs[1].String(), commitTreeID.String(), []string{"jill.doe"}, nil)
		if err != nil {
			t.Fatal(err)
		}

		// This signer for the GitHub app is trusted in the root setup by the
		// policy state creator helper
		signer := setupSSHKeysForSigning(t, targets1KeyBytes, targets1PubKeyBytes)

		env, err := dsse.CreateEnvelope(githubAppApproval)
		if err != nil {
			t.Fatal(err)
		}
		env, err = dsse.SignEnvelope(testCtx, env, signer)
		if err != nil {
			t.Fatal(err)
		}

		if err := currentAttestations.SetGitHubPullRequestApprovalAttestation(repo, env, "https://github.com", 1, tuf.GitHubAppRoleName, refName, baseCommitIDs[1].String(), commitTreeID.String()); err != nil {
			t.Fatal(err)
		}

		// Set up reference authorization from "john.doe"
		refAuthorization, err := attestations.NewReferenceAuthorizationForCommit(refName, baseCommitIDs[1].String(), commitTreeID.String())
		if err != nil {
			t.Fatal(err)
		}

		// This is the key associated with john.doe
		signer = setupSSHKeysForSigning(t, targets2KeyBytes, targets2PubKeyBytes)

		env, err = dsse.CreateEnvelope(refAuthorization)
		if err != nil {
			t.Fatal(err)
		}
		env, err = dsse.SignEnvelope(testCtx, env, signer)
		if err != nil {
			t.Fatal(err)
		}

		if err := currentAttestations.SetReferenceAuthorization(repo, env, refName, baseCommitIDs[1].String(), commitTreeID.String()); err != nil {
			t.Fatal(err)
		}

		if err := currentAttestations.Commit(repo, "Add GitHub pull request approval and reference authorization", true, false); err != nil {
			t.Fatal(err)
		}

		verifier := NewPolicyVerifier(repo)
		rslSignatureRequired, err := verifier.VerifyMergeableForCommit(testCtx, refName, featureID)
		assert.NoError(t, err)
		assert.True(t, rslSignatureRequired)
	})

	t.Run("base commit not zero, mergeable using GitHub approval, RSL entry signature not required", func(t *testing.T) {
		repo, _ := createTestRepository(t, createTestStateWithThresholdPolicyAndGitHubAppTrust)

		// We need to change the directory for this test because we `checkout`
		// for older Git versions, modifying the worktree. This chdir ensures
		// that the temporary directory is used as the worktree.
		t.Chdir(filepath.Join(repo.GetGitDir(), ".."))

		baseCommitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 2, gpgKeyBytes)
		baseEntry := rsl.NewReferenceEntry(refName, baseCommitIDs[1])
		baseEntryID := common.CreateTestRSLReferenceEntryCommit(t, repo, baseEntry, gpgKeyBytes)
		baseEntry.ID = baseEntryID

		if err := repo.SetReference("HEAD", baseCommitIDs[1]); err != nil {
			t.Fatal(err)
		}
		repo.RestoreWorktree(t)

		// Set feature to the same commit as main
		if err := repo.SetReference(featureRefName, baseCommitIDs[1]); err != nil {
			t.Fatal(err)
		}

		featureCommitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, featureRefName, 2, gpgKeyBytes)
		featureID := featureCommitIDs[1]

		commitInfo, err := repo.GetCommitInfo(featureID) // latest commit
		if err != nil {
			t.Fatal(err)
		}
		commitTreeID := commitInfo.TreeID

		// Add approval with "jane.doe" and "john.doe"
		githubAppApproval, err := attestations.NewGitHubPullRequestApprovalAttestation(refName, baseCommitIDs[1].String(), commitTreeID.String(), []string{"john.doe", "jane.doe"}, nil)
		if err != nil {
			t.Fatal(err)
		}

		// This signer for the GitHub app is trusted in the root setup by the
		// policy state creator helper
		signer := setupSSHKeysForSigning(t, targets1KeyBytes, targets1PubKeyBytes)

		env, err := dsse.CreateEnvelope(githubAppApproval)
		if err != nil {
			t.Fatal(err)
		}
		env, err = dsse.SignEnvelope(testCtx, env, signer)
		if err != nil {
			t.Fatal(err)
		}

		currentAttestations, err := attestations.LoadCurrentAttestations(repo)
		if err != nil {
			t.Fatal(err)
		}

		if err := currentAttestations.SetGitHubPullRequestApprovalAttestation(repo, env, "https://github.com", 1, tuf.GitHubAppRoleName, refName, baseCommitIDs[1].String(), commitTreeID.String()); err != nil {
			t.Fatal(err)
		}
		if err := currentAttestations.Commit(repo, "Add GitHub pull request approval", true, false); err != nil {
			t.Fatal(err)
		}

		verifier := NewPolicyVerifier(repo)
		rslSignatureRequired, err := verifier.VerifyMergeableForCommit(testCtx, refName, featureID)
		assert.NoError(t, err)
		assert.False(t, rslSignatureRequired)
	})

	t.Run("base commit not zero, not mergeable", func(t *testing.T) {
		repo, _ := createTestRepository(t, createTestStateWithThresholdPolicyAndGitHubAppTrust)

		// We need to change the directory for this test because we `checkout`
		// for older Git versions, modifying the worktree. This chdir ensures
		// that the temporary directory is used as the worktree.
		t.Chdir(filepath.Join(repo.GetGitDir(), ".."))

		baseCommitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 2, gpgKeyBytes)
		baseEntry := rsl.NewReferenceEntry(refName, baseCommitIDs[1])
		baseEntryID := common.CreateTestRSLReferenceEntryCommit(t, repo, baseEntry, gpgKeyBytes)
		baseEntry.ID = baseEntryID

		if err := repo.SetReference("HEAD", baseCommitIDs[1]); err != nil {
			t.Fatal(err)
		}
		repo.RestoreWorktree(t)

		// Set feature to the same commit as main
		if err := repo.SetReference(featureRefName, baseCommitIDs[1]); err != nil {
			t.Fatal(err)
		}

		featureCommitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, featureRefName, 2, gpgKeyBytes)
		featureID := featureCommitIDs[1]

		commitInfo, err := repo.GetCommitInfo(featureID) // latest commit
		if err != nil {
			t.Fatal(err)
		}
		commitTreeID := commitInfo.TreeID

		// Add approval with "alice" and "bob"
		// These are untrusted approvals
		githubAppApproval, err := attestations.NewGitHubPullRequestApprovalAttestation(refName, baseCommitIDs[1].String(), commitTreeID.String(), []string{"alice", "bob"}, nil)
		if err != nil {
			t.Fatal(err)
		}

		// This signer for the GitHub app is trusted in the root setup by the
		// policy state creator helper
		signer := setupSSHKeysForSigning(t, targets1KeyBytes, targets1PubKeyBytes)

		env, err := dsse.CreateEnvelope(githubAppApproval)
		if err != nil {
			t.Fatal(err)
		}
		env, err = dsse.SignEnvelope(testCtx, env, signer)
		if err != nil {
			t.Fatal(err)
		}

		currentAttestations, err := attestations.LoadCurrentAttestations(repo)
		if err != nil {
			t.Fatal(err)
		}

		if err := currentAttestations.SetGitHubPullRequestApprovalAttestation(repo, env, "https://github.com", 1, tuf.GitHubAppRoleName, refName, baseCommitIDs[1].String(), commitTreeID.String()); err != nil {
			t.Fatal(err)
		}
		if err := currentAttestations.Commit(repo, "Add GitHub pull request approval", true, false); err != nil {
			t.Fatal(err)
		}

		verifier := NewPolicyVerifier(repo)
		rslSignatureRequired, err := verifier.VerifyMergeableForCommit(testCtx, refName, featureID)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.False(t, rslSignatureRequired)
	})

	t.Run("unprotected base branch", func(t *testing.T) {
		refName := "refs/heads/unprotected" // overriding refName

		repo, _ := createTestRepository(t, createTestStateWithPolicy)

		// We need to change the directory for this test because we `checkout`
		// for older Git versions, modifying the worktree. This chdir ensures
		// that the temporary directory is used as the worktree.
		t.Chdir(filepath.Join(repo.GetGitDir(), ".."))

		baseCommitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 2, gpgKeyBytes)
		baseEntry := rsl.NewReferenceEntry(refName, baseCommitIDs[1])
		baseEntryID := common.CreateTestRSLReferenceEntryCommit(t, repo, baseEntry, gpgKeyBytes)
		baseEntry.ID = baseEntryID

		if err := repo.SetReference("HEAD", baseCommitIDs[1]); err != nil {
			t.Fatal(err)
		}

		// Set feature to the same commit as base
		if err := repo.SetReference(featureRefName, baseCommitIDs[1]); err != nil {
			t.Fatal(err)
		}

		featureCommitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, featureRefName, 2, gpgKeyBytes)
		featureID := featureCommitIDs[1]
		repo.RestoreWorktree(t)

		verifier := NewPolicyVerifier(repo)
		rslSignatureRequired, err := verifier.VerifyMergeableForCommit(testCtx, refName, featureID)
		assert.NoError(t, err)
		assert.False(t, rslSignatureRequired)
	})
}

func TestVerifyNetwork(t *testing.T) {
	t.Run("repository is up-to-date", func(t *testing.T) {
		controllerRepository, networkRepository := createControllerAndNetworkRepositories(t)

		networkState, err := LoadCurrentState(testCtx, networkRepository, PolicyRef)
		require.NoError(t, err)
		networkRootMetadata, err := networkState.GetRootMetadata(false)
		require.NoError(t, err)

		err = propagation.PropagateChangesFromUpstreamRepository(networkRepository, controllerRepository, getPropagationDirectivesForNetworkRepository(t, networkRootMetadata), false)
		require.NoError(t, err)

		verifier := NewPolicyVerifier(controllerRepository)
		err = verifier.VerifyNetwork(testCtx)
		assert.NoError(t, err)
	})

	t.Run("propagation not performed", func(t *testing.T) {
		controllerRepository, _ := createControllerAndNetworkRepositories(t)

		verifier := NewPolicyVerifier(controllerRepository)
		err := verifier.VerifyNetwork(testCtx)
		assert.ErrorIs(t, err, gitinterface.ErrTreeDoesNotHavePath)
	})

	t.Run("network repository does not declare controller repository", func(t *testing.T) {
		// This test does not use the helper, since we intentionally skip the
		// step where the network repository adds the controller repository
		controllerRepositoryLocation := t.TempDir()
		networkRepositoryLocation := t.TempDir()

		controllerRepository := gitinterface.CreateTestGitRepository(t, controllerRepositoryLocation, true)
		controllerState := createTestStateWithGlobalConstraintThreshold(t)
		controllerState.repository = controllerRepository

		networkRepository := gitinterface.CreateTestGitRepository(t, networkRepositoryLocation, false)
		networkState := createTestStateWithOnlyRoot(t)
		networkState.repository = networkRepository

		signer := setupSSHKeysForSigning(t, rootKeyBytes, rootPubKeyBytes)

		controllerRootMetadata, err := controllerState.GetRootMetadata(false)
		require.NoError(t, err)
		controllerRootMetadata.SetRepositoryLocation(controllerRepositoryLocation)
		err = controllerRootMetadata.EnableController()
		require.NoError(t, err)
		err = controllerRootMetadata.AddNetworkRepository("test", networkRepositoryLocation, []tuf.Principal{tufv01.NewKeyFromSSLibKey(signer.MetadataKey())})
		require.NoError(t, err)
		controllerRootEnv, err := dsse.CreateEnvelope(controllerRootMetadata)
		require.NoError(t, err)
		controllerRootEnv, err = dsse.SignEnvelope(testCtx, controllerRootEnv, signer)
		require.NoError(t, err)
		controllerState.Metadata.RootEnvelope = controllerRootEnv
		err = controllerState.preprocess()
		require.NoError(t, err)
		err = controllerState.Commit(controllerRepository, "Initial policy\n", true, false)
		require.NoError(t, err)
		err = Apply(testCtx, controllerRepository, false)
		require.NoError(t, err)

		networkRootMetadata, err := networkState.GetRootMetadata(false)
		require.NoError(t, err)
		networkRootEnv, err := dsse.CreateEnvelope(networkRootMetadata)
		require.NoError(t, err)
		networkRootEnv, err = dsse.SignEnvelope(testCtx, networkRootEnv, signer)
		require.NoError(t, err)
		networkState.Metadata.RootEnvelope = networkRootEnv
		err = networkState.preprocess()
		require.NoError(t, err)
		err = networkState.Commit(networkRepository, "Initial policy\n", true, false)
		require.NoError(t, err)
		err = Apply(testCtx, networkRepository, false)
		require.NoError(t, err)

		verifier := NewPolicyVerifier(controllerRepository)
		err = verifier.VerifyNetwork(testCtx)
		assert.ErrorIs(t, err, ErrNetworkRepositoryDoesNotDeclareRequiredController)
	})

	t.Run("repository state is stale", func(t *testing.T) {
		controllerRepository, networkRepository := createControllerAndNetworkRepositories(t)

		controllerState, err := LoadCurrentState(testCtx, controllerRepository, PolicyRef)
		require.NoError(t, err)
		controllerRootMetadata, err := controllerState.GetRootMetadata(false)
		require.NoError(t, err)

		networkState, err := LoadCurrentState(testCtx, networkRepository, PolicyRef)
		require.NoError(t, err)
		networkRootMetadata, err := networkState.GetRootMetadata(false)
		require.NoError(t, err)

		err = propagation.PropagateChangesFromUpstreamRepository(networkRepository, controllerRepository, getPropagationDirectivesForNetworkRepository(t, networkRootMetadata), false)
		require.NoError(t, err)

		newRootKey := tufv01.NewKeyFromSSLibKey(ssh.NewKeyFromBytes(t, targets1PubKeyBytes))
		err = controllerRootMetadata.AddRootPrincipal(newRootKey)
		require.NoError(t, err)

		signer := setupSSHKeysForSigning(t, rootKeyBytes, rootPubKeyBytes)

		controllerRootEnv, err := dsse.CreateEnvelope(controllerRootMetadata)
		require.NoError(t, err)
		controllerRootEnv, err = dsse.SignEnvelope(testCtx, controllerRootEnv, signer)
		require.NoError(t, err)
		controllerState.Metadata.RootEnvelope = controllerRootEnv
		err = controllerState.preprocess()
		require.NoError(t, err)
		err = controllerState.Commit(controllerRepository, "Add root principal\n", true, false)
		require.NoError(t, err)
		err = Apply(testCtx, controllerRepository, false)
		require.NoError(t, err)

		verifier := NewPolicyVerifier(controllerRepository)
		err = verifier.VerifyNetwork(testCtx)
		assert.ErrorIs(t, err, ErrNetworkRepositoryHasStaleControllerMetadata)
	})
}

func TestVerifyRelativeForRef(t *testing.T) {
	t.Run("no recovery", func(t *testing.T) {
		repo, _ := createTestRepository(t, createTestStateWithPolicy)
		refName := "refs/heads/main"

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		firstEntry := rsl.NewReferenceEntry(refName, commitIDs[0])
		firstEntryID := common.CreateTestRSLReferenceEntryCommit(t, repo, firstEntry, gpgKeyBytes)
		firstEntry.ID = firstEntryID

		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		entry := rsl.NewReferenceEntry(refName, commitIDs[0])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		verifier := NewPolicyVerifier(repo)
		report, err := verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.NoError(t, err)
		assert.Equal(t, firstEntry.GetID(), report.FirstRSLEntryVerified)
		assert.Equal(t, entry.GetID(), report.LastRSLEntryVerified)

		report, err = verifier.VerifyRelativeForRef(testCtx, entry, firstEntry, refName)
		assert.ErrorIs(t, err, rsl.ErrRSLEntryNotFound)
		assert.Nil(t, report)
	})

	t.Run("controller policy update", func(t *testing.T) {
		controllerRepository, networkRepository := createControllerAndNetworkRepositories(t)
		refName := "refs/heads/controller-update"

		networkState, err := LoadCurrentState(testCtx, networkRepository, PolicyRef)
		if err != nil {
			t.Fatal(err)
		}
		networkRootMetadata, err := networkState.GetRootMetadata(false)
		if err != nil {
			t.Fatal(err)
		}
		signer := setupSSHKeysForSigning(t, rootKeyBytes, rootPubKeyBytes)
		networkKey := tufv01.NewKeyFromSSLibKey(signer.MetadataKey())
		if err := networkRootMetadata.AddPrimaryRuleFilePrincipal(networkKey); err != nil {
			t.Fatal(err)
		}
		networkRootEnvelope, err := dsse.CreateEnvelope(networkRootMetadata)
		if err != nil {
			t.Fatal(err)
		}
		networkRootEnvelope, err = dsse.SignEnvelope(testCtx, networkRootEnvelope, signer)
		if err != nil {
			t.Fatal(err)
		}
		networkTargetsMetadata := InitializeTargetsMetadata()
		if err := networkTargetsMetadata.AddPrincipal(networkKey); err != nil {
			t.Fatal(err)
		}
		if err := networkTargetsMetadata.AddRule("allow-controller-update", []string{networkKey.KeyID}, []string{"git:" + refName}, 1); err != nil {
			t.Fatal(err)
		}
		networkTargetsEnvelope, err := dsse.CreateEnvelope(networkTargetsMetadata)
		if err != nil {
			t.Fatal(err)
		}
		networkTargetsEnvelope, err = dsse.SignEnvelope(testCtx, networkTargetsEnvelope, signer)
		if err != nil {
			t.Fatal(err)
		}
		networkState.Metadata.RootEnvelope = networkRootEnvelope
		networkState.Metadata.TargetsEnvelope = networkTargetsEnvelope
		if err := networkState.preprocess(); err != nil {
			t.Fatal(err)
		}
		if err := networkState.Commit(networkRepository, "Add local policy\n", true, false); err != nil {
			t.Fatal(err)
		}
		if err := Apply(testCtx, networkRepository, false); err != nil {
			t.Fatal(err)
		}
		if err := propagation.PropagateChangesFromUpstreamRepository(networkRepository, controllerRepository, getPropagationDirectivesForNetworkRepository(t, networkRootMetadata), false); err != nil {
			t.Fatal(err)
		}

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, networkRepository, refName, 1, rootKeyBytes)
		firstEntry := rsl.NewReferenceEntry(refName, commitIDs[0])
		firstEntryID := common.CreateTestRSLReferenceEntryCommit(t, networkRepository, firstEntry, rootKeyBytes)
		firstEntry.ID = firstEntryID
		verifier := NewPolicyVerifier(networkRepository)
		report, err := verifier.VerifyRelativeForRef(testCtx, firstEntry, firstEntry, refName)
		assert.NoError(t, err)
		assert.Equal(t, firstEntry.GetID(), report.FirstRSLEntryVerified)
		assert.Equal(t, firstEntry.GetID(), report.LastRSLEntryVerified)

		controllerState, err := LoadCurrentState(testCtx, controllerRepository, PolicyRef)
		if err != nil {
			t.Fatal(err)
		}
		controllerRootMetadata, err := controllerState.GetRootMetadata(false)
		if err != nil {
			t.Fatal(err)
		}
		if err := controllerRootMetadata.AddGlobalRule(tufv01.NewGlobalRuleThreshold("controller-update", []string{"git:" + refName}, 2)); err != nil {
			t.Fatal(err)
		}

		controllerRootEnvelope, err := dsse.CreateEnvelope(controllerRootMetadata)
		if err != nil {
			t.Fatal(err)
		}
		controllerRootEnvelope, err = dsse.SignEnvelope(testCtx, controllerRootEnvelope, signer)
		if err != nil {
			t.Fatal(err)
		}
		controllerState.Metadata.RootEnvelope = controllerRootEnvelope
		if err := controllerState.preprocess(); err != nil {
			t.Fatal(err)
		}
		if err := controllerState.Commit(controllerRepository, "Add global rule\n", true, false); err != nil {
			t.Fatal(err)
		}
		if err := Apply(testCtx, controllerRepository, false); err != nil {
			t.Fatal(err)
		}

		if err := propagation.PropagateChangesFromUpstreamRepository(networkRepository, controllerRepository, getPropagationDirectivesForNetworkRepository(t, networkRootMetadata), false); err != nil {
			t.Fatal(err)
		}

		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, networkRepository, refName, 1, rootKeyBytes)
		lastEntry := rsl.NewReferenceEntry(refName, commitIDs[0])
		lastEntryID := common.CreateTestRSLReferenceEntryCommit(t, networkRepository, lastEntry, rootKeyBytes)
		lastEntry.ID = lastEntryID

		verifier = NewPolicyVerifier(networkRepository)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, lastEntry, refName)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)
	})

	t.Run("no recovery, first entry is the very first entry", func(t *testing.T) {
		repo, _ := createTestRepository(t, createTestStateWithPolicy)
		refName := "refs/heads/main"

		firstEntry, _, err := rsl.GetFirstEntry(repo)
		if err != nil {
			t.Fatal(err)
		}

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		entry := rsl.NewReferenceEntry(refName, commitIDs[0])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		verifier := NewPolicyVerifier(repo)
		report, err := verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.NoError(t, err)
		assert.Equal(t, firstEntry.GetID(), report.FirstRSLEntryVerified)
		assert.Equal(t, entry.GetID(), report.LastRSLEntryVerified)

		report, err = verifier.VerifyRelativeForRef(testCtx, entry, firstEntry, refName)
		assert.ErrorIs(t, err, rsl.ErrRSLEntryNotFound)
		assert.Nil(t, report)
	})

	t.Run("no recovery, first entry is the very first entry but policy is not applied", func(t *testing.T) {
		repo, _ := createTestRepository(t, createTestStateWithPolicy)
		currentRSLTip, err := repo.GetReference(rsl.Ref)
		if err != nil {
			t.Fatal(err)
		}
		currentRSLTipInfo, err := repo.GetCommitInfo(currentRSLTip)
		if err != nil {
			t.Fatal(err)
		}
		if err := repo.SetReference(rsl.Ref, currentRSLTipInfo.ParentIDs[0]); err != nil {
			// Set to parent -> this is policy staging
			t.Fatal(err)
		}

		refName := "refs/heads/main"

		firstEntry, _, err := rsl.GetFirstEntry(repo)
		if err != nil {
			t.Fatal(err)
		}

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		entry := rsl.NewReferenceEntry(refName, commitIDs[0])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		verifier := NewPolicyVerifier(repo)
		report, err := verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.ErrorIs(t, err, ErrPolicyNotFound)
		assert.Nil(t, report)
	})

	t.Run("invalidly signed metadata in policy transition", func(t *testing.T) {
		repo, _ := createTestRepository(t, createTestStateWithPolicy)
		refName := "refs/heads/main"

		firstPolicyEntry, _, err := rsl.GetLatestReferenceUpdaterEntry(repo, rsl.ForReference(PolicyRef))
		if err != nil {
			t.Fatal(err)
		}

		state := createTestStateWithPolicyTargetsSignedByWrongKey(t)
		state.repository = repo
		if err := state.Commit(repo, "Invalid policy", true, false); err != nil {
			t.Fatal(err)
		}

		policyStagingTip, err := repo.GetReference(PolicyStagingRef)
		if err != nil {
			t.Fatal(err)
		}
		if err := repo.SetReference(PolicyRef, policyStagingTip); err != nil {
			t.Fatal(err)
		}
		if err := rsl.NewReferenceEntry(PolicyRef, policyStagingTip).Commit(repo, false); err != nil {
			t.Fatal(err)
		}

		lastPolicyEntry, _, err := rsl.GetLatestReferenceUpdaterEntry(repo, rsl.ForReference(PolicyRef))
		if err != nil {
			t.Fatal(err)
		}

		verifier := NewPolicyVerifier(repo)
		report, err := verifier.VerifyRelativeForRef(testCtx, firstPolicyEntry, lastPolicyEntry, refName)
		assert.ErrorIs(t, err, ErrVerifierConditionsUnmet)
		assert.Nil(t, report)
	})

	t.Run("invalidly signed metadata in first policy", func(t *testing.T) {
		repo := gitinterface.CreateTestGitRepository(t, t.TempDir(), false)
		refName := "refs/heads/main"

		state := createTestStateWithPolicyTargetsSignedByWrongKey(t)
		state.repository = repo
		if err := state.Commit(repo, "Invalid policy", true, false); err != nil {
			t.Fatal(err)
		}

		firstEntry, _, err := rsl.GetLatestReferenceUpdaterEntry(repo, rsl.ForReference(PolicyStagingRef))
		if err != nil {
			t.Fatal(err)
		}
		policyStagingTip, err := repo.GetReference(PolicyStagingRef)
		if err != nil {
			t.Fatal(err)
		}
		if err := repo.SetReference(PolicyRef, policyStagingTip); err != nil {
			t.Fatal(err)
		}
		if err := rsl.NewReferenceEntry(PolicyRef, policyStagingTip).Commit(repo, false); err != nil {
			t.Fatal(err)
		}

		lastEntry, _, err := rsl.GetLatestReferenceUpdaterEntry(repo, rsl.ForReference(PolicyRef))
		if err != nil {
			t.Fatal(err)
		}

		verifier := NewPolicyVerifier(repo)
		report, err := verifier.VerifyRelativeForRef(testCtx, firstEntry, lastEntry, refName)
		assert.ErrorIs(t, err, ErrVerifierConditionsUnmet)
		assert.Nil(t, report)
	})

	t.Run("with recovery, commit-same, recovered by authorized user", func(t *testing.T) {
		repo, _ := createTestRepository(t, createTestStateWithPolicy)
		refName := "refs/heads/main"

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		firstEntry := rsl.NewReferenceEntry(refName, commitIDs[0])
		firstEntryID := common.CreateTestRSLReferenceEntryCommit(t, repo, firstEntry, gpgKeyBytes)
		firstEntry.ID = firstEntryID

		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		entry := rsl.NewReferenceEntry(refName, commitIDs[0])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		verifier := NewPolicyVerifier(repo)
		report, err := verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.NoError(t, err)
		assert.Equal(t, firstEntry.GetID(), report.FirstRSLEntryVerified)
		assert.Equal(t, entry.GetID(), report.LastRSLEntryVerified)

		validCommitID := commitIDs[0] // track this for later
		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 5, gpgUnauthorizedKeyBytes)
		entry = rsl.NewReferenceEntry(refName, commitIDs[len(commitIDs)-1])
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgUnauthorizedKeyBytes)
		entry.ID = entryID

		// It's in an invalid state right now, error out
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)

		// Fix using the known-good commit
		if err := repo.SetReference(refName, validCommitID); err != nil {
			t.Fatal(err)
		}
		// Create a skip annotation for the invalid entry
		annotation := rsl.NewAnnotationEntry([]githash.Hash{entryID}, true, "invalid entry")
		annotationID := common.CreateTestRSLAnnotationEntryCommit(t, repo, annotation, gpgKeyBytes)
		annotation.ID = annotationID
		// Create a new entry moving branch back to valid commit
		entry = rsl.NewReferenceEntry(refName, validCommitID)
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		// No error anymore
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.NoError(t, err)
		assert.Equal(t, firstEntry.GetID(), report.FirstRSLEntryVerified)
		assert.Equal(t, entry.GetID(), report.LastRSLEntryVerified)
	})

	t.Run("with recovery, commit-same, recovered by unauthorized user", func(t *testing.T) {
		repo, _ := createTestRepository(t, createTestStateWithPolicy)
		refName := "refs/heads/main"

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		firstEntry := rsl.NewReferenceEntry(refName, commitIDs[0])
		firstEntryID := common.CreateTestRSLReferenceEntryCommit(t, repo, firstEntry, gpgKeyBytes)
		firstEntry.ID = firstEntryID

		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		entry := rsl.NewReferenceEntry(refName, commitIDs[0])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		verifier := NewPolicyVerifier(repo)
		report, err := verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.NoError(t, err)
		assert.Equal(t, firstEntry.GetID(), report.FirstRSLEntryVerified)
		assert.Equal(t, entry.GetID(), report.LastRSLEntryVerified)

		validCommitID := commitIDs[0] // track this for later
		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 5, gpgUnauthorizedKeyBytes)
		entry = rsl.NewReferenceEntry(refName, commitIDs[len(commitIDs)-1])
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgUnauthorizedKeyBytes)
		entry.ID = entryID

		// It's in an invalid state right now, error out
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)

		// Fix using the known-good commit
		if err := repo.SetReference(refName, validCommitID); err != nil {
			t.Fatal(err)
		}
		// Create a skip annotation for the invalid entry
		annotation := rsl.NewAnnotationEntry([]githash.Hash{entryID}, true, "invalid entry")
		annotationID := common.CreateTestRSLAnnotationEntryCommit(t, repo, annotation, gpgUnauthorizedKeyBytes)
		annotation.ID = annotationID
		// Create a new entry moving branch back to valid commit
		entry = rsl.NewReferenceEntry(refName, validCommitID)
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgUnauthorizedKeyBytes)
		entry.ID = entryID

		// No error anymore
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.NoError(t, err)
		assert.Equal(t, firstEntry.GetID(), report.FirstRSLEntryVerified)
		assert.Equal(t, entry.GetID(), report.LastRSLEntryVerified)
	})

	t.Run("with recovery, tree-same, recovered by authorized user", func(t *testing.T) {
		repo, _ := createTestRepository(t, createTestStateWithPolicy)
		refName := "refs/heads/main"

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		firstEntry := rsl.NewReferenceEntry(refName, commitIDs[0])
		firstEntryID := common.CreateTestRSLReferenceEntryCommit(t, repo, firstEntry, gpgKeyBytes)
		firstEntry.ID = firstEntryID

		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		entry := rsl.NewReferenceEntry(refName, commitIDs[0])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		verifier := NewPolicyVerifier(repo)
		report, err := verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.NoError(t, err)
		assert.Equal(t, firstEntry.GetID(), report.FirstRSLEntryVerified)
		assert.Equal(t, entry.GetID(), report.LastRSLEntryVerified)

		validCommitID := commitIDs[0] // track this for later
		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 5, gpgUnauthorizedKeyBytes)
		entry = rsl.NewReferenceEntry(refName, commitIDs[len(commitIDs)-1])
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgUnauthorizedKeyBytes)
		entry.ID = entryID

		// It's in an invalid state right now, error out
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)

		// Fix using the known-good commit's tree
		validCommitInfo, err := repo.GetCommitInfo(validCommitID)
		if err != nil {
			t.Fatal(err)
		}
		validTreeID := validCommitInfo.TreeID

		newCommitID, err := repo.CommitUsingSpecificKey(validTreeID, refName, "Revert invalid commit\n", gpgKeyBytes)
		if err != nil {
			t.Fatal(err)
		}

		// Create a skip annotation for the invalid entry
		annotation := rsl.NewAnnotationEntry([]githash.Hash{entryID}, true, "invalid entry")
		annotationID := common.CreateTestRSLAnnotationEntryCommit(t, repo, annotation, gpgKeyBytes)
		annotation.ID = annotationID
		// Create a new entry moving branch back to valid commit
		entry = rsl.NewReferenceEntry(refName, newCommitID)
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		// No error anymore
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.NoError(t, err)
		assert.Equal(t, firstEntry.GetID(), report.FirstRSLEntryVerified)
		assert.Equal(t, entry.GetID(), report.LastRSLEntryVerified)
	})

	t.Run("with recovery, tree-same, recovered by unauthorized user", func(t *testing.T) {
		repo, _ := createTestRepository(t, createTestStateWithPolicy)
		refName := "refs/heads/main"

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		firstEntry := rsl.NewReferenceEntry(refName, commitIDs[0])
		firstEntryID := common.CreateTestRSLReferenceEntryCommit(t, repo, firstEntry, gpgKeyBytes)
		firstEntry.ID = firstEntryID

		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		entry := rsl.NewReferenceEntry(refName, commitIDs[0])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		verifier := NewPolicyVerifier(repo)
		report, err := verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.NoError(t, err)
		assert.Equal(t, firstEntry.GetID(), report.FirstRSLEntryVerified)
		assert.Equal(t, entry.GetID(), report.LastRSLEntryVerified)

		validCommitID := commitIDs[0] // track this for later
		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 5, gpgUnauthorizedKeyBytes)
		entry = rsl.NewReferenceEntry(refName, commitIDs[len(commitIDs)-1])
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgUnauthorizedKeyBytes)
		entry.ID = entryID

		// It's in an invalid state right now, error out
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)

		// Fix using the known-good commit's tree
		validCommitInfo, err := repo.GetCommitInfo(validCommitID)
		if err != nil {
			t.Fatal(err)
		}
		validTreeID := validCommitInfo.TreeID

		newCommitID, err := repo.CommitUsingSpecificKey(validTreeID, refName, "Revert invalid commit\n", gpgUnauthorizedKeyBytes)
		if err != nil {
			t.Fatal(err)
		}

		// Create a skip annotation for the invalid entry
		annotation := rsl.NewAnnotationEntry([]githash.Hash{entryID}, true, "invalid entry")
		annotationID := common.CreateTestRSLAnnotationEntryCommit(t, repo, annotation, gpgUnauthorizedKeyBytes)
		annotation.ID = annotationID
		// Create a new entry moving branch back to valid commit
		entry = rsl.NewReferenceEntry(refName, newCommitID)
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgUnauthorizedKeyBytes)
		entry.ID = entryID

		// No error anymore
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.NoError(t, err)
		assert.Equal(t, firstEntry.GetID(), report.FirstRSLEntryVerified)
		assert.Equal(t, entry.GetID(), report.LastRSLEntryVerified)
	})

	t.Run("with recovery, commit-same, multiple invalid entries, recovered by authorized user", func(t *testing.T) {
		repo, _ := createTestRepository(t, createTestStateWithPolicy)
		refName := "refs/heads/main"

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		firstEntry := rsl.NewReferenceEntry(refName, commitIDs[0])
		firstEntryID := common.CreateTestRSLReferenceEntryCommit(t, repo, firstEntry, gpgKeyBytes)
		firstEntry.ID = firstEntryID

		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		entry := rsl.NewReferenceEntry(refName, commitIDs[0])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		verifier := NewPolicyVerifier(repo)
		report, err := verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.NoError(t, err)
		assert.Equal(t, firstEntry.GetID(), report.FirstRSLEntryVerified)
		assert.Equal(t, entry.GetID(), report.LastRSLEntryVerified)

		validCommitID := commitIDs[0] // track this for later
		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgUnauthorizedKeyBytes)
		entry = rsl.NewReferenceEntry(refName, commitIDs[0])
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgUnauthorizedKeyBytes)
		entry.ID = entryID

		// It's in an invalid state right now, error out
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)

		invalidEntryIDs := []githash.Hash{entryID}

		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 5, gpgUnauthorizedKeyBytes)
		entry = rsl.NewReferenceEntry(refName, commitIDs[len(commitIDs)-1])
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgUnauthorizedKeyBytes)
		entry.ID = entryID

		// It's still in an invalid state right now, error out
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)

		invalidEntryIDs = append(invalidEntryIDs, entryID)

		// Fix using the known-good commit
		if err := repo.SetReference(refName, validCommitID); err != nil {
			t.Fatal(err)
		}
		// Create a skip annotation for the invalid entries
		annotation := rsl.NewAnnotationEntry(invalidEntryIDs, true, "invalid entry")
		annotationID := common.CreateTestRSLAnnotationEntryCommit(t, repo, annotation, gpgKeyBytes)
		annotation.ID = annotationID
		// Create a new entry moving branch back to valid commit
		entry = rsl.NewReferenceEntry(refName, validCommitID)
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		// No error anymore
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.NoError(t, err)
		assert.Equal(t, firstEntry.GetID(), report.FirstRSLEntryVerified)
		assert.Equal(t, entry.GetID(), report.LastRSLEntryVerified)
	})

	t.Run("with recovery, commit-same, unskipped invalid entries, recovered by authorized user", func(t *testing.T) {
		repo, _ := createTestRepository(t, createTestStateWithPolicy)
		refName := "refs/heads/main"

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		firstEntry := rsl.NewReferenceEntry(refName, commitIDs[0])
		firstEntryID := common.CreateTestRSLReferenceEntryCommit(t, repo, firstEntry, gpgKeyBytes)
		firstEntry.ID = firstEntryID

		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		entry := rsl.NewReferenceEntry(refName, commitIDs[0])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		verifier := NewPolicyVerifier(repo)
		report, err := verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.NoError(t, err)
		assert.Equal(t, firstEntry.GetID(), report.FirstRSLEntryVerified)
		assert.Equal(t, entry.GetID(), report.LastRSLEntryVerified)

		validCommitID := commitIDs[0] // track this for later
		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgUnauthorizedKeyBytes)
		entry = rsl.NewReferenceEntry(refName, commitIDs[0])
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgUnauthorizedKeyBytes)
		entry.ID = entryID

		// It's in an invalid state right now, error out
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)

		invalidEntryIDs := []githash.Hash{entryID}

		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 5, gpgUnauthorizedKeyBytes)
		entry = rsl.NewReferenceEntry(refName, commitIDs[len(commitIDs)-1])
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgUnauthorizedKeyBytes)
		entry.ID = entryID

		// It's still in an invalid state right now, error out
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)

		// Fix using the known-good commit
		if err := repo.SetReference(refName, validCommitID); err != nil {
			t.Fatal(err)
		}
		// Create a skip annotation for only one invalid entry
		annotation := rsl.NewAnnotationEntry(invalidEntryIDs, true, "invalid entry")
		annotationID := common.CreateTestRSLAnnotationEntryCommit(t, repo, annotation, gpgKeyBytes)
		annotation.ID = annotationID
		// Create a new entry moving branch back to valid commit
		entry = rsl.NewReferenceEntry(refName, validCommitID)
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		// An invalid entry is not marked as skipped
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.ErrorIs(t, err, ErrInvalidEntryNotSkipped)
		assert.Nil(t, report)
	})

	t.Run("with recovery, commit-same, recovered by authorized user, last good state is due to recovery", func(t *testing.T) {
		repo, _ := createTestRepository(t, createTestStateWithPolicy)
		refName := "refs/heads/main"

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		firstEntry := rsl.NewReferenceEntry(refName, commitIDs[0])
		firstEntryID := common.CreateTestRSLReferenceEntryCommit(t, repo, firstEntry, gpgKeyBytes)
		firstEntry.ID = firstEntryID

		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		entry := rsl.NewReferenceEntry(refName, commitIDs[0])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		verifier := NewPolicyVerifier(repo)
		report, err := verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.NoError(t, err)
		assert.Equal(t, firstEntry.GetID(), report.FirstRSLEntryVerified)
		assert.Equal(t, entry.GetID(), report.LastRSLEntryVerified)

		validCommitID := commitIDs[0] // track this for later
		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 5, gpgUnauthorizedKeyBytes)
		entry = rsl.NewReferenceEntry(refName, commitIDs[len(commitIDs)-1])
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgUnauthorizedKeyBytes)
		entry.ID = entryID

		// It's in an invalid state right now, error out
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)

		// Fix using the known-good commit
		if err := repo.SetReference(refName, validCommitID); err != nil {
			t.Fatal(err)
		}
		// Create a skip annotation for the invalid entry
		annotation := rsl.NewAnnotationEntry([]githash.Hash{entryID}, true, "invalid entry")
		annotationID := common.CreateTestRSLAnnotationEntryCommit(t, repo, annotation, gpgKeyBytes)
		annotation.ID = annotationID
		// Create a new entry moving branch back to valid commit
		entry = rsl.NewReferenceEntry(refName, validCommitID)
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		// No error anymore
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.NoError(t, err)
		assert.Equal(t, firstEntry.GetID(), report.FirstRSLEntryVerified)
		assert.Equal(t, entry.GetID(), report.LastRSLEntryVerified)

		// Send it into invalid state again
		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 5, gpgUnauthorizedKeyBytes)
		entry = rsl.NewReferenceEntry(refName, commitIDs[len(commitIDs)-1])
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgUnauthorizedKeyBytes)
		entry.ID = entryID

		// It's in an invalid state right now, error out
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)

		// Fix using the known-good commit
		if err := repo.SetReference(refName, validCommitID); err != nil {
			t.Fatal(err)
		}
		// Create a skip annotation for the invalid entry
		annotation = rsl.NewAnnotationEntry([]githash.Hash{entryID}, true, "invalid entry")
		annotationID = common.CreateTestRSLAnnotationEntryCommit(t, repo, annotation, gpgKeyBytes)
		annotation.ID = annotationID
		// Create a new entry moving branch back to valid commit
		entry = rsl.NewReferenceEntry(refName, validCommitID)
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		// No error anymore
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.NoError(t, err)
		assert.Equal(t, firstEntry.GetID(), report.FirstRSLEntryVerified)
		assert.Equal(t, entry.GetID(), report.LastRSLEntryVerified)
	})

	t.Run("with recovery, error because recovery goes back too far, recovered by authorized user", func(t *testing.T) {
		repo, _ := createTestRepository(t, createTestStateWithPolicy)
		refName := "refs/heads/main"

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		firstEntry := rsl.NewReferenceEntry(refName, commitIDs[0])
		firstEntryID := common.CreateTestRSLReferenceEntryCommit(t, repo, firstEntry, gpgKeyBytes)
		firstEntry.ID = firstEntryID

		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 5, gpgKeyBytes)
		entry := rsl.NewReferenceEntry(refName, commitIDs[len(commitIDs)-1])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		verifier := NewPolicyVerifier(repo)
		report, err := verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.NoError(t, err)
		assert.Equal(t, firstEntry.GetID(), report.FirstRSLEntryVerified)
		assert.Equal(t, entry.GetID(), report.LastRSLEntryVerified)

		invalidLastGoodCommitID := commitIDs[len(commitIDs)-1]

		// Add more commits, change the number of commits to have different trees
		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 4, gpgKeyBytes)
		entry = rsl.NewReferenceEntry(refName, commitIDs[len(commitIDs)-1])
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.NoError(t, err)
		assert.Equal(t, firstEntry.GetID(), report.FirstRSLEntryVerified)
		assert.Equal(t, entry.GetID(), report.LastRSLEntryVerified)

		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 3, gpgUnauthorizedKeyBytes)
		entry = rsl.NewReferenceEntry(refName, commitIDs[len(commitIDs)-1])
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgUnauthorizedKeyBytes)
		entry.ID = entryID

		// It's in an invalid state right now, error out
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)

		// Fix using the invalid last good commit
		if err := repo.SetReference(refName, invalidLastGoodCommitID); err != nil {
			t.Fatal(err)
		}
		// Create a skip annotation for the invalid entry
		annotation := rsl.NewAnnotationEntry([]githash.Hash{entryID}, true, "invalid entry")
		annotationID := common.CreateTestRSLAnnotationEntryCommit(t, repo, annotation, gpgKeyBytes)
		annotation.ID = annotationID
		// Create a new entry moving branch back to invalid last good commit
		entry = rsl.NewReferenceEntry(refName, invalidLastGoodCommitID)
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		// No error anymore
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)
	})

	t.Run("with recovery but recovered entry is also skipped, tree-same, recovered by authorized user", func(t *testing.T) {
		repo, _ := createTestRepository(t, createTestStateWithPolicy)
		refName := "refs/heads/main"

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		firstEntry := rsl.NewReferenceEntry(refName, commitIDs[0])
		firstEntryID := common.CreateTestRSLReferenceEntryCommit(t, repo, firstEntry, gpgKeyBytes)
		firstEntry.ID = firstEntryID

		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		entry := rsl.NewReferenceEntry(refName, commitIDs[0])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		verifier := NewPolicyVerifier(repo)
		report, err := verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.NoError(t, err)
		assert.Equal(t, firstEntry.GetID(), report.FirstRSLEntryVerified)
		assert.Equal(t, entry.GetID(), report.LastRSLEntryVerified)

		validCommitID := commitIDs[0] // track this for later
		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 5, gpgUnauthorizedKeyBytes)
		entry = rsl.NewReferenceEntry(refName, commitIDs[len(commitIDs)-1])
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgUnauthorizedKeyBytes)
		entry.ID = entryID

		// It's in an invalid state right now, error out
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)

		// Fix using the known-good commit's tree
		validCommitInfo, err := repo.GetCommitInfo(validCommitID)
		if err != nil {
			t.Fatal(err)
		}
		validTreeID := validCommitInfo.TreeID

		newCommitID, err := repo.CommitUsingSpecificKey(validTreeID, refName, "Revert invalid commit\n", gpgKeyBytes)
		if err != nil {
			t.Fatal(err)
		}

		// Create a skip annotation for the invalid entry
		annotation := rsl.NewAnnotationEntry([]githash.Hash{entryID}, true, "invalid entry")
		annotationID := common.CreateTestRSLAnnotationEntryCommit(t, repo, annotation, gpgKeyBytes)
		annotation.ID = annotationID
		// Create a new entry moving branch back to valid commit
		entry = rsl.NewReferenceEntry(refName, newCommitID)
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		// No error anymore
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.NoError(t, err)
		assert.Equal(t, firstEntry.GetID(), report.FirstRSLEntryVerified)
		assert.Equal(t, entry.GetID(), report.LastRSLEntryVerified)

		// Skip the recovery entry as well
		annotation = rsl.NewAnnotationEntry([]githash.Hash{entryID}, true, "invalid entry")
		annotationID = common.CreateTestRSLAnnotationEntryCommit(t, repo, annotation, gpgKeyBytes)
		annotation.ID = annotationID
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)
	})

	t.Run("with annotation but no fix entry", func(t *testing.T) {
		repo, _ := createTestRepository(t, createTestStateWithPolicy)
		refName := "refs/heads/main"

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		firstEntry := rsl.NewReferenceEntry(refName, commitIDs[0])
		firstEntryID := common.CreateTestRSLReferenceEntryCommit(t, repo, firstEntry, gpgKeyBytes)
		firstEntry.ID = firstEntryID

		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		entry := rsl.NewReferenceEntry(refName, commitIDs[0])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		verifier := NewPolicyVerifier(repo)
		report, err := verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.NoError(t, err)
		assert.Equal(t, firstEntry.GetID(), report.FirstRSLEntryVerified)
		assert.Equal(t, entry.GetID(), report.LastRSLEntryVerified)

		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 5, gpgUnauthorizedKeyBytes)
		entry = rsl.NewReferenceEntry(refName, commitIDs[len(commitIDs)-1])
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgUnauthorizedKeyBytes)
		entry.ID = entryID

		// It's in an invalid state right now, error out
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)

		// Create a skip annotation for the invalid entry
		annotation := rsl.NewAnnotationEntry([]githash.Hash{entryID}, true, "invalid entry")
		annotationID := common.CreateTestRSLAnnotationEntryCommit(t, repo, annotation, gpgKeyBytes)
		annotation.ID = annotationID

		// No fix entry, error out
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)
	})

	t.Run("with recovery when recovery is not needed", func(t *testing.T) {
		repo, _ := createTestRepository(t, createTestStateWithThresholdPolicy)
		refName := "refs/heads/main"

		currentAttestations, err := attestations.LoadCurrentAttestations(repo)
		if err != nil {
			t.Fatal(err)
		}

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)

		commitInfo, err := repo.GetCommitInfo(commitIDs[0])
		if err != nil {
			t.Fatal(err)
		}
		commitTreeID := commitInfo.TreeID

		authorization, err := authorizationsv02.NewReferenceAuthorizationForCommit(refName, gitinterface.ZeroHash.String(), commitTreeID.String())
		if err != nil {
			t.Fatal(err)
		}

		signer := setupSSHKeysForSigning(t, targets1KeyBytes, targets1PubKeyBytes)

		env, err := dsse.CreateEnvelope(authorization)
		if err != nil {
			t.Fatal(err)
		}
		env, err = dsse.SignEnvelope(testCtx, env, signer)
		if err != nil {
			t.Fatal(err)
		}

		if err := currentAttestations.SetReferenceAuthorization(repo, env, refName, gitinterface.ZeroHash.String(), commitTreeID.String()); err != nil {
			t.Fatal(err)
		}
		if err := currentAttestations.Commit(repo, "Add authorization", true, false); err != nil {
			t.Fatal(err)
		}

		currentAttestations, err = attestations.LoadCurrentAttestations(repo)
		if err != nil {
			t.Fatal(err)
		}

		entry := rsl.NewReferenceEntry(refName, commitIDs[0])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		firstValidCommitOnRef := commitIDs[0]

		firstEntry, _, err := rsl.GetFirstEntry(repo)
		if err != nil {
			t.Fatal(err)
		}

		// At this point, the verifier should pass; the change does not violate policy
		verifier := NewPolicyVerifier(repo)
		report, err := verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.NoError(t, err)
		assert.Equal(t, firstEntry.GetID(), report.FirstRSLEntryVerified)
		assert.Equal(t, entry.GetID(), report.LastRSLEntryVerified)

		// Do this again so we have two successive valid changes
		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 2, gpgKeyBytes)

		commitInfo, err = repo.GetCommitInfo(commitIDs[1])
		if err != nil {
			t.Fatal(err)
		}
		commitTreeID = commitInfo.TreeID

		authorization, err = authorizationsv02.NewReferenceAuthorizationForCommit(refName, firstValidCommitOnRef.String(), commitTreeID.String())
		if err != nil {
			t.Fatal(err)
		}

		env, err = dsse.CreateEnvelope(authorization)
		if err != nil {
			t.Fatal(err)
		}
		env, err = dsse.SignEnvelope(testCtx, env, signer)
		if err != nil {
			t.Fatal(err)
		}

		if err := currentAttestations.SetReferenceAuthorization(repo, env, refName, firstValidCommitOnRef.String(), commitTreeID.String()); err != nil {
			t.Fatal(err)
		}
		if err := currentAttestations.Commit(repo, "Add authorization", true, false); err != nil {
			t.Fatal(err)
		}

		entry = rsl.NewReferenceEntry(refName, commitIDs[1])
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		// At this point, the verifier should pass; the change does not violate policy
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.NoError(t, err)
		assert.Equal(t, firstEntry.GetID(), report.FirstRSLEntryVerified)
		assert.Equal(t, entry.GetID(), report.LastRSLEntryVerified)

		// Pretend the second valid change is actually invalid, "recover from
		// it" but without the threshold validation
		if err := repo.SetReference(refName, firstValidCommitOnRef); err != nil {
			t.Fatal(err)
		}
		// Create a skip annotation for the invalid entry
		annotation := rsl.NewAnnotationEntry([]githash.Hash{entryID}, true, "invalid entry")
		annotationID := common.CreateTestRSLAnnotationEntryCommit(t, repo, annotation, gpgKeyBytes)
		annotation.ID = annotationID

		// Create a new entry moving branch back to earlier commit
		entry = rsl.NewReferenceEntry(refName, firstValidCommitOnRef)
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		// Verification results in error because recovery was not needed and the
		// rollback is invalid
		verifier = NewPolicyVerifier(repo)
		report, err = verifier.VerifyRelativeForRef(testCtx, firstEntry, entry, refName)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)
	})
}

func TestVerifyEntry(t *testing.T) {
	refName := "refs/heads/main"

	t.Run("successful verification", func(t *testing.T) {
		for _, objectFormat := range []gitinterface.ObjectFormat{gitinterface.ObjectFormatSHA1, gitinterface.ObjectFormatSHA256} {
			t.Run(string(objectFormat), func(t *testing.T) {
				repo, state := createTestRepository(t, createTestStateWithPolicy, gitinterface.WithObjectFormat(objectFormat))

				commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
				entry := rsl.NewReferenceEntry(refName, commitIDs[0])
				entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
				entry.ID = entryID

				report, err := verifyEntry(testCtx, repo, state, nil, entry)
				assert.NoError(t, err)
				assert.Equal(t, state.policyID, report.PolicyID)
				assert.Equal(t, entry.ID, report.EntryID)
			})
		}
	})

	t.Run("successful verification using persons", func(t *testing.T) {
		repo, state := createTestRepository(t, createTestStateWithPolicyUsingPersons)

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		entry := rsl.NewReferenceEntry(refName, commitIDs[0])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		report, err := verifyEntry(testCtx, repo, state, nil, entry)
		assert.NoError(t, err)
		assert.Equal(t, state.policyID, report.PolicyID)
		assert.Equal(t, entry.ID, report.EntryID)
	})

	t.Run("successful verification with higher threshold using v0.1 reference authorization", func(t *testing.T) {
		repo, state := createTestRepository(t, createTestStateWithThresholdPolicy)

		currentAttestations, err := attestations.LoadCurrentAttestations(repo)
		if err != nil {
			t.Fatal(err)
		}

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)

		commitInfo, err := repo.GetCommitInfo(commitIDs[0])
		if err != nil {
			t.Fatal(err)
		}
		commitTreeID := commitInfo.TreeID

		// Create authorization for this change
		// We're explicitly using the old type here to ensure policy
		// verification still works
		authorization, err := authorizationsv01.NewReferenceAuthorization(refName, gitinterface.ZeroHash.String(), commitTreeID.String())
		if err != nil {
			t.Fatal(err)
		}

		signer := setupSSHKeysForSigning(t, targets1KeyBytes, targets1PubKeyBytes)

		env, err := dsse.CreateEnvelope(authorization)
		if err != nil {
			t.Fatal(err)
		}
		env, err = dsse.SignEnvelope(testCtx, env, signer)
		if err != nil {
			t.Fatal(err)
		}

		if err := currentAttestations.SetReferenceAuthorization(repo, env, refName, gitinterface.ZeroHash.String(), commitTreeID.String()); err != nil {
			t.Fatal(err)
		}
		if err := currentAttestations.Commit(repo, "Add authorization", true, false); err != nil {
			t.Fatal(err)
		}

		currentAttestations, err = attestations.LoadCurrentAttestations(repo)
		if err != nil {
			t.Fatal(err)
		}

		entry := rsl.NewReferenceEntry(refName, commitIDs[0])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		report, err := verifyEntry(testCtx, repo, state, currentAttestations, entry)
		assert.NoError(t, err)
		assert.Equal(t, state.policyID, report.PolicyID)
		assert.Equal(t, entry.ID, report.EntryID)
	})

	t.Run("successful verification with higher threshold using latest reference authorization", func(t *testing.T) {
		for _, objectFormat := range []gitinterface.ObjectFormat{gitinterface.ObjectFormatSHA1, gitinterface.ObjectFormatSHA256} {
			t.Run(string(objectFormat), func(t *testing.T) {
				repo, state := createTestRepository(t, createTestStateWithThresholdPolicy, gitinterface.WithObjectFormat(objectFormat))

				currentAttestations, err := attestations.LoadCurrentAttestations(repo)
				if err != nil {
					t.Fatal(err)
				}

				commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)

				commitInfo, err := repo.GetCommitInfo(commitIDs[0])
				if err != nil {
					t.Fatal(err)
				}
				commitTreeID := commitInfo.TreeID

				// Create authorization for this change
				// This uses the latest reference authorization version. The
				// from revision is the repository's zero hash, matching what
				// gittuf writes when attesting a reference's first entry.
				fromID := repo.ZeroHash().String()
				authorization, err := attestations.NewReferenceAuthorizationForCommit(refName, fromID, commitTreeID.String())
				if err != nil {
					t.Fatal(err)
				}

				signer := setupSSHKeysForSigning(t, targets1KeyBytes, targets1PubKeyBytes)

				env, err := dsse.CreateEnvelope(authorization)
				if err != nil {
					t.Fatal(err)
				}
				env, err = dsse.SignEnvelope(testCtx, env, signer)
				if err != nil {
					t.Fatal(err)
				}

				if err := currentAttestations.SetReferenceAuthorization(repo, env, refName, fromID, commitTreeID.String()); err != nil {
					t.Fatal(err)
				}
				if err := currentAttestations.Commit(repo, "Add authorization", true, false); err != nil {
					t.Fatal(err)
				}

				currentAttestations, err = attestations.LoadCurrentAttestations(repo)
				if err != nil {
					t.Fatal(err)
				}

				entry := rsl.NewReferenceEntry(refName, commitIDs[0])
				entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
				entry.ID = entryID

				report, err := verifyEntry(testCtx, repo, state, currentAttestations, entry)
				assert.NoError(t, err)
				assert.Equal(t, state.policyID, report.PolicyID)
				assert.Equal(t, entry.ID, report.EntryID)
			})
		}
	})

	t.Run("successful verification with higher threshold but using GitHub approval", func(t *testing.T) {
		repo, state := createTestRepository(t, createTestStateWithThresholdPolicyAndGitHubAppTrust)

		currentAttestations, err := attestations.LoadCurrentAttestations(repo)
		if err != nil {
			t.Fatal(err)
		}

		// This is using the jane.doe signer
		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)

		commitInfo, err := repo.GetCommitInfo(commitIDs[0])
		if err != nil {
			t.Fatal(err)
		}
		commitTreeID := commitInfo.TreeID

		// Create authorization for this change using john.doe trusted as approver
		githubAppApproval, err := attestations.NewGitHubPullRequestApprovalAttestation(refName, gitinterface.ZeroHash.String(), commitTreeID.String(), []string{"john.doe"}, nil)
		if err != nil {
			t.Fatal(err)
		}

		// This signer for the GitHub app is trusted in the root setup by the
		// policy state creator helper
		signer := setupSSHKeysForSigning(t, targets1KeyBytes, targets1PubKeyBytes)

		env, err := dsse.CreateEnvelope(githubAppApproval)
		if err != nil {
			t.Fatal(err)
		}
		env, err = dsse.SignEnvelope(testCtx, env, signer)
		if err != nil {
			t.Fatal(err)
		}

		if err := currentAttestations.SetGitHubPullRequestApprovalAttestation(repo, env, "https://github.com", 1, tuf.GitHubAppRoleName, refName, gitinterface.ZeroHash.String(), commitTreeID.String()); err != nil {
			t.Fatal(err)
		}
		if err := currentAttestations.Commit(repo, "Add GitHub pull request approval", true, false); err != nil {
			t.Fatal(err)
		}

		currentAttestations, err = attestations.LoadCurrentAttestations(repo)
		if err != nil {
			t.Fatal(err)
		}

		entry := rsl.NewReferenceEntry(refName, commitIDs[0])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		report, err := verifyEntry(testCtx, repo, state, currentAttestations, entry)
		assert.NoError(t, err)
		assert.Equal(t, state.policyID, report.PolicyID)
		assert.Equal(t, entry.ID, report.EntryID)
	})

	t.Run("unsuccessful verification with higher threshold but using GitHub approval due to invalid app key", func(t *testing.T) {
		repo, state := createTestRepository(t, createTestStateWithThresholdPolicyAndGitHubAppTrust)

		currentAttestations, err := attestations.LoadCurrentAttestations(repo)
		if err != nil {
			t.Fatal(err)
		}

		// This is using the jane.doe signer
		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)

		commitInfo, err := repo.GetCommitInfo(commitIDs[0])
		if err != nil {
			t.Fatal(err)
		}
		commitTreeID := commitInfo.TreeID

		// Create authorization for this change using john.doe trusted as approver
		githubAppApproval, err := attestations.NewGitHubPullRequestApprovalAttestation(refName, gitinterface.ZeroHash.String(), commitTreeID.String(), []string{"john.doe"}, nil)
		if err != nil {
			t.Fatal(err)
		}

		// This signer for the GitHub app is NOT trusted in the root setup by
		// the policy state creator helper
		signer := setupSSHKeysForSigning(t, targets2KeyBytes, targets2PubKeyBytes)

		env, err := dsse.CreateEnvelope(githubAppApproval)
		if err != nil {
			t.Fatal(err)
		}
		env, err = dsse.SignEnvelope(testCtx, env, signer)
		if err != nil {
			t.Fatal(err)
		}

		if err := currentAttestations.SetGitHubPullRequestApprovalAttestation(repo, env, "https://github.com", 1, tuf.GitHubAppRoleName, refName, gitinterface.ZeroHash.String(), commitTreeID.String()); err != nil {
			t.Fatal(err)
		}
		if err := currentAttestations.Commit(repo, "Add GitHub pull request approval", true, false); err != nil {
			t.Fatal(err)
		}

		currentAttestations, err = attestations.LoadCurrentAttestations(repo)
		if err != nil {
			t.Fatal(err)
		}

		entry := rsl.NewReferenceEntry(refName, commitIDs[0])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		report, err := verifyEntry(testCtx, repo, state, currentAttestations, entry)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)
	})

	t.Run("successful verification with higher threshold but using GitHub approval and reference authorization v0.2", func(t *testing.T) {
		repo, state := createTestRepository(t, createTestStateWithThresholdPolicyAndGitHubAppTrustForMixedAttestations)

		currentAttestations, err := attestations.LoadCurrentAttestations(repo)
		if err != nil {
			t.Fatal(err)
		}

		// This is the jane.doe principal
		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)

		commitInfo, err := repo.GetCommitInfo(commitIDs[0])
		if err != nil {
			t.Fatal(err)
		}
		commitTreeID := commitInfo.TreeID

		// Approved by jill.doe
		githubAppApproval, err := attestations.NewGitHubPullRequestApprovalAttestation(refName, gitinterface.ZeroHash.String(), commitTreeID.String(), []string{"jill.doe"}, nil)
		if err != nil {
			t.Fatal(err)
		}

		// This signer for the GitHub app is trusted in the root setup by the
		// policy state creator helper
		signer := setupSSHKeysForSigning(t, targets1KeyBytes, targets1PubKeyBytes)

		env, err := dsse.CreateEnvelope(githubAppApproval)
		if err != nil {
			t.Fatal(err)
		}
		env, err = dsse.SignEnvelope(testCtx, env, signer)
		if err != nil {
			t.Fatal(err)
		}

		if err := currentAttestations.SetGitHubPullRequestApprovalAttestation(repo, env, "https://github.com", 1, tuf.GitHubAppRoleName, refName, gitinterface.ZeroHash.String(), commitTreeID.String()); err != nil {
			t.Fatal(err)
		}
		if err := currentAttestations.Commit(repo, "Add GitHub pull request approval", true, false); err != nil {
			t.Fatal(err)
		}

		// Add reference authorization for john.doe
		signer = setupSSHKeysForSigning(t, targets2KeyBytes, targets2PubKeyBytes)

		authorization, err := attestations.NewReferenceAuthorizationForCommit(refName, gitinterface.ZeroHash.String(), commitTreeID.String())
		if err != nil {
			t.Fatal(err)
		}

		env, err = dsse.CreateEnvelope(authorization)
		if err != nil {
			t.Fatal(err)
		}
		env, err = dsse.SignEnvelope(testCtx, env, signer)
		if err != nil {
			t.Fatal(err)
		}

		if err := currentAttestations.SetReferenceAuthorization(repo, env, refName, gitinterface.ZeroHash.String(), commitTreeID.String()); err != nil {
			t.Fatal(err)
		}
		if err := currentAttestations.Commit(repo, "Add authorization", true, false); err != nil {
			t.Fatal(err)
		}

		currentAttestations, err = attestations.LoadCurrentAttestations(repo)
		if err != nil {
			t.Fatal(err)
		}

		entry := rsl.NewReferenceEntry(refName, commitIDs[0])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		report, err := verifyEntry(testCtx, repo, state, currentAttestations, entry)
		assert.NoError(t, err)
		assert.Equal(t, state.policyID, report.PolicyID)
		assert.Equal(t, entry.ID, report.EntryID)
	})

	t.Run("unsuccessful verification with higher threshold but using GitHub approval from untrusted key and reference authorization v0.2", func(t *testing.T) {
		repo, state := createTestRepository(t, createTestStateWithThresholdPolicyAndGitHubAppTrustForMixedAttestations)

		currentAttestations, err := attestations.LoadCurrentAttestations(repo)
		if err != nil {
			t.Fatal(err)
		}

		// This is the jane.doe principal
		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)

		commitInfo, err := repo.GetCommitInfo(commitIDs[0])
		if err != nil {
			t.Fatal(err)
		}
		commitTreeID := commitInfo.TreeID

		// Approved by jill.doe
		githubAppApproval, err := attestations.NewGitHubPullRequestApprovalAttestation(refName, gitinterface.ZeroHash.String(), commitTreeID.String(), []string{"jill.doe"}, nil)
		if err != nil {
			t.Fatal(err)
		}

		// This signer for the GitHub app is NOT trusted in the root setup by
		// the policy state creator helper
		signer := setupSSHKeysForSigning(t, rootKeyBytes, rootPubKeyBytes)

		env, err := dsse.CreateEnvelope(githubAppApproval)
		if err != nil {
			t.Fatal(err)
		}
		env, err = dsse.SignEnvelope(testCtx, env, signer)
		if err != nil {
			t.Fatal(err)
		}

		if err := currentAttestations.SetGitHubPullRequestApprovalAttestation(repo, env, "https://github.com", 1, tuf.GitHubAppRoleName, refName, gitinterface.ZeroHash.String(), commitTreeID.String()); err != nil {
			t.Fatal(err)
		}
		if err := currentAttestations.Commit(repo, "Add GitHub pull request approval", true, false); err != nil {
			t.Fatal(err)
		}

		// Add reference authorization for john.doe
		signer = setupSSHKeysForSigning(t, targets2KeyBytes, targets2PubKeyBytes)

		authorization, err := attestations.NewReferenceAuthorizationForCommit(refName, gitinterface.ZeroHash.String(), commitTreeID.String())
		if err != nil {
			t.Fatal(err)
		}

		env, err = dsse.CreateEnvelope(authorization)
		if err != nil {
			t.Fatal(err)
		}
		env, err = dsse.SignEnvelope(testCtx, env, signer)
		if err != nil {
			t.Fatal(err)
		}

		if err := currentAttestations.SetReferenceAuthorization(repo, env, refName, gitinterface.ZeroHash.String(), commitTreeID.String()); err != nil {
			t.Fatal(err)
		}
		if err := currentAttestations.Commit(repo, "Add authorization", true, false); err != nil {
			t.Fatal(err)
		}

		currentAttestations, err = attestations.LoadCurrentAttestations(repo)
		if err != nil {
			t.Fatal(err)
		}

		entry := rsl.NewReferenceEntry(refName, commitIDs[0])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		report, err := verifyEntry(testCtx, repo, state, currentAttestations, entry)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)
	})

	t.Run("unsuccessful verification with higher threshold but using GitHub approval", func(t *testing.T) {
		repo, state := createTestRepository(t, createTestStateWithThresholdPolicyAndGitHubAppTrust)

		currentAttestations, err := attestations.LoadCurrentAttestations(repo)
		if err != nil {
			t.Fatal(err)
		}

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)

		commitInfo, err := repo.GetCommitInfo(commitIDs[0])
		if err != nil {
			t.Fatal(err)
		}
		commitTreeID := commitInfo.TreeID

		// Create approval for jill.doe -> NOT TRUSTED in this policy
		githubAppApproval, err := attestations.NewGitHubPullRequestApprovalAttestation(refName, gitinterface.ZeroHash.String(), commitTreeID.String(), []string{"jill.doe"}, nil)
		if err != nil {
			t.Fatal(err)
		}

		// This signer for the GitHub app is trusted in the root setup by the
		// policy state creator helper
		signer := setupSSHKeysForSigning(t, targets1KeyBytes, targets1PubKeyBytes)

		env, err := dsse.CreateEnvelope(githubAppApproval)
		if err != nil {
			t.Fatal(err)
		}
		env, err = dsse.SignEnvelope(testCtx, env, signer)
		if err != nil {
			t.Fatal(err)
		}

		if err := currentAttestations.SetGitHubPullRequestApprovalAttestation(repo, env, "https://github.com", 1, tuf.GitHubAppRoleName, refName, gitinterface.ZeroHash.String(), commitTreeID.String()); err != nil {
			t.Fatal(err)
		}
		if err := currentAttestations.Commit(repo, "Add GitHub pull request approval", true, false); err != nil {
			t.Fatal(err)
		}

		currentAttestations, err = attestations.LoadCurrentAttestations(repo)
		if err != nil {
			t.Fatal(err)
		}

		entry := rsl.NewReferenceEntry(refName, commitIDs[0])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		report, err := verifyEntry(testCtx, repo, state, currentAttestations, entry)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)
	})

	t.Run("unsuccessful verification with higher threshold when a person signs reference authorization and uses GitHub approval", func(t *testing.T) {
		repo, state := createTestRepository(t, createTestStateWithThresholdPolicyAndGitHubAppTrustForMixedAttestations)

		currentAttestations, err := attestations.LoadCurrentAttestations(repo)
		if err != nil {
			t.Fatal(err)
		}

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)

		commitInfo, err := repo.GetCommitInfo(commitIDs[0])
		if err != nil {
			t.Fatal(err)
		}
		commitTreeID := commitInfo.TreeID

		// Create approval for john.doe
		githubAppApproval, err := attestations.NewGitHubPullRequestApprovalAttestation(refName, gitinterface.ZeroHash.String(), commitTreeID.String(), []string{"john.doe"}, nil)
		if err != nil {
			t.Fatal(err)
		}

		// This signer for the GitHub app is trusted in the root setup by the
		// policy state creator helper
		signer := setupSSHKeysForSigning(t, targets1KeyBytes, targets1PubKeyBytes)

		env, err := dsse.CreateEnvelope(githubAppApproval)
		if err != nil {
			t.Fatal(err)
		}
		env, err = dsse.SignEnvelope(testCtx, env, signer)
		if err != nil {
			t.Fatal(err)
		}

		if err := currentAttestations.SetGitHubPullRequestApprovalAttestation(repo, env, "https://github.com", 1, tuf.GitHubAppRoleName, refName, gitinterface.ZeroHash.String(), commitTreeID.String()); err != nil {
			t.Fatal(err)
		}
		if err := currentAttestations.Commit(repo, "Add GitHub pull request approval", true, false); err != nil {
			t.Fatal(err)
		}

		currentAttestations, err = attestations.LoadCurrentAttestations(repo)
		if err != nil {
			t.Fatal(err)
		}

		// Add reference authorization for john.doe
		signer = setupSSHKeysForSigning(t, targets2KeyBytes, targets2PubKeyBytes)

		authorization, err := attestations.NewReferenceAuthorizationForCommit(refName, gitinterface.ZeroHash.String(), commitTreeID.String())
		if err != nil {
			t.Fatal(err)
		}

		env, err = dsse.CreateEnvelope(authorization)
		if err != nil {
			t.Fatal(err)
		}
		env, err = dsse.SignEnvelope(testCtx, env, signer)
		if err != nil {
			t.Fatal(err)
		}

		if err := currentAttestations.SetReferenceAuthorization(repo, env, refName, gitinterface.ZeroHash.String(), commitTreeID.String()); err != nil {
			t.Fatal(err)
		}
		if err := currentAttestations.Commit(repo, "Add authorization", true, false); err != nil {
			t.Fatal(err)
		}

		currentAttestations, err = attestations.LoadCurrentAttestations(repo)
		if err != nil {
			t.Fatal(err)
		}

		entry := rsl.NewReferenceEntry(refName, commitIDs[0])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		// We have an RSL signature from jane.doe, a GitHub approval from
		// john.doe and a reference authorization from john.doe
		// Insufficient to meet threshold 3
		report, err := verifyEntry(testCtx, repo, state, currentAttestations, entry)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)
	})

	t.Run("successful verification with global threshold constraint", func(t *testing.T) {
		repo, state := createTestRepository(t, createTestStateWithGlobalConstraintThreshold)

		currentAttestations, err := attestations.LoadCurrentAttestations(repo)
		if err != nil {
			t.Fatal(err)
		}

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)

		commitInfo, err := repo.GetCommitInfo(commitIDs[0])
		if err != nil {
			t.Fatal(err)
		}
		commitTreeID := commitInfo.TreeID

		// Create authorization for this change
		// This uses the latest reference authorization version
		authorization, err := attestations.NewReferenceAuthorizationForCommit(refName, gitinterface.ZeroHash.String(), commitTreeID.String())
		if err != nil {
			t.Fatal(err)
		}

		signer := setupSSHKeysForSigning(t, rootKeyBytes, rootPubKeyBytes) // this is trusted in the global constraint state creator

		env, err := dsse.CreateEnvelope(authorization)
		if err != nil {
			t.Fatal(err)
		}
		env, err = dsse.SignEnvelope(testCtx, env, signer)
		if err != nil {
			t.Fatal(err)
		}

		if err := currentAttestations.SetReferenceAuthorization(repo, env, refName, gitinterface.ZeroHash.String(), commitTreeID.String()); err != nil {
			t.Fatal(err)
		}
		if err := currentAttestations.Commit(repo, "Add authorization", true, false); err != nil {
			t.Fatal(err)
		}

		currentAttestations, err = attestations.LoadCurrentAttestations(repo)
		if err != nil {
			t.Fatal(err)
		}

		entry := rsl.NewReferenceEntry(refName, commitIDs[0])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		report, err := verifyEntry(testCtx, repo, state, currentAttestations, entry)
		assert.NoError(t, err)
		assert.Equal(t, state.policyID, report.PolicyID)
		assert.Equal(t, entry.ID, report.EntryID)
	})

	t.Run("unsuccessful verification with global threshold constraint", func(t *testing.T) {
		repo, state := createTestRepository(t, createTestStateWithGlobalConstraintThreshold)

		currentAttestations, err := attestations.LoadCurrentAttestations(repo)
		if err != nil {
			t.Fatal(err)
		}

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)

		commitInfo, err := repo.GetCommitInfo(commitIDs[0])
		if err != nil {
			t.Fatal(err)
		}
		commitTreeID := commitInfo.TreeID

		// Create authorization for this change
		// This uses the latest reference authorization version
		authorization, err := attestations.NewReferenceAuthorizationForCommit(refName, gitinterface.ZeroHash.String(), commitTreeID.String())
		if err != nil {
			t.Fatal(err)
		}

		signer := setupSSHKeysForSigning(t, targets1KeyBytes, targets1PubKeyBytes) // this is NOT trusted in the global constraint state creator

		env, err := dsse.CreateEnvelope(authorization)
		if err != nil {
			t.Fatal(err)
		}
		env, err = dsse.SignEnvelope(testCtx, env, signer)
		if err != nil {
			t.Fatal(err)
		}

		if err := currentAttestations.SetReferenceAuthorization(repo, env, refName, gitinterface.ZeroHash.String(), commitTreeID.String()); err != nil {
			t.Fatal(err)
		}
		if err := currentAttestations.Commit(repo, "Add authorization", true, false); err != nil {
			t.Fatal(err)
		}

		currentAttestations, err = attestations.LoadCurrentAttestations(repo)
		if err != nil {
			t.Fatal(err)
		}

		entry := rsl.NewReferenceEntry(refName, commitIDs[0])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		report, err := verifyEntry(testCtx, repo, state, currentAttestations, entry)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)
	})

	t.Run("verify block force pushes rule for protected ref", func(t *testing.T) {
		repo, state := createTestRepository(t, createTestStateWithGlobalConstraintBlockForcePushes)

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 2, gpgKeyBytes)

		entry := rsl.NewReferenceEntry(refName, commitIDs[1])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		currentAttestations, err := attestations.LoadCurrentAttestations(repo)
		if err != nil {
			t.Fatal(err)
		}

		// Only one entry, this is fine
		report, err := verifyEntry(testCtx, repo, state, currentAttestations, entry)
		assert.NoError(t, err)
		assert.Equal(t, state.policyID, report.PolicyID)
		assert.Equal(t, entry.ID, report.EntryID)

		// Add more entries
		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		entry = rsl.NewReferenceEntry(refName, commitIDs[0])
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		// Still fine
		report, err = verifyEntry(testCtx, repo, state, currentAttestations, entry)
		assert.NoError(t, err)
		assert.Equal(t, state.policyID, report.PolicyID)
		assert.Equal(t, entry.ID, report.EntryID)

		// Rewrite history altogether
		// Delete ref
		if err := repo.SetReference(refName, gitinterface.ZeroHash); err != nil {
			t.Fatal(err)
		}

		// Switch up the key for good measure
		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 2, rootKeyBytes)

		entry = rsl.NewReferenceEntry(refName, commitIDs[1])
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, rootKeyBytes)
		entry.ID = entryID

		// Not fine
		report, err = verifyEntry(testCtx, repo, state, currentAttestations, entry)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)
	})

	t.Run("verify block force pushes rule for unprotected ref", func(t *testing.T) {
		refName := "refs/heads/feature"
		repo, state := createTestRepository(t, createTestStateWithGlobalConstraintBlockForcePushes)

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 2, gpgKeyBytes)

		entry := rsl.NewReferenceEntry(refName, commitIDs[1])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		currentAttestations, err := attestations.LoadCurrentAttestations(repo)
		if err != nil {
			t.Fatal(err)
		}

		// Only one entry, this is fine
		report, err := verifyEntry(testCtx, repo, state, currentAttestations, entry)
		assert.NoError(t, err)
		assert.Equal(t, state.policyID, report.PolicyID)
		assert.Equal(t, entry.ID, report.EntryID)

		// Add more entries
		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		entry = rsl.NewReferenceEntry(refName, commitIDs[0])
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		// Still fine
		report, err = verifyEntry(testCtx, repo, state, currentAttestations, entry)
		assert.NoError(t, err)
		assert.Equal(t, state.policyID, report.PolicyID)
		assert.Equal(t, entry.ID, report.EntryID)

		// Rewrite history altogether
		// Delete ref
		if err := repo.SetReference(refName, gitinterface.ZeroHash); err != nil {
			t.Fatal(err)
		}

		// Switch up the key for good measure
		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 2, rootKeyBytes)

		entry = rsl.NewReferenceEntry(refName, commitIDs[1])
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, rootKeyBytes)
		entry.ID = entryID

		// Still fine; this ref is not protected
		report, err = verifyEntry(testCtx, repo, state, currentAttestations, entry)
		assert.NoError(t, err)
		assert.Equal(t, state.policyID, report.PolicyID)
		assert.Equal(t, entry.ID, report.EntryID)
	})

	t.Run("verify global rules applied from controller repository", func(t *testing.T) {
		controllerRepositoryLocation := t.TempDir()
		networkRepositoryLocation := t.TempDir()

		controllerRepository := gitinterface.CreateTestGitRepository(t, controllerRepositoryLocation, true)
		controllerState := createTestStateWithGlobalConstraintThreshold(t)
		controllerState.repository = controllerRepository

		networkRepository := gitinterface.CreateTestGitRepository(t, networkRepositoryLocation, false)
		networkState := createTestStateWithPolicy(t)
		networkState.repository = networkRepository

		signer := setupSSHKeysForSigning(t, rootKeyBytes, rootPubKeyBytes)

		controllerRootMetadata, err := controllerState.GetRootMetadata(false)
		require.NoError(t, err)
		err = controllerRootMetadata.EnableController()
		require.NoError(t, err)
		err = controllerRootMetadata.AddNetworkRepository("test", networkRepositoryLocation, []tuf.Principal{tufv01.NewKeyFromSSLibKey(signer.MetadataKey())})
		require.NoError(t, err)
		controllerRootEnv, err := dsse.CreateEnvelope(controllerRootMetadata)
		require.NoError(t, err)
		controllerRootEnv, err = dsse.SignEnvelope(testCtx, controllerRootEnv, signer)
		require.NoError(t, err)
		controllerState.Metadata.RootEnvelope = controllerRootEnv
		err = controllerState.preprocess()
		require.NoError(t, err)
		err = controllerState.Commit(controllerRepository, "Initial policy\n", true, false)
		require.NoError(t, err)
		err = Apply(testCtx, controllerRepository, false)
		require.NoError(t, err)
		latestControllerEntry, err := rsl.GetLatestEntry(controllerRepository)
		require.NoError(t, err)
		controllerState.loadedEntry = latestControllerEntry.(rsl.ReferenceUpdaterEntry)

		networkRootMetadata, err := networkState.GetRootMetadata(false)
		require.NoError(t, err)
		err = networkRootMetadata.AddControllerRepository("controller", controllerRepositoryLocation, []tuf.Principal{tufv01.NewKeyFromSSLibKey(signer.MetadataKey())})
		require.NoError(t, err)
		networkRootEnv, err := dsse.CreateEnvelope(networkRootMetadata)
		require.NoError(t, err)
		networkRootEnv, err = dsse.SignEnvelope(testCtx, networkRootEnv, signer)
		require.NoError(t, err)
		networkState.Metadata.RootEnvelope = networkRootEnv
		networkTargetsMetadata, err := networkState.GetTargetsMetadata(TargetsRoleName, false)
		require.NoError(t, err)
		err = networkTargetsMetadata.AddPrincipal(tufv01.NewKeyFromSSLibKey(signer.MetadataKey()))
		require.NoError(t, err)
		networkTargetsEnv, err := dsse.CreateEnvelope(networkTargetsMetadata)
		require.NoError(t, err)
		networkTargetsEnv, err = dsse.SignEnvelope(testCtx, networkTargetsEnv, signer)
		require.NoError(t, err)
		networkState.Metadata.TargetsEnvelope = networkTargetsEnv
		err = networkState.Commit(networkRepository, "Initial policy\n", true, false)
		require.NoError(t, err)
		err = Apply(testCtx, networkRepository, false)
		require.NoError(t, err)

		err = propagation.PropagateChangesFromUpstreamRepository(networkRepository, controllerRepository, getPropagationDirectivesForNetworkRepository(t, networkRootMetadata), false)
		require.NoError(t, err)

		networkState, err = LoadCurrentState(testCtx, networkRepository, PolicyRef)
		require.NoError(t, err)

		refName := "refs/heads/main" // this has threshold 1 in network repo but threshold 2 in controller repo

		currentAttestations, err := attestations.LoadCurrentAttestations(networkRepository)
		require.NoError(t, err)

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, networkRepository, refName, 1, gpgKeyBytes)

		commitInfo, err := networkRepository.GetCommitInfo(commitIDs[0])
		require.NoError(t, err)
		commitTreeID := commitInfo.TreeID

		// Create authorization for this change
		// This uses the latest reference authorization version
		authorization, err := attestations.NewReferenceAuthorizationForCommit(refName, gitinterface.ZeroHash.String(), commitTreeID.String())
		require.NoError(t, err)

		env, err := dsse.CreateEnvelope(authorization)
		require.NoError(t, err)
		env, err = dsse.SignEnvelope(testCtx, env, signer)
		require.NoError(t, err)

		err = currentAttestations.SetReferenceAuthorization(networkRepository, env, refName, gitinterface.ZeroHash.String(), commitTreeID.String())
		require.NoError(t, err)
		err = currentAttestations.Commit(networkRepository, "Add authorization", true, false)
		require.NoError(t, err)

		currentAttestations, err = attestations.LoadCurrentAttestations(networkRepository)
		require.NoError(t, err)

		entry := rsl.NewReferenceEntry(refName, commitIDs[0])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, networkRepository, entry, gpgKeyBytes)
		entry.ID = entryID

		// We meet the threshold of with the reference authorization, so this should be successful
		report, err := verifyEntry(testCtx, networkRepository, networkState, currentAttestations, entry)
		assert.NoError(t, err)
		assert.Equal(t, networkState.policyID, report.PolicyID)
		assert.Equal(t, entry.ID, report.EntryID)

		// Make another change without reference authorization
		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, networkRepository, refName, 2, gpgKeyBytes)
		entry = rsl.NewReferenceEntry(refName, commitIDs[1])
		entryID = common.CreateTestRSLReferenceEntryCommit(t, networkRepository, entry, gpgKeyBytes)
		entry.ID = entryID

		report, err = verifyEntry(testCtx, networkRepository, networkState, currentAttestations, entry)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)
	})

	t.Run("both global and policy rule declared, global rule threshold less than policy rule", func(t *testing.T) {
		// Test that an authorized keyholder for main cannot alone satisfy the
		// branch protection rule
		repo, state := createTestRepository(t, createTestStateWithBranchProtectionAndGlobalConstraintThreshold)

		rslTip, err := repo.GetReference(rsl.Ref)
		require.NoError(t, err)

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
		entry := rsl.NewReferenceEntry(refName, commitIDs[0])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		report, err := verifyEntry(testCtx, repo, state, nil, entry)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)

		// Test that a keyholder not authorized for main but still added to
		// policy cannot satisfy the branch protection rule
		err = repo.DeleteReference(refName)
		require.NoError(t, err)

		err = repo.SetReference(rsl.Ref, rslTip)
		require.NoError(t, err)

		commitIDs = common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgUnauthorizedKeyBytes)
		entry = rsl.NewReferenceEntry(refName, commitIDs[0])
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgUnauthorizedKeyBytes)
		entry.ID = entryID

		report, err = verifyEntry(testCtx, repo, state, nil, entry)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)
	})
}

func TestVerifyTagEntry(t *testing.T) {
	// Isolate from the developer's global and system git config. go-git
	// auto-signs unsigned tags when tag.gpgSign is set there.
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_SYSTEM", os.DevNull)

	t.Run("no tag specific policy", func(t *testing.T) {
		repo, policy := createTestRepository(t, createTestStateWithPolicy)
		refName := "refs/heads/main"

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 3, gpgKeyBytes)
		entry := rsl.NewReferenceEntry(refName, commitIDs[len(commitIDs)-1])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		tagName := "v1"
		tagID := common.CreateTestSignedTag(t, repo, tagName, commitIDs[len(commitIDs)-1], gpgKeyBytes)

		entry = rsl.NewReferenceEntry(gitinterface.TagReferenceName(tagName), tagID)
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		report, err := verifyTagEntry(testCtx, repo, policy, nil, entry)
		assert.NoError(t, err)
		assert.Equal(t, policy.policyID, report.PolicyID)
		assert.Equal(t, entry.ID, report.EntryID)
	})

	t.Run("with tag specific policy", func(t *testing.T) {
		repo, policy := createTestRepository(t, createTestStateWithTagPolicy)
		refName := "refs/heads/main"

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 3, gpgKeyBytes)
		entry := rsl.NewReferenceEntry(refName, commitIDs[len(commitIDs)-1])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		tagName := "v1"
		tagID := common.CreateTestSignedTag(t, repo, tagName, commitIDs[len(commitIDs)-1], gpgKeyBytes)

		entry = rsl.NewReferenceEntry(gitinterface.TagReferenceName(tagName), tagID)
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		report, err := verifyTagEntry(testCtx, repo, policy, nil, entry)
		assert.NoError(t, err)
		assert.Equal(t, policy.policyID, report.PolicyID)
		assert.Equal(t, entry.ID, report.EntryID)
	})

	t.Run("with threshold tag specific policy", func(t *testing.T) {
		repo, policy := createTestRepository(t, createTestStateWithThresholdTagPolicy)
		refName := "refs/heads/main"

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 3, gpgKeyBytes)
		entry := rsl.NewReferenceEntry(refName, commitIDs[len(commitIDs)-1])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		tagName := "v1"
		tagRefName := gitinterface.TagReferenceName(tagName)

		signer := setupSSHKeysForSigning(t, targets1KeyBytes, targets1PubKeyBytes)
		currentAttestations := addTestTagAuthorization(t, repo, signer, tagRefName, repo.ZeroHash(), entry.TargetID)

		tagID := common.CreateTestSignedTag(t, repo, tagName, commitIDs[len(commitIDs)-1], gpgKeyBytes)

		entry = rsl.NewReferenceEntry(gitinterface.TagReferenceName(tagName), tagID)
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		report, err := verifyTagEntry(testCtx, repo, policy, currentAttestations, entry)
		assert.NoError(t, err)
		assert.Equal(t, policy.policyID, report.PolicyID)
		assert.Equal(t, entry.ID, report.EntryID)
	})

	t.Run("with tag specific policy, unauthorized", func(t *testing.T) {
		repo, policy := createTestRepository(t, createTestStateWithTagPolicyForUnauthorizedTest)
		refName := "refs/heads/main"

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 3, gpgKeyBytes)
		entry := rsl.NewReferenceEntry(refName, commitIDs[len(commitIDs)-1])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		tagName := "v1"
		tagID := common.CreateTestSignedTag(t, repo, tagName, commitIDs[len(commitIDs)-1], gpgKeyBytes)

		entry = rsl.NewReferenceEntry(gitinterface.TagReferenceName(tagName), tagID)
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		report, err := verifyTagEntry(testCtx, repo, policy, nil, entry)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)
	})

	t.Run("with threshold tag specific policy, unauthorized", func(t *testing.T) {
		repo, policy := createTestRepository(t, createTestStateWithThresholdTagPolicy)
		refName := "refs/heads/main"

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 3, gpgKeyBytes)
		entry := rsl.NewReferenceEntry(refName, commitIDs[len(commitIDs)-1])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		tagName := "v1"
		tagRefName := gitinterface.TagReferenceName(tagName)

		// The policy expects targets1Key but we're signing with targets2Key
		signer := setupSSHKeysForSigning(t, targets2KeyBytes, targets2PubKeyBytes)
		currentAttestations := addTestTagAuthorization(t, repo, signer, tagRefName, repo.ZeroHash(), entry.TargetID)

		tagID := common.CreateTestSignedTag(t, repo, tagName, commitIDs[len(commitIDs)-1], gpgKeyBytes)

		entry = rsl.NewReferenceEntry(gitinterface.TagReferenceName(tagName), tagID)
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		report, err := verifyTagEntry(testCtx, repo, policy, currentAttestations, entry)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)
	})

	t.Run("with tag specific policy, unsigned annotated tag", func(t *testing.T) {
		repo, policy := createTestRepository(t, createTestStateWithTagPolicy)
		refName := "refs/heads/main"

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 3, gpgKeyBytes)
		entry := rsl.NewReferenceEntry(refName, commitIDs[len(commitIDs)-1])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		tagName := "v1"
		tagID := common.CreateTestUnsignedTag(t, repo, tagName, commitIDs[len(commitIDs)-1])

		entry = rsl.NewReferenceEntry(gitinterface.TagReferenceName(tagName), tagID)
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		report, err := verifyTagEntry(testCtx, repo, policy, nil, entry)
		assert.NoError(t, err)
		assert.Equal(t, policy.policyID, report.PolicyID)
		assert.Equal(t, entry.ID, report.EntryID)
	})

	t.Run("with tag specific policy, lightweight tag", func(t *testing.T) {
		repo, policy := createTestRepository(t, createTestStateWithTagPolicy)
		refName := "refs/heads/main"

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 3, gpgKeyBytes)
		entry := rsl.NewReferenceEntry(refName, commitIDs[len(commitIDs)-1])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		tagRefName := gitinterface.TagReferenceName("v1")
		if err := repo.SetReference(tagRefName, commitIDs[len(commitIDs)-1]); err != nil {
			t.Fatal(err)
		}

		entry = rsl.NewReferenceEntry(tagRefName, commitIDs[len(commitIDs)-1])
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		report, err := verifyTagEntry(testCtx, repo, policy, nil, entry)
		assert.NoError(t, err)
		assert.Equal(t, policy.policyID, report.PolicyID)
		assert.Equal(t, entry.ID, report.EntryID)
	})

	t.Run("with tag specific policy, tag signed by key not in policy", func(t *testing.T) {
		repo, policy := createTestRepository(t, createTestStateWithTagPolicy)
		refName := "refs/heads/main"

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 3, gpgKeyBytes)
		entry := rsl.NewReferenceEntry(refName, commitIDs[len(commitIDs)-1])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		tagName := "v1"
		tagID := common.CreateTestSignedTag(t, repo, tagName, commitIDs[len(commitIDs)-1], gpgUnauthorizedKeyBytes)

		entry = rsl.NewReferenceEntry(gitinterface.TagReferenceName(tagName), tagID)
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		report, err := verifyTagEntry(testCtx, repo, policy, nil, entry)
		assert.NoError(t, err)
		assert.Equal(t, policy.policyID, report.PolicyID)
		assert.Equal(t, entry.ID, report.EntryID)
	})

	t.Run("with tag specific policy, unsigned tag, unauthorized", func(t *testing.T) {
		repo, policy := createTestRepository(t, createTestStateWithTagPolicy)
		refName := "refs/heads/main"

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 3, gpgKeyBytes)
		entry := rsl.NewReferenceEntry(refName, commitIDs[len(commitIDs)-1])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		tagName := "v1"
		tagID := common.CreateTestUnsignedTag(t, repo, tagName, commitIDs[len(commitIDs)-1])

		entry = rsl.NewReferenceEntry(gitinterface.TagReferenceName(tagName), tagID)
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgUnauthorizedKeyBytes)
		entry.ID = entryID

		report, err := verifyTagEntry(testCtx, repo, policy, nil, entry)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)
	})

	t.Run("with threshold tag specific policy, tag signed by key not in policy", func(t *testing.T) {
		repo, policy := createTestRepository(t, createTestStateWithThresholdTagPolicy)
		refName := "refs/heads/main"

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 3, gpgKeyBytes)
		entry := rsl.NewReferenceEntry(refName, commitIDs[len(commitIDs)-1])
		entryID := common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		tagName := "v1"
		tagRefName := gitinterface.TagReferenceName(tagName)

		signer := setupSSHKeysForSigning(t, targets1KeyBytes, targets1PubKeyBytes)
		currentAttestations := addTestTagAuthorization(t, repo, signer, tagRefName, repo.ZeroHash(), entry.TargetID)

		tagID := common.CreateTestSignedTag(t, repo, tagName, commitIDs[len(commitIDs)-1], gpgUnauthorizedKeyBytes)

		entry = rsl.NewReferenceEntry(gitinterface.TagReferenceName(tagName), tagID)
		entryID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)
		entry.ID = entryID

		report, err := verifyTagEntry(testCtx, repo, policy, currentAttestations, entry)
		assert.NoError(t, err)
		assert.Equal(t, policy.policyID, report.PolicyID)
		assert.Equal(t, entry.ID, report.EntryID)
	})

	t.Run("with tag specific policy, lightweight tag, unsigned commit", func(t *testing.T) {
		repo, policy := createTestRepository(t, createTestStateWithTagPolicy)

		treeID, err := repo.EmptyTree()
		if err != nil {
			t.Fatal(err)
		}
		commitID, err := repo.Commit(treeID, "refs/heads/main", "Unsigned commit\n", false)
		if err != nil {
			t.Fatal(err)
		}

		tagRefName := gitinterface.TagReferenceName("v1")
		if err := repo.SetReference(tagRefName, commitID); err != nil {
			t.Fatal(err)
		}

		entry := rsl.NewReferenceEntry(tagRefName, commitID)
		entry.ID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)

		report, err := verifyTagEntry(testCtx, repo, policy, nil, entry)
		assert.NoError(t, err)
		assert.Equal(t, policy.policyID, report.PolicyID)
		assert.Equal(t, entry.ID, report.EntryID)
	})

	t.Run("with tag specific policy, lightweight tag, commit signed by key not in policy", func(t *testing.T) {
		repo, policy := createTestRepository(t, createTestStateWithTagPolicy)

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, "refs/heads/main", 1, gpgUnauthorizedKeyBytes)

		tagRefName := gitinterface.TagReferenceName("v1")
		if err := repo.SetReference(tagRefName, commitIDs[0]); err != nil {
			t.Fatal(err)
		}

		entry := rsl.NewReferenceEntry(tagRefName, commitIDs[0])
		entry.ID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)

		report, err := verifyTagEntry(testCtx, repo, policy, nil, entry)
		assert.NoError(t, err)
		assert.Equal(t, policy.policyID, report.PolicyID)
		assert.Equal(t, entry.ID, report.EntryID)
	})

	t.Run("with tag specific policy, file rules are not evaluated for tags", func(t *testing.T) {
		repo, policy := createTestRepository(t, createTestStateWithTagPolicy)

		branchRefName := "refs/heads/feature"
		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, branchRefName, 1, gpgUnauthorizedKeyBytes)

		branchEntry := rsl.NewReferenceEntry(branchRefName, commitIDs[0])
		branchEntry.ID = common.CreateTestRSLReferenceEntryCommit(t, repo, branchEntry, gpgKeyBytes)

		report, err := verifyEntry(testCtx, repo, policy, nil, branchEntry)
		require.ErrorContains(t, err, "verifying file namespace policies failed")
		assert.Nil(t, report)

		tagRefName := gitinterface.TagReferenceName("v1")
		require.NoError(t, repo.SetReference(tagRefName, commitIDs[0]))

		tagEntry := rsl.NewReferenceEntry(tagRefName, commitIDs[0])
		tagEntry.ID = common.CreateTestRSLReferenceEntryCommit(t, repo, tagEntry, gpgKeyBytes)

		report, err = verifyEntry(testCtx, repo, policy, nil, tagEntry)
		assert.NoError(t, err)
		assert.Equal(t, policy.policyID, report.PolicyID)
		assert.Equal(t, tagEntry.ID, report.EntryID)
	})

	t.Run("with tag specific policy, entry is verified independently of the local tag reference", func(t *testing.T) {
		repo, policy := createTestRepository(t, createTestStateWithTagPolicy)

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, "refs/heads/main", 2, gpgKeyBytes)
		tagID := common.CreateTestSignedTag(t, repo, "v1", commitIDs[0], gpgKeyBytes)
		require.NoError(t, repo.SetReference(gitinterface.TagReferenceName("v1"), commitIDs[1]))

		entry := rsl.NewReferenceEntry(gitinterface.TagReferenceName("v1"), tagID)
		entry.ID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)

		// Older entries must verify after the tag moves. The local reference is
		// compared with the latest entry only, once verification succeeds.
		report, err := verifyTagEntry(testCtx, repo, policy, nil, entry)
		assert.NoError(t, err)
		assert.Equal(t, policy.policyID, report.PolicyID)
		assert.Equal(t, entry.ID, report.EntryID)
	})

	t.Run("with threshold tag specific policy, RSL entry and authorization by the same principal", func(t *testing.T) {
		repo, policy := createTestRepository(t, createTestStateWithThresholdTagPolicy)

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, "refs/heads/main", 1, gpgKeyBytes)
		tagRefName := gitinterface.TagReferenceName("v1")
		currentAttestations := addTestTagAuthorization(t, repo, setupSSHKeysForSigning(t, targets1KeyBytes, targets1PubKeyBytes), tagRefName, repo.ZeroHash(), commitIDs[0])
		tagID := common.CreateTestSignedTag(t, repo, "v1", commitIDs[0], gpgKeyBytes)

		entry := rsl.NewReferenceEntry(tagRefName, tagID)
		entry.ID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, targets1KeyBytes)

		report, err := verifyTagEntry(testCtx, repo, policy, currentAttestations, entry)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)
	})

	t.Run("with threshold tag specific policy, authorization for the tag object instead of its target", func(t *testing.T) {
		repo, policy := createTestRepository(t, createTestStateWithThresholdTagPolicy)

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, "refs/heads/main", 1, gpgKeyBytes)
		tagRefName := gitinterface.TagReferenceName("v1")
		tagID := common.CreateTestSignedTag(t, repo, "v1", commitIDs[0], gpgKeyBytes)
		currentAttestations := addTestTagAuthorization(t, repo, setupSSHKeysForSigning(t, targets1KeyBytes, targets1PubKeyBytes), tagRefName, repo.ZeroHash(), tagID)

		entry := rsl.NewReferenceEntry(tagRefName, tagID)
		entry.ID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)

		report, err := verifyTagEntry(testCtx, repo, policy, currentAttestations, entry)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)
	})

	t.Run("with threshold tag specific policy, authorization for an inner tag instead of the peeled target", func(t *testing.T) {
		repo, policy := createTestRepository(t, createTestStateWithThresholdTagPolicy)

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, "refs/heads/main", 1, gpgKeyBytes)
		tagRefName := gitinterface.TagReferenceName("v1")
		innerTagID := common.CreateTestSignedTag(t, repo, "inner", commitIDs[0], gpgKeyBytes)
		tagID := common.CreateTestSignedTag(t, repo, "v1", innerTagID, gpgKeyBytes)
		currentAttestations := addTestTagAuthorization(t, repo, setupSSHKeysForSigning(t, targets1KeyBytes, targets1PubKeyBytes), tagRefName, repo.ZeroHash(), innerTagID)

		entry := rsl.NewReferenceEntry(tagRefName, tagID)
		entry.ID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)

		report, err := verifyTagEntry(testCtx, repo, policy, currentAttestations, entry)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)
	})

	t.Run("with tag specific policy, second entry for tag by authorized signer", func(t *testing.T) {
		repo, policy := createTestRepository(t, createTestStateWithTagPolicy)

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, "refs/heads/main", 2, gpgKeyBytes)
		tagID := common.CreateTestSignedTag(t, repo, "v1", commitIDs[0], gpgKeyBytes)

		entry := rsl.NewReferenceEntry(gitinterface.TagReferenceName("v1"), tagID)
		entry.ID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)

		report, err := verifyTagEntry(testCtx, repo, policy, nil, entry)
		require.NoError(t, err)
		assert.Equal(t, policy.policyID, report.PolicyID)
		assert.Equal(t, entry.ID, report.EntryID)

		tagID = common.CreateTestSignedTag(t, repo, "v1", commitIDs[1], gpgKeyBytes)

		entry = rsl.NewReferenceEntry(gitinterface.TagReferenceName("v1"), tagID)
		entry.ID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)

		report, err = verifyTagEntry(testCtx, repo, policy, nil, entry)
		assert.NoError(t, err)
		assert.Equal(t, policy.policyID, report.PolicyID)
		assert.Equal(t, entry.ID, report.EntryID)
	})

	t.Run("with tag specific policy, second entry for tag by unauthorized signer", func(t *testing.T) {
		repo, policy := createTestRepository(t, createTestStateWithTagPolicy)

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, "refs/heads/main", 2, gpgKeyBytes)
		tagID := common.CreateTestSignedTag(t, repo, "v1", commitIDs[0], gpgKeyBytes)

		entry := rsl.NewReferenceEntry(gitinterface.TagReferenceName("v1"), tagID)
		entry.ID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)

		report, err := verifyTagEntry(testCtx, repo, policy, nil, entry)
		require.NoError(t, err)
		assert.Equal(t, policy.policyID, report.PolicyID)
		assert.Equal(t, entry.ID, report.EntryID)

		tagID = common.CreateTestSignedTag(t, repo, "v1", commitIDs[1], gpgKeyBytes)

		entry = rsl.NewReferenceEntry(gitinterface.TagReferenceName("v1"), tagID)
		entry.ID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgUnauthorizedKeyBytes)

		report, err = verifyTagEntry(testCtx, repo, policy, nil, entry)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)
	})

	t.Run("with threshold tag specific policy, second entry for tag needs full threshold", func(t *testing.T) {
		repo, policy := createTestRepository(t, createTestStateWithThresholdTagPolicy)

		commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, "refs/heads/main", 2, gpgKeyBytes)
		currentAttestations := addTestTagAuthorization(t, repo, setupSSHKeysForSigning(t, targets1KeyBytes, targets1PubKeyBytes), gitinterface.TagReferenceName("v1"), repo.ZeroHash(), commitIDs[0])
		tagID := common.CreateTestSignedTag(t, repo, "v1", commitIDs[0], targets1KeyBytes)

		entry := rsl.NewReferenceEntry(gitinterface.TagReferenceName("v1"), tagID)
		entry.ID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)

		report, err := verifyTagEntry(testCtx, repo, policy, currentAttestations, entry)
		require.NoError(t, err)
		assert.Equal(t, policy.policyID, report.PolicyID)
		assert.Equal(t, entry.ID, report.EntryID)

		tagID = common.CreateTestSignedTag(t, repo, "v1", commitIDs[1], gpgKeyBytes)

		entry = rsl.NewReferenceEntry(gitinterface.TagReferenceName("v1"), tagID)
		entry.ID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)

		report, err = verifyTagEntry(testCtx, repo, policy, nil, entry)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		assert.Nil(t, report)
	})
}

func TestVerifyTagEntryObjectFormats(t *testing.T) {
	// Isolate from the developer's global and system git config. go-git
	// auto-signs unsigned tags when tag.gpgSign is set there.
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_SYSTEM", os.DevNull)

	tests := map[string]struct {
		stateCreator func(*testing.T) *State
		createTag    func(*testing.T, *gitinterface.Repository, githash.Hash) githash.Hash
		wantErr      error
	}{
		"unsigned tag": {
			stateCreator: createTestStateWithTagPolicy,
			createTag: func(t *testing.T, repo *gitinterface.Repository, target githash.Hash) githash.Hash {
				return common.CreateTestUnsignedTag(t, repo, "v1", target)
			},
		},
		"tag signed by key not in policy": {
			stateCreator: createTestStateWithTagPolicy,
			createTag: func(t *testing.T, repo *gitinterface.Repository, target githash.Hash) githash.Hash {
				return common.CreateTestSignedTag(t, repo, "v1", target, gpgUnauthorizedKeyBytes)
			},
		},
		"tag with gpgsig-sha256 header": {
			stateCreator: createTestStateWithTagPolicy,
			createTag: func(t *testing.T, repo *gitinterface.Repository, target githash.Hash) githash.Hash {
				return common.CreateTestTagWithCompatSignature(t, repo, "v1", target, gpgUnauthorizedKeyBytes, targets1KeyBytes)
			},
		},
		"tag signature does not count towards threshold": {
			stateCreator: createTestStateWithThresholdTagPolicy,
			createTag: func(t *testing.T, repo *gitinterface.Repository, target githash.Hash) githash.Hash {
				return common.CreateTestSignedTag(t, repo, "v1", target, targets1KeyBytes)
			},
			wantErr: ErrVerificationFailed,
		},
		"gpgsig-sha256 header does not count towards threshold": {
			stateCreator: createTestStateWithThresholdTagPolicy,
			createTag: func(t *testing.T, repo *gitinterface.Repository, target githash.Hash) githash.Hash {
				return common.CreateTestTagWithCompatSignature(t, repo, "v1", target, nil, targets1KeyBytes)
			},
			wantErr: ErrVerificationFailed,
		},
	}

	for _, objectFormat := range []gitinterface.ObjectFormat{gitinterface.ObjectFormatSHA1, gitinterface.ObjectFormatSHA256} {
		for name, test := range tests {
			t.Run(fmt.Sprintf("%s/%s", objectFormat, name), func(t *testing.T) {
				repo, policy := createTestRepository(t, test.stateCreator, gitinterface.WithObjectFormat(objectFormat))
				refName := "refs/heads/main"

				commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 1, gpgKeyBytes)
				entry := rsl.NewReferenceEntry(refName, commitIDs[0])
				entry.ID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)

				tagID := test.createTag(t, repo, commitIDs[0])

				entry = rsl.NewReferenceEntry(gitinterface.TagReferenceName("v1"), tagID)
				entry.ID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)

				report, err := verifyTagEntry(testCtx, repo, policy, nil, entry)
				if test.wantErr != nil {
					assert.ErrorIs(t, err, test.wantErr)
					assert.Nil(t, report)
				} else {
					assert.NoError(t, err)
					assert.Equal(t, policy.policyID, report.PolicyID)
					assert.Equal(t, entry.ID, report.EntryID)
				}
			})
		}
	}
}

func TestVerifyTagEntryNonCommitTargets(t *testing.T) {
	// Isolate from the developer's global and system git config. go-git
	// auto-signs unsigned tags when tag.gpgSign is set there.
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_SYSTEM", os.DevNull)

	writeTree := func(t *testing.T, repo *gitinterface.Repository) githash.Hash {
		t.Helper()

		blobID, err := repo.WriteBlob([]byte("contents"))
		require.NoError(t, err)
		treeID, err := gitinterface.NewTreeBuilder(repo).WriteTreeFromEntries([]gitinterface.TreeEntry{gitinterface.NewEntryBlob("file", blobID)})
		require.NoError(t, err)
		return treeID
	}
	writeBlob := func(t *testing.T, repo *gitinterface.Repository) githash.Hash {
		t.Helper()

		blobID, err := repo.WriteBlob([]byte("contents"))
		require.NoError(t, err)
		return blobID
	}
	lightweightTag := func(t *testing.T, repo *gitinterface.Repository, target githash.Hash) githash.Hash {
		t.Helper()

		require.NoError(t, repo.SetReference(gitinterface.TagReferenceName("v1"), target))
		return target
	}
	emptyTree := func(t *testing.T, repo *gitinterface.Repository) githash.Hash {
		t.Helper()

		treeID, err := repo.EmptyTree()
		require.NoError(t, err)
		return treeID
	}
	// go-git refuses to tag the empty tree unless it is stored, while Git
	// accepts it either way. mktag writes the tag the way Git users would.
	mktag := func(t *testing.T, repo *gitinterface.Repository, name string, target githash.Hash, targetType string) githash.Hash {
		t.Helper()

		cmd := exec.Command("git", "--git-dir", repo.GetGitDir(), "mktag") //nolint:gosec
		cmd.Stdin = strings.NewReader(fmt.Sprintf("object %s\ntype %s\ntag %s\ntagger Jane Doe <jane.doe@example.com> 0 +0000\n\n%s\n", target, targetType, name, name))
		out, err := cmd.Output()
		require.NoError(t, err)

		tagID, err := gitinterface.NewHash(strings.TrimSpace(string(out)))
		require.NoError(t, err)
		require.NoError(t, repo.SetReference(gitinterface.TagReferenceName(name), tagID))
		return tagID
	}

	tests := map[string]struct {
		stateCreator func(*testing.T) *State
		createTag    func(*testing.T, *gitinterface.Repository) githash.Hash
		authorize    bool
		wantErr      error
	}{
		"unsigned tag pointing at tree": {
			stateCreator: createTestStateWithTagPolicy,
			createTag: func(t *testing.T, repo *gitinterface.Repository) githash.Hash {
				return common.CreateTestUnsignedTag(t, repo, "v1", writeTree(t, repo))
			},
		},
		"unsigned tag pointing at blob": {
			stateCreator: createTestStateWithTagPolicy,
			createTag: func(t *testing.T, repo *gitinterface.Repository) githash.Hash {
				return common.CreateTestUnsignedTag(t, repo, "v1", writeBlob(t, repo))
			},
		},
		"lightweight tag pointing at tree": {
			stateCreator: createTestStateWithTagPolicy,
			createTag: func(t *testing.T, repo *gitinterface.Repository) githash.Hash {
				return lightweightTag(t, repo, writeTree(t, repo))
			},
		},
		"lightweight tag pointing at blob": {
			stateCreator: createTestStateWithTagPolicy,
			createTag: func(t *testing.T, repo *gitinterface.Repository) githash.Hash {
				return lightweightTag(t, repo, writeBlob(t, repo))
			},
		},
		"tag pointing at tag pointing at tree": {
			stateCreator: createTestStateWithTagPolicy,
			createTag: func(t *testing.T, repo *gitinterface.Repository) githash.Hash {
				innerTagID := common.CreateTestUnsignedTag(t, repo, "inner", writeTree(t, repo))
				return common.CreateTestUnsignedTag(t, repo, "v1", innerTagID)
			},
		},
		"lightweight tag pointing at tree under threshold policy": {
			stateCreator: createTestStateWithThresholdTagPolicy,
			createTag: func(t *testing.T, repo *gitinterface.Repository) githash.Hash {
				return lightweightTag(t, repo, writeTree(t, repo))
			},
			wantErr: ErrVerificationFailed,
		},
		"authorized tag pointing at tree under threshold policy": {
			stateCreator: createTestStateWithThresholdTagPolicy,
			createTag: func(t *testing.T, repo *gitinterface.Repository) githash.Hash {
				return common.CreateTestUnsignedTag(t, repo, "v1", writeTree(t, repo))
			},
			authorize: true,
		},
		"authorized tag pointing at blob under threshold policy": {
			stateCreator: createTestStateWithThresholdTagPolicy,
			createTag: func(t *testing.T, repo *gitinterface.Repository) githash.Hash {
				return common.CreateTestUnsignedTag(t, repo, "v1", writeBlob(t, repo))
			},
			authorize: true,
		},
		"authorized lightweight tag pointing at tree under threshold policy": {
			stateCreator: createTestStateWithThresholdTagPolicy,
			createTag: func(t *testing.T, repo *gitinterface.Repository) githash.Hash {
				return lightweightTag(t, repo, writeTree(t, repo))
			},
			authorize: true,
		},
		"tag pointing at empty tree": {
			stateCreator: createTestStateWithTagPolicy,
			createTag: func(t *testing.T, repo *gitinterface.Repository) githash.Hash {
				return mktag(t, repo, "v1", emptyTree(t, repo), "tree")
			},
		},
		"lightweight tag pointing at empty tree": {
			stateCreator: createTestStateWithTagPolicy,
			createTag: func(t *testing.T, repo *gitinterface.Repository) githash.Hash {
				return lightweightTag(t, repo, emptyTree(t, repo))
			},
		},
		"tag pointing at tag pointing at empty tree": {
			stateCreator: createTestStateWithTagPolicy,
			createTag: func(t *testing.T, repo *gitinterface.Repository) githash.Hash {
				innerTagID := mktag(t, repo, "inner", emptyTree(t, repo), "tree")
				return mktag(t, repo, "v1", innerTagID, "tag")
			},
		},
		"tag pointing at empty tree under threshold policy": {
			stateCreator: createTestStateWithThresholdTagPolicy,
			createTag: func(t *testing.T, repo *gitinterface.Repository) githash.Hash {
				return mktag(t, repo, "v1", emptyTree(t, repo), "tree")
			},
			wantErr: ErrVerificationFailed,
		},
		"authorized tag pointing at empty tree under threshold policy": {
			stateCreator: createTestStateWithThresholdTagPolicy,
			createTag: func(t *testing.T, repo *gitinterface.Repository) githash.Hash {
				return mktag(t, repo, "v1", emptyTree(t, repo), "tree")
			},
			authorize: true,
		},
		"authorized tag pointing at tag pointing at empty tree under threshold policy": {
			stateCreator: createTestStateWithThresholdTagPolicy,
			createTag: func(t *testing.T, repo *gitinterface.Repository) githash.Hash {
				innerTagID := mktag(t, repo, "inner", emptyTree(t, repo), "tree")
				return mktag(t, repo, "v1", innerTagID, "tag")
			},
			authorize: true,
		},
		"authorized tag pointing at tag pointing at tree under threshold policy": {
			stateCreator: createTestStateWithThresholdTagPolicy,
			createTag: func(t *testing.T, repo *gitinterface.Repository) githash.Hash {
				innerTagID := common.CreateTestUnsignedTag(t, repo, "inner", writeTree(t, repo))
				return common.CreateTestUnsignedTag(t, repo, "v1", innerTagID)
			},
			authorize: true,
		},
	}

	backends := map[string]func(*gitinterface.Repository) gitstore.Storer{
		"git":    func(repo *gitinterface.Repository) gitstore.Storer { return repo },
		"go-git": func(repo *gitinterface.Repository) gitstore.Storer { return gogitstore.New(repo, true) },
	}

	for _, objectFormat := range []gitinterface.ObjectFormat{gitinterface.ObjectFormatSHA1, gitinterface.ObjectFormatSHA256} {
		for backendName, newStorer := range backends {
			for name, test := range tests {
				t.Run(fmt.Sprintf("%s/%s/%s", objectFormat, backendName, name), func(t *testing.T) {
					repo, policy := createTestRepository(t, test.stateCreator, gitinterface.WithObjectFormat(objectFormat))

					tagRefName := gitinterface.TagReferenceName("v1")
					tagID := test.createTag(t, repo)

					var currentAttestations *attestations.Attestations
					if test.authorize {
						targetID, err := repo.GetTagTarget(tagID)
						require.NoError(t, err)
						currentAttestations = addTestTagAuthorization(t, repo, setupSSHKeysForSigning(t, targets1KeyBytes, targets1PubKeyBytes), tagRefName, repo.ZeroHash(), targetID)
					}

					entry := rsl.NewReferenceEntry(tagRefName, tagID)
					entry.ID = common.CreateTestRSLReferenceEntryCommit(t, repo, entry, gpgKeyBytes)

					report, err := verifyTagEntry(testCtx, newStorer(repo), policy, currentAttestations, entry)
					if test.wantErr != nil {
						assert.ErrorIs(t, err, test.wantErr)
						assert.Nil(t, report)
					} else {
						assert.NoError(t, err)
						assert.Equal(t, policy.policyID, report.PolicyID)
						assert.Equal(t, entry.ID, report.EntryID)
					}
				})
			}
		}
	}
}

func TestGetCommits(t *testing.T) {
	repo, _ := createTestRepository(t, createTestStateWithPolicy)

	refName := "refs/heads/main"

	// FIXME: this setup with RSL entries can be formalized using another
	// helper like createTestStateWithPolicy. The RSL could then also
	// incorporate policy changes and so on.
	commitIDs := common.AddNTestCommitsToSpecifiedRef(t, repo, refName, 5, gpgKeyBytes)
	firstEntry := rsl.NewReferenceEntry(refName, commitIDs[0])
	firstEntryID := common.CreateTestRSLReferenceEntryCommit(t, repo, firstEntry, gpgKeyBytes)
	firstEntry.ID = firstEntryID

	secondEntry := rsl.NewReferenceEntry(refName, commitIDs[4])
	secondEntryID := common.CreateTestRSLReferenceEntryCommit(t, repo, secondEntry, gpgKeyBytes)
	secondEntry.ID = secondEntryID

	expectedCommitIDs := []githash.Hash{commitIDs[1], commitIDs[2], commitIDs[3], commitIDs[4]}

	sort.Slice(expectedCommitIDs, func(i, j int) bool {
		return expectedCommitIDs[i].String() < expectedCommitIDs[j].String()
	})

	commitIDs, err := getCommits(repo, secondEntry)
	assert.NoError(t, err)
	assert.Equal(t, expectedCommitIDs, commitIDs)
}

func TestStateVerifyNewState(t *testing.T) {
	t.Parallel()
	t.Run("valid policy transition", func(t *testing.T) {
		t.Parallel()
		currentPolicy := createTestStateWithOnlyRoot(t)
		newPolicy := createTestStateWithOnlyRoot(t)

		err := currentPolicy.VerifyNewState(testCtx, newPolicy)
		assert.NoError(t, err)
	})

	t.Run("invalid policy transition", func(t *testing.T) {
		t.Parallel()
		currentPolicy := createTestStateWithOnlyRoot(t)

		// Create invalid state
		signer := setupSSHKeysForSigning(t, targets1KeyBytes, targets1PubKeyBytes)

		key := tufv01.NewKeyFromSSLibKey(signer.MetadataKey())

		rootMetadata, err := InitializeRootMetadata(key)
		if err != nil {
			t.Fatal(err)
		}

		rootEnv, err := dsse.CreateEnvelope(rootMetadata)
		if err != nil {
			t.Fatal(err)
		}
		rootEnv, err = dsse.SignEnvelope(testCtx, rootEnv, signer)
		if err != nil {
			t.Fatal(err)
		}
		newPolicy := &State{
			Metadata: &StateMetadata{
				RootEnvelope:        rootEnv,
				DelegationEnvelopes: map[string]*sslibdsse.Envelope{},
			},
		}

		err = currentPolicy.VerifyNewState(testCtx, newPolicy)
		assert.ErrorIs(t, err, ErrVerifierConditionsUnmet)
	})

	t.Run("rollback attack", func(t *testing.T) {
		t.Parallel()

		oldPolicy := createTestStateWithOnlyRoot(t)
		newPolicy := createTestStateWithPolicy(t)

		err := oldPolicy.VerifyNewState(testCtx, newPolicy)
		assert.NoError(t, err)

		// The reverse should fail
		err = newPolicy.VerifyNewState(testCtx, oldPolicy)
		assert.ErrorIs(t, err, ErrMetadataRollbackDetected)
	})

	t.Run("verify new state when transitioning from non numbered to numbered metadata", func(t *testing.T) {
		t.Parallel()

		oldPolicy := createTestStateWithOnlyRootUnnumbered(t)
		newPolicy := createTestStateWithPolicy(t)

		err := oldPolicy.VerifyNewState(testCtx, newPolicy)
		assert.NoError(t, err)

		// The reverse should fail
		err = newPolicy.VerifyNewState(testCtx, oldPolicy)
		assert.ErrorIs(t, err, ErrMetadataRollbackDetected)
	})

	t.Run("verify new state when transitioning from non-numbered to numbered metadata with both policy and root", func(t *testing.T) {
		t.Parallel()

		oldPolicy := createTestStateWithPolicyUnnumbered(t)
		newPolicy := createTestStateWithPolicy(t)

		err := oldPolicy.VerifyNewState(testCtx, newPolicy)
		assert.NoError(t, err)

		// The reverse should fail
		err = newPolicy.VerifyNewState(testCtx, oldPolicy)
		assert.ErrorIs(t, err, ErrMetadataRollbackDetected)
	})
}

func getPropagationDirectivesForNetworkRepository(t *testing.T, rootMetadata tuf.RootMetadata) []tuf.PropagationDirective {
	directives := rootMetadata.GetPropagationDirectives()

	// This is a simplified copy from the API
	// PropagateChangesFromUpstreamRepositories

	controllerRepositories := rootMetadata.GetControllerRepositories()
	seenControllerRepositoryLocations := set.NewSet[string]()
	for len(controllerRepositories) != 0 {
		controllerRepository := controllerRepositories[0]
		controllerRepositories = controllerRepositories[1:]

		if seenControllerRepositoryLocations.Has(controllerRepository.GetLocation()) {
			continue
		}

		seenControllerRepositoryLocations.Add(controllerRepository.GetLocation())

		// Calculate base64 encoding of the URL: this is the subdirectory where
		// the contents are sent
		encodedLocation := base64.URLEncoding.EncodeToString([]byte(controllerRepository.GetLocation()))

		// FIXME: this assumes tufv01.PropagationDirective
		directive := tufv01.NewPropagationDirective(
			// directive name
			fmt.Sprintf("%s-%s-%s", tuf.GittufControllerPrefix, controllerRepository.GetName(), encodedLocation),
			// upstream location
			controllerRepository.GetLocation(),
			// upstream ref
			PolicyRef,
			// upstream path
			"metadata",
			// downstream ref
			PolicyRef,
			// downstream path
			fmt.Sprintf("%s/%s-%s", tuf.GittufControllerPrefix, controllerRepository.GetName(), encodedLocation),
		)
		directives = append(directives, directive)

		// FIXME: we're cloning some repositories twice, once to see the
		// manifest to resolve controller graph, another time to actually
		// propagate contents

		// DFS to resolve transitive propagations
		upstreamRepositoryLocation, err := os.MkdirTemp("", "gittuf-controller-resolve")
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(upstreamRepositoryLocation) //nolint:errcheck

		fetchReferences := set.NewSetFromItems(rsl.Ref, PolicyRef)

		upstreamRepository, err := gitinterface.CloneAndFetchRepository(controllerRepository.GetLocation(), upstreamRepositoryLocation, "", fetchReferences.Contents(), true)
		if err != nil {
			t.Fatal(fmt.Errorf("unable to fetch controller repository '%s': %w", controllerRepository.GetLocation(), err))
		}

		// We're not checking the initial root principals here because tests
		// check elsewhere!
		upstreamState, err := LoadCurrentState(t.Context(), upstreamRepository, PolicyRef)
		if err != nil {
			t.Fatal(err)
		}

		upstreamRootMetadata, err := upstreamState.GetRootMetadata(false)
		if err != nil {
			t.Fatal(err)
		}

		upstreamControllerRepositories := upstreamRootMetadata.GetControllerRepositories()
		upstreamControllerRepositories = append(upstreamControllerRepositories, controllerRepositories...)
		controllerRepositories = upstreamControllerRepositories
	}

	return directives
}
