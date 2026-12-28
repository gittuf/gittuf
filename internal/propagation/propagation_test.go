// Copyright The gittuf Authors
// SPDX-License-Identifier: Apache-2.0

package propagation

import (
	"testing"

	"github.com/gittuf/gittuf/internal/tuf"
	tufv01 "github.com/gittuf/gittuf/internal/tuf/v01"
	"github.com/gittuf/gittuf/pkg/githash"
	"github.com/gittuf/gittuf/pkg/gitinterface"
	"github.com/gittuf/gittuf/pkg/rsl"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPropagateChangesFromUpstreamRepository(t *testing.T) {
	// Create upstreamRepo
	upstreamRepoLocation := t.TempDir()
	upstreamRepo := gitinterface.CreateTestGitRepository(t, upstreamRepoLocation, true)

	downstreamRepoLocation := t.TempDir()
	downstreamRepo := gitinterface.CreateTestGitRepository(t, downstreamRepoLocation, true)

	propagationDetails := &tufv01.PropagationDirective{
		UpstreamReference:   "refs/heads/main",
		UpstreamRepository:  upstreamRepoLocation,
		DownstreamReference: "refs/heads/main",
		DownstreamPath:      "upstream",
	}

	err := PropagateChangesFromUpstreamRepository(downstreamRepo, upstreamRepo, []tuf.PropagationDirective{propagationDetails}, false)
	assert.Nil(t, err) // propagation has nothing to do because no RSL exists in upstream

	// Add things to upstreamRepo
	blobAID, err := upstreamRepo.WriteBlob([]byte("a"))
	if err != nil {
		t.Fatal(err)
	}

	blobBID, err := upstreamRepo.WriteBlob([]byte("b"))
	if err != nil {
		t.Fatal(err)
	}

	upstreamTreeBuilder := gitinterface.NewTreeBuilder(upstreamRepo)
	upstreamRootTreeID, err := upstreamTreeBuilder.WriteTreeFromEntries([]gitinterface.TreeEntry{
		gitinterface.NewEntryBlob("a", blobAID),
		gitinterface.NewEntryBlob("b", blobBID),
	})
	if err != nil {
		t.Fatal(err)
	}
	upstreamCommitID, err := upstreamRepo.Commit(upstreamRootTreeID, "refs/heads/main", "Initial commit\n", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := rsl.NewReferenceEntry("refs/heads/main", upstreamCommitID).Commit(upstreamRepo, false); err != nil {
		t.Fatal(err)
	}
	upstreamEntry, err := rsl.GetLatestEntry(upstreamRepo)
	if err != nil {
		t.Fatal(err)
	}

	err = PropagateChangesFromUpstreamRepository(downstreamRepo, upstreamRepo, []tuf.PropagationDirective{propagationDetails}, false)
	// TODO: should propagation result in a new local ref?
	assert.ErrorIs(t, err, gitinterface.ErrReferenceNotFound)

	// Add things to downstreamRepo
	blobAID, err = downstreamRepo.WriteBlob([]byte("a"))
	if err != nil {
		t.Fatal(err)
	}

	blobBID, err = downstreamRepo.WriteBlob([]byte("b"))
	if err != nil {
		t.Fatal(err)
	}

	downstreamTreeBuilder := gitinterface.NewTreeBuilder(downstreamRepo)
	downstreamRootTreeID, err := downstreamTreeBuilder.WriteTreeFromEntries([]gitinterface.TreeEntry{
		gitinterface.NewEntryBlob("a", blobAID),
		gitinterface.NewEntryBlob("foo/b", blobBID),
	})
	if err != nil {
		t.Fatal(err)
	}
	downstreamCommitID, err := downstreamRepo.Commit(downstreamRootTreeID, "refs/heads/main", "Initial commit\n", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := rsl.NewReferenceEntry("refs/heads/main", downstreamCommitID).Commit(downstreamRepo, false); err != nil {
		t.Fatal(err)
	}

	err = PropagateChangesFromUpstreamRepository(downstreamRepo, upstreamRepo, []tuf.PropagationDirective{propagationDetails}, false)
	assert.Nil(t, err)

	latestEntry, err := rsl.GetLatestEntry(downstreamRepo)
	if err != nil {
		t.Fatal(err)
	}
	propagationEntry, isPropagationEntry := latestEntry.(*rsl.PropagationEntry)
	if !isPropagationEntry {
		t.Fatal("unexpected entry type in downstream repo")
	}
	assert.Equal(t, upstreamRepoLocation, propagationEntry.UpstreamRepository)
	assert.Equal(t, upstreamEntry.GetID(), propagationEntry.UpstreamEntryID)

	downstreamRootCommitInfo, err := downstreamRepo.GetCommitInfo(propagationEntry.TargetID)
	if err != nil {
		t.Fatal(err)
	}
	downstreamRootTreeID = downstreamRootCommitInfo.TreeID
	pathTreeID, err := downstreamRepo.GetPathIDInTree(downstreamRootTreeID, "upstream")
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
	err = PropagateChangesFromUpstreamRepository(downstreamRepo, upstreamRepo, []tuf.PropagationDirective{propagationDetails}, false)
	assert.Nil(t, err)

	latestEntry, err = rsl.GetLatestEntry(downstreamRepo)
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, propagationEntry.GetID(), latestEntry.GetID())
}

func TestPropagateChangesCreateSubtreeError(t *testing.T) {
	// Upstream repo with a commit and RSL entry for "refs/heads/main".
	upstreamRepoLocation := t.TempDir()
	upstreamRepo := gitinterface.CreateTestGitRepository(t, upstreamRepoLocation, true)

	blobID, err := upstreamRepo.WriteBlob([]byte("content"))
	if err != nil {
		t.Fatal(err)
	}

	upstreamTreeBuilder := gitinterface.NewTreeBuilder(upstreamRepo)
	upstreamTreeID, err := upstreamTreeBuilder.WriteTreeFromEntries([]gitinterface.TreeEntry{
		gitinterface.NewEntryBlob("file.txt", blobID),
	})
	if err != nil {
		t.Fatal(err)
	}

	upstreamCommitID, err := upstreamRepo.Commit(upstreamTreeID, "refs/heads/main", "Upstream commit\n", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := rsl.NewReferenceEntry("refs/heads/main", upstreamCommitID).Commit(upstreamRepo, false); err != nil {
		t.Fatal(err)
	}

	downstreamRepoLocation := t.TempDir()
	downstreamRepo := gitinterface.CreateTestGitRepository(t, downstreamRepoLocation, true)

	downstreamTreeBuilder := gitinterface.NewTreeBuilder(downstreamRepo)
	downstreamTreeID, err := downstreamTreeBuilder.WriteTreeFromEntries(nil)
	if err != nil {
		t.Fatal(err)
	}

	downstreamCommitID, err := downstreamRepo.Commit(downstreamTreeID, "refs/heads/main", "Downstream commit\n", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := rsl.NewReferenceEntry("refs/heads/main", downstreamCommitID).Commit(downstreamRepo, false); err != nil {
		t.Fatal(err)
	}

	directive := &tufv01.PropagationDirective{
		UpstreamReference:   "refs/heads/main",
		UpstreamRepository:  upstreamRepoLocation,
		DownstreamReference: "refs/heads/main",
		DownstreamPath:      "", // empty path triggers ErrCannotCreateSubtreeIntoRootTree
	}

	err = PropagateChangesFromUpstreamRepository(downstreamRepo, upstreamRepo, []tuf.PropagationDirective{directive}, false)
	assert.ErrorIs(t, err, gitinterface.ErrCannotCreateSubtreeIntoRootTree)
}

func TestPropagateChangesUpstreamPathMissing(t *testing.T) {
	upstreamRepoLocation := t.TempDir()
	upstreamRepo := gitinterface.CreateTestGitRepository(t, upstreamRepoLocation, true)

	blobID, err := upstreamRepo.WriteBlob([]byte("content"))
	if err != nil {
		t.Fatal(err)
	}

	upstreamTreeBuilder := gitinterface.NewTreeBuilder(upstreamRepo)
	upstreamTreeID, err := upstreamTreeBuilder.WriteTreeFromEntries([]gitinterface.TreeEntry{
		gitinterface.NewEntryBlob("file.txt", blobID),
	})
	if err != nil {
		t.Fatal(err)
	}

	upstreamCommitID, err := upstreamRepo.Commit(upstreamTreeID, "refs/heads/main", "Upstream commit\n", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := rsl.NewReferenceEntry("refs/heads/main", upstreamCommitID).Commit(upstreamRepo, false); err != nil {
		t.Fatal(err)
	}

	downstreamRepoLocation := t.TempDir()
	downstreamRepo := gitinterface.CreateTestGitRepository(t, downstreamRepoLocation, true)

	downstreamTreeBuilder := gitinterface.NewTreeBuilder(downstreamRepo)
	downstreamTreeID, err := downstreamTreeBuilder.WriteTreeFromEntries(nil)
	if err != nil {
		t.Fatal(err)
	}

	downstreamCommitID, err := downstreamRepo.Commit(downstreamTreeID, "refs/heads/main", "Downstream commit\n", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := rsl.NewReferenceEntry("refs/heads/main", downstreamCommitID).Commit(downstreamRepo, false); err != nil {
		t.Fatal(err)
	}

	directive := &tufv01.PropagationDirective{
		UpstreamReference:   "refs/heads/main",
		UpstreamRepository:  upstreamRepoLocation,
		UpstreamPath:        "nonexistent-dir",
		DownstreamReference: "refs/heads/main",
		DownstreamPath:      "upstream",
	}

	err = PropagateChangesFromUpstreamRepository(downstreamRepo, upstreamRepo, []tuf.PropagationDirective{directive}, false)
	assert.ErrorIs(t, err, gitinterface.ErrTreeDoesNotHavePath)
}

func TestPropagateChangesFromUpstreamRepositorySubdirectory(t *testing.T) {
	for _, upstreamPath := range []string{"metadata", "metadata/"} {
		t.Run(upstreamPath, func(t *testing.T) {
			upstreamRepo := gitinterface.CreateTestGitRepository(t, t.TempDir(), true)
			downstreamRepo := gitinterface.CreateTestGitRepository(t, t.TempDir(), true)
			upstreamTreeBuilder := gitinterface.NewTreeBuilder(upstreamRepo)
			commitUpstream := func(t *testing.T, content, other string) githash.Hash {
				t.Helper()
				blobID, err := upstreamRepo.WriteBlob([]byte(content))
				require.Nil(t, err)
				otherBlobID, err := upstreamRepo.WriteBlob([]byte(other))
				require.Nil(t, err)
				treeID, err := upstreamTreeBuilder.WriteTreeFromEntries([]gitinterface.TreeEntry{
					gitinterface.NewEntryBlob("metadata/root.json", blobID),
					gitinterface.NewEntryBlob("README.md", otherBlobID),
				})
				require.Nil(t, err)
				commitID, err := upstreamRepo.Commit(treeID, "refs/heads/main", "Update upstream\n", false)
				require.Nil(t, err)
				require.Nil(t, rsl.NewReferenceEntry("refs/heads/main", commitID).Commit(upstreamRepo, false))
				return blobID
			}

			blobID := commitUpstream(t, "a", "a")
			treeID, err := gitinterface.NewTreeBuilder(downstreamRepo).WriteTreeFromEntries(nil)
			require.Nil(t, err)
			_, err = downstreamRepo.Commit(treeID, "refs/heads/main", "Initial commit\n", false)
			require.Nil(t, err)
			directive := tufv01.NewPropagationDirective("test", "upstream", "refs/heads/main", upstreamPath, "refs/heads/main", "imported")
			details := []tuf.PropagationDirective{directive}
			require.Nil(t, PropagateChangesFromUpstreamRepository(downstreamRepo, upstreamRepo, details, false))
			firstCommitID, err := downstreamRepo.GetReference("refs/heads/main")
			require.Nil(t, err)
			firstEntry, err := rsl.GetLatestEntry(downstreamRepo)
			require.Nil(t, err)

			for _, test := range []struct {
				name       string
				content    string
				other      string
				wantChange bool
			}{
				{name: "unchanged upstream"},
				{name: "change outside subtree", content: "a", other: "b"},
				{name: "change inside subtree", content: "b", other: "b", wantChange: true},
			} {
				t.Run(test.name, func(t *testing.T) {
					if test.content != "" {
						blobID = commitUpstream(t, test.content, test.other)
					}
					require.Nil(t, PropagateChangesFromUpstreamRepository(downstreamRepo, upstreamRepo, details, false))
					commitID, err := downstreamRepo.GetReference("refs/heads/main")
					require.Nil(t, err)
					entry, err := rsl.GetLatestEntry(downstreamRepo)
					require.Nil(t, err)
					assert.Equal(t, test.wantChange, !firstCommitID.Equal(commitID), "downstream branch changed")
					assert.Equal(t, test.wantChange, !firstEntry.GetID().Equal(entry.GetID()), "downstream RSL changed")
					commitInfo, err := downstreamRepo.GetCommitInfo(commitID)
					require.Nil(t, err)
					importedBlobID, err := downstreamRepo.GetPathIDInTree(commitInfo.TreeID, "imported/root.json")
					require.Nil(t, err)
					assert.Equal(t, blobID, importedBlobID)
				})
			}
		})
	}
}
