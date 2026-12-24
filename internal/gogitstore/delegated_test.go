// Copyright The gittuf Authors
// SPDX-License-Identifier: Apache-2.0

package gogitstore_test

import (
	"testing"

	"github.com/gittuf/gittuf/internal/gogitstore"
	"github.com/gittuf/gittuf/pkg/gitinterface"
	"github.com/gittuf/gittuf/pkg/gitstore"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDelegatedMethods(t *testing.T) {
	t.Parallel()

	for _, format := range objectFormats {
		t.Run(string(format), func(t *testing.T) {
			t.Parallel()

			t.Run("EmptyTree", func(t *testing.T) {
				t.Parallel()

				binary := gitinterface.CreateTestGitRepository(t, t.TempDir(), false, gitinterface.WithObjectFormat(format))
				trace := gogitstore.NewTrace()
				fast := gogitstore.NewWithTrace(binary, true, trace)

				want, err := binary.EmptyTree()
				require.NoError(t, err)

				got, err := fast.EmptyTree()
				require.NoError(t, err)
				assert.Equal(t, want, got)

				stat := trace.Stat("EmptyTree")
				assert.Equal(t, 1, stat.Calls)
				assert.Equal(t, 1, stat.Delegated)
			})

			t.Run("GetCommitsBetweenRange", func(t *testing.T) {
				t.Parallel()

				binary := gitinterface.CreateTestGitRepository(t, t.TempDir(), false, gitinterface.WithObjectFormat(format))
				trace := gogitstore.NewTrace()
				fast := gogitstore.NewWithTrace(binary, true, trace)

				ids := commitChain(t, binary, "refs/heads/main", 3)

				wantRange, err := binary.GetCommitsBetweenRange(ids[2], ids[0])
				require.NoError(t, err)
				gotRange, err := fast.GetCommitsBetweenRange(ids[2], ids[0])
				require.NoError(t, err)
				assert.Equal(t, wantRange, gotRange)

				wantAll, err := binary.GetCommitsBetweenRange(ids[2], binary.ZeroHash())
				require.NoError(t, err)
				gotAll, err := fast.GetCommitsBetweenRange(ids[2], fast.ZeroHash())
				require.NoError(t, err)
				assert.Equal(t, wantAll, gotAll)

				stat := trace.Stat("GetCommitsBetweenRange")
				assert.Equal(t, 2, stat.Calls)
				assert.Equal(t, 2, stat.Delegated)
			})

			t.Run("GetFilePathsChangedByCommit", func(t *testing.T) {
				t.Parallel()

				binary := gitinterface.CreateTestGitRepository(t, t.TempDir(), false, gitinterface.WithObjectFormat(format))
				trace := gogitstore.NewTrace()
				fast := gogitstore.NewWithTrace(binary, true, trace)

				blobA, err := binary.WriteBlob([]byte("alpha"))
				require.NoError(t, err)
				blobB, err := binary.WriteBlob([]byte("beta"))
				require.NoError(t, err)

				tree1, err := binary.WriteTree([]gitstore.TreeEntry{
					{Path: "a.txt", ID: blobA, Kind: gitstore.KindBlob},
				})
				require.NoError(t, err)
				_, err = binary.Commit(tree1, "refs/heads/main", "initial\n", false)
				require.NoError(t, err)

				tree2, err := binary.WriteTree([]gitstore.TreeEntry{
					{Path: "a.txt", ID: blobA, Kind: gitstore.KindBlob},
					{Path: "dir/b.txt", ID: blobB, Kind: gitstore.KindBlob},
				})
				require.NoError(t, err)
				commit2, err := binary.Commit(tree2, "refs/heads/main", "add b\n", false)
				require.NoError(t, err)

				want, err := binary.GetFilePathsChangedByCommit(commit2)
				require.NoError(t, err)
				got, err := fast.GetFilePathsChangedByCommit(commit2)
				require.NoError(t, err)
				assert.Equal(t, want, got)
				assert.Equal(t, []string{"dir/b.txt"}, got)

				stat := trace.Stat("GetFilePathsChangedByCommit")
				assert.Equal(t, 1, stat.Calls)
				assert.Equal(t, 1, stat.Delegated)
			})

			t.Run("GetMergeTree", func(t *testing.T) {
				t.Parallel()

				binary := gitinterface.CreateTestGitRepository(t, t.TempDir(), false, gitinterface.WithObjectFormat(format))
				trace := gogitstore.NewTrace()
				fast := gogitstore.NewWithTrace(binary, true, trace)

				blobA, err := binary.WriteBlob([]byte("base"))
				require.NoError(t, err)
				blobB, err := binary.WriteBlob([]byte("feature"))
				require.NoError(t, err)
				blobC, err := binary.WriteBlob([]byte("main"))
				require.NoError(t, err)

				baseTree, err := binary.WriteTree([]gitstore.TreeEntry{
					{Path: "base.txt", ID: blobA, Kind: gitstore.KindBlob},
				})
				require.NoError(t, err)
				baseCommit, err := binary.Commit(baseTree, "refs/heads/main", "base\n", false)
				require.NoError(t, err)

				require.NoError(t, binary.SetReference("refs/heads/feature", baseCommit))

				featureTree, err := binary.WriteTree([]gitstore.TreeEntry{
					{Path: "base.txt", ID: blobA, Kind: gitstore.KindBlob},
					{Path: "feature.txt", ID: blobB, Kind: gitstore.KindBlob},
				})
				require.NoError(t, err)
				featureCommit, err := binary.Commit(featureTree, "refs/heads/feature", "feature\n", false)
				require.NoError(t, err)

				mainTree, err := binary.WriteTree([]gitstore.TreeEntry{
					{Path: "base.txt", ID: blobA, Kind: gitstore.KindBlob},
					{Path: "main.txt", ID: blobC, Kind: gitstore.KindBlob},
				})
				require.NoError(t, err)
				mainCommit, err := binary.Commit(mainTree, "refs/heads/main", "main\n", false)
				require.NoError(t, err)

				wantMerge, err := binary.GetMergeTree(mainCommit, featureCommit)
				require.NoError(t, err)
				gotMerge, err := fast.GetMergeTree(mainCommit, featureCommit)
				require.NoError(t, err)
				assert.Equal(t, wantMerge, gotMerge)

				wantFastForward, err := binary.GetMergeTree(binary.ZeroHash(), featureCommit)
				require.NoError(t, err)
				gotFastForward, err := fast.GetMergeTree(fast.ZeroHash(), featureCommit)
				require.NoError(t, err)
				assert.Equal(t, wantFastForward, gotFastForward)

				stat := trace.Stat("GetMergeTree")
				assert.Equal(t, 2, stat.Calls)
				assert.Equal(t, 2, stat.Delegated)
			})

			t.Run("KnowsCommit", func(t *testing.T) {
				t.Parallel()

				binary := gitinterface.CreateTestGitRepository(t, t.TempDir(), false, gitinterface.WithObjectFormat(format))
				trace := gogitstore.NewTrace()
				fast := gogitstore.NewWithTrace(binary, true, trace)

				ids := commitChain(t, binary, "refs/heads/main", 2)

				isAncestor, err := fast.KnowsCommit(ids[1], ids[0])
				require.NoError(t, err)
				assert.True(t, isAncestor)

				notAncestor, err := fast.KnowsCommit(ids[0], ids[1])
				require.NoError(t, err)
				assert.False(t, notAncestor)

				stat := trace.Stat("KnowsCommit")
				assert.Equal(t, 2, stat.Calls)
				assert.Equal(t, 2, stat.Delegated)
			})
		})
	}
}
