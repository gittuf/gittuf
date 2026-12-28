// Copyright The gittuf Authors
// SPDX-License-Identifier: Apache-2.0

package gogitstore_test

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/gittuf/gittuf/internal/gogitstore"
	artifacts "github.com/gittuf/gittuf/internal/testartifacts"
	"github.com/gittuf/gittuf/pkg/githash"
	"github.com/gittuf/gittuf/pkg/gitinterface"
	"github.com/gittuf/gittuf/pkg/gitstore"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFetchInvalidatesCachedHandle(t *testing.T) {
	t.Parallel()
	for _, format := range objectFormats {
		t.Run(string(format), func(t *testing.T) {
			t.Parallel()
			for name, fetch := range map[string]func(*gogitstore.Storer, githash.Hash) error{
				"Fetch": func(s *gogitstore.Storer, _ githash.Hash) error {
					return s.Fetch("origin", []string{"refs/gittuf/remote-only"}, true)
				},
				"FetchRefSpec": func(s *gogitstore.Storer, _ githash.Hash) error {
					return s.FetchRefSpec("origin", []string{"refs/gittuf/remote-only:refs/gittuf/remote-only"})
				},
				"FetchObject": func(s *gogitstore.Storer, id githash.Hash) error { return s.FetchObject("origin", id) },
			} {
				t.Run(name, func(t *testing.T) {
					t.Parallel()
					remoteDir := t.TempDir()
					remote := gitinterface.CreateTestGitRepository(t, remoteDir, true, gitinterface.WithObjectFormat(format))
					tree, err := remote.EmptyTree()
					require.NoError(t, err)
					remoteID, err := remote.Commit(tree, "refs/gittuf/remote-only", "remote", false)
					require.NoError(t, err)
					local, fast := newBackends(t, format)
					// Keep fetched objects packed to exercise the cached pack index.
					git(t, local, "", "config", "fetch.unpackLimit", "1")
					localID := commitChain(t, local, "refs/heads/local", 2)[1]
					_, err = fast.GetCommitInfo(localID)
					require.NoError(t, err)
					require.NoError(t, fast.AddRemote("origin", remoteDir))
					require.NoError(t, fetch(fast, remoteID))
					packs, err := filepath.Glob(filepath.Join(local.GetGitDir(), "objects", "pack", "*.pack"))
					require.NoError(t, err)
					require.NotEmpty(t, packs)
					info, err := fast.GetCommitInfo(remoteID)
					require.NoError(t, err)
					assert.Equal(t, "remote", info.Message)
				})
			}
		})
	}
}

func TestWriteThenReadThroughWrapper(t *testing.T) {
	t.Parallel()

	local := gitinterface.CreateTestGitRepository(t, t.TempDir(), false)
	fast := gogitstore.New(local, true)

	existing := commitChain(t, local, "refs/heads/main", 1)
	_, err := fast.GetCommitInfo(existing[0])
	require.NoError(t, err)

	blobID, err := fast.WriteBlob([]byte("written after the handle was opened"))
	require.Nil(t, err)

	contents, err := fast.ReadBlob(blobID)
	require.Nil(t, err)
	assert.Equal(t, []byte("written after the handle was opened"), contents)
}

func openWarmedStore(t *testing.T, format gitinterface.ObjectFormat) (*gitinterface.Repository, *gogitstore.Storer, githash.Hash) {
	t.Helper()

	binary, fast := newBackends(t, format)
	initialID := commitChain(t, binary, "refs/heads/main", 1)[0]

	// Warm the cached go-git handle before mutating so reads would observe stale
	// state if invalidate() were skipped.
	_, err := fast.GetCommitInfo(initialID)
	require.NoError(t, err)
	_, err = fast.GetReference("refs/heads/main")
	require.NoError(t, err)

	return binary, fast, initialID
}

func TestMutationsInvalidateCachedHandle(t *testing.T) {
	t.Parallel()

	for _, format := range objectFormats {
		t.Run(string(format), func(t *testing.T) {
			t.Parallel()

			t.Run("WriteTree", func(t *testing.T) {
				t.Parallel()

				_, fast, _ := openWarmedStore(t, format)

				blobID, err := fast.WriteBlob([]byte("tree entry"))
				require.NoError(t, err)

				treeID, err := fast.WriteTree([]gitstore.TreeEntry{
					{Path: "dir/file.txt", ID: blobID, Kind: gitstore.KindBlob},
				})
				require.NoError(t, err)

				files, err := fast.GetAllFilesInTree(treeID)
				require.NoError(t, err)
				assert.Equal(t, map[string]githash.Hash{"dir/file.txt": blobID}, files)
			})

			t.Run("Commit", func(t *testing.T) {
				t.Parallel()

				_, fast, _ := openWarmedStore(t, format)

				treeID, err := fast.EmptyTree()
				require.NoError(t, err)

				commitID, err := fast.Commit(treeID, "refs/heads/other", "after handle open\n", false)
				require.NoError(t, err)

				gotTip, err := fast.GetReference("refs/heads/other")
				require.NoError(t, err)
				assert.Equal(t, commitID, gotTip)

				info, err := fast.GetCommitInfo(commitID)
				require.NoError(t, err)
				assert.Equal(t, "after handle open", info.Message)
			})

			t.Run("CommitUsingSpecificKey", func(t *testing.T) {
				t.Parallel()

				_, fast, _ := openWarmedStore(t, format)

				treeID, err := fast.EmptyTree()
				require.NoError(t, err)

				commitID, err := fast.CommitUsingSpecificKey(treeID, "refs/heads/signed", "signed after open\n", artifacts.SSHED25519Private)
				require.NoError(t, err)

				gotTip, err := fast.GetReference("refs/heads/signed")
				require.NoError(t, err)
				assert.Equal(t, commitID, gotTip)

				payload, sig, err := fast.GetObjectSignature(commitID)
				require.NoError(t, err)
				assert.NotEmpty(t, payload)
				assert.NotEmpty(t, sig)
			})

			t.Run("TagUsingSpecificKey", func(t *testing.T) {
				t.Parallel()

				_, fast, initialID := openWarmedStore(t, format)

				tagID, err := fast.TagUsingSpecificKey(initialID, "v1.0.0", "release tag\n", artifacts.SSHED25519Private)
				require.NoError(t, err)

				gotRef, err := fast.GetReference("refs/tags/v1.0.0")
				require.NoError(t, err)
				assert.Equal(t, tagID, gotRef)

				target, err := fast.GetTagTarget(tagID)
				require.NoError(t, err)
				assert.Equal(t, initialID, target)

				payload, sig, err := fast.GetObjectSignature(tagID)
				require.NoError(t, err)
				assert.NotEmpty(t, payload)
				assert.NotEmpty(t, sig)
			})

			t.Run("SetReference", func(t *testing.T) {
				t.Parallel()

				binary, fast, initialID := openWarmedStore(t, format)
				secondID := commitChain(t, binary, "refs/heads/other", 2)[1]

				require.NoError(t, fast.SetReference("refs/heads/main", secondID))

				gotTip, err := fast.GetReference("refs/heads/main")
				require.NoError(t, err)
				assert.Equal(t, secondID, gotTip)
				assert.NotEqual(t, initialID, gotTip)
			})

			t.Run("DeleteReference", func(t *testing.T) {
				t.Parallel()

				_, fast, _ := openWarmedStore(t, format)

				require.NoError(t, fast.DeleteReference("refs/heads/main"))

				_, err := fast.GetReference("refs/heads/main")
				assert.ErrorIs(t, err, gitstore.ErrReferenceNotFound)
			})

			t.Run("ResetDueToError", func(t *testing.T) {
				t.Parallel()

				binary, fast, initialID := openWarmedStore(t, format)
				secondID := commitChain(t, binary, "refs/heads/main", 1)[0]

				gotBefore, err := fast.GetReference("refs/heads/main")
				require.NoError(t, err)
				require.Equal(t, secondID, gotBefore)

				cause := errors.New("simulated failure")
				err = fast.ResetDueToError(cause, "refs/heads/main", initialID)
				assert.ErrorIs(t, err, cause)

				gotAfter, err := fast.GetReference("refs/heads/main")
				require.NoError(t, err)
				assert.Equal(t, initialID, gotAfter)
			})

			t.Run("CreateSubtreeFromUpstreamRepository", func(t *testing.T) {
				t.Parallel()

				_, fast, _ := openWarmedStore(t, format)

				upstream := gitinterface.CreateTestGitRepository(t, t.TempDir(), false, gitinterface.WithObjectFormat(format))
				upBlobID, err := upstream.WriteBlob([]byte("upstream file"))
				require.NoError(t, err)
				upTreeID, err := upstream.WriteTree([]gitstore.TreeEntry{
					{Path: "sub.txt", ID: upBlobID, Kind: gitstore.KindBlob},
				})
				require.NoError(t, err)
				upCommitID, err := upstream.Commit(upTreeID, "refs/heads/main", "upstream\n", false)
				require.NoError(t, err)

				subtreeCommitID, err := fast.CreateSubtreeFromUpstreamRepository(upstream, upCommitID, "", "refs/heads/main", "vendor/pkg")
				require.NoError(t, err)

				info, err := fast.GetCommitInfo(subtreeCommitID)
				require.NoError(t, err)

				gotBlobID, err := fast.GetPathIDInTree(info.TreeID, "vendor/pkg/sub.txt")
				require.NoError(t, err)
				assert.Equal(t, upBlobID, gotBlobID)
			})

			t.Run("Push", func(t *testing.T) {
				t.Parallel()

				remoteDir := t.TempDir()
				remote := gitinterface.CreateTestGitRepository(t, remoteDir, true, gitinterface.WithObjectFormat(format))
				remoteFast := gogitstore.New(remote, true)

				binary := gitinterface.CreateTestGitRepository(t, t.TempDir(), false, gitinterface.WithObjectFormat(format))
				trace := gogitstore.NewTrace()
				fast := gogitstore.NewWithTrace(binary, true, trace)

				localTip := commitChain(t, binary, "refs/heads/main", 1)[0]
				_, err := fast.GetReference("refs/heads/main")
				require.NoError(t, err)

				require.NoError(t, fast.AddRemote("origin", remoteDir))
				require.NoError(t, fast.Push("origin", []string{"refs/heads/main"}))

				remoteTip, err := remoteFast.GetReference("refs/heads/main")
				require.NoError(t, err)
				assert.Equal(t, localTip, remoteTip)

				stat := trace.Stat("Push")
				assert.Equal(t, 1, stat.Calls)
				assert.Equal(t, 1, stat.Delegated)
			})
		})
	}
}
