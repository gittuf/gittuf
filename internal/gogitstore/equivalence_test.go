// Copyright The gittuf Authors
// SPDX-License-Identifier: Apache-2.0

package gogitstore_test

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gittuf/gittuf/internal/common"
	"github.com/gittuf/gittuf/internal/gogitstore"
	artifacts "github.com/gittuf/gittuf/internal/testartifacts"
	"github.com/gittuf/gittuf/pkg/githash"
	"github.com/gittuf/gittuf/pkg/gitinterface"
	"github.com/gittuf/gittuf/pkg/gitstore"
	"github.com/go-git/go-git/v6/plumbing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// git runs a command for fixtures gitinterface has no API for, such as a tree
// holding a submodule gitlink.
func git(t *testing.T, repo *gitinterface.Repository, stdin string, args ...string) string {
	t.Helper()

	cmd := exec.Command("git", append([]string{"--git-dir", repo.GetGitDir()}, args...)...) //nolint:gosec
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.Output()
	require.NoError(t, err, "git %s", strings.Join(args, " "))

	return strings.TrimSpace(string(out))
}

func TestGetEntriesInTree(t *testing.T) {
	t.Parallel()

	for _, objectFormat := range objectFormats {
		t.Run(string(objectFormat), func(t *testing.T) {
			t.Parallel()

			binary, fast := newBackends(t, objectFormat)

			blobID, err := binary.WriteBlob([]byte("contents"))
			require.NoError(t, err)
			treeID, err := binary.WriteTree([]gitstore.TreeEntry{
				{Path: "root.json", ID: blobID, Kind: gitstore.KindBlob},
				{Path: "nested/targets.json", ID: blobID, Kind: gitstore.KindBlob},
			})
			require.NoError(t, err)

			t.Run("blobs and subtrees", func(t *testing.T) {
				want, err := binary.GetEntriesInTree(treeID)
				require.NoError(t, err)

				got, err := fast.GetEntriesInTree(treeID)
				require.NoError(t, err)
				assert.Equal(t, want, got)

				kinds := map[string]gitstore.EntryKind{}
				for _, entry := range got {
					kinds[entry.Path] = entry.Kind
				}
				assert.Equal(t, gitstore.KindBlob, kinds["root.json"])
				assert.Equal(t, gitstore.KindSubtree, kinds["nested"])
			})

			t.Run("empty tree yields nil, not an empty slice", func(t *testing.T) {
				emptyTree, err := binary.EmptyTree()
				require.NoError(t, err)

				want, err := binary.GetEntriesInTree(emptyTree)
				require.NoError(t, err)
				require.Nil(t, want)

				got, err := fast.GetEntriesInTree(emptyTree)
				require.NoError(t, err)
				assert.Nil(t, got)
			})

			t.Run("the other format's empty tree ID is rejected by both backends", func(t *testing.T) {
				foreignEmptyTree := otherFormatEmptyTreeID(t, objectFormat)

				_, wantErr := binary.GetEntriesInTree(foreignEmptyTree)
				require.Error(t, wantErr, "the git binary rejects a cross-format ID")

				_, gotErr := fast.GetEntriesInTree(foreignEmptyTree)
				assert.Error(t, gotErr, "the empty tree special case must not accept the other format's ID")
			})

			t.Run("submodule gitlink is reported as a blob", func(t *testing.T) {
				commitID, err := binary.Commit(treeID, "refs/heads/sub", "sub\n", false)
				require.NoError(t, err)

				gitlinkTree := git(t, binary,
					fmt.Sprintf("160000 commit %s\tsubmodule\n", commitID.String()),
					"mktree")
				gitlinkTreeID, err := githash.NewHash(gitlinkTree)
				require.NoError(t, err)

				want, err := binary.GetEntriesInTree(gitlinkTreeID)
				require.NoError(t, err)
				require.Len(t, want, 1)
				require.Equal(t, gitstore.KindBlob, want[0].Kind)

				got, err := fast.GetEntriesInTree(gitlinkTreeID)
				require.NoError(t, err)
				assert.Equal(t, want, got)
			})
		})
	}
}

func TestGetAllFilesInTree(t *testing.T) {
	t.Parallel()

	for _, objectFormat := range objectFormats {
		t.Run(string(objectFormat), func(t *testing.T) {
			t.Parallel()

			binary, fast := newBackends(t, objectFormat)

			blobID, err := binary.WriteBlob([]byte("contents"))
			require.NoError(t, err)
			treeID, err := binary.WriteTree([]gitstore.TreeEntry{
				{Path: "root.json", ID: blobID, Kind: gitstore.KindBlob},
				{Path: "a/b/c/deep.json", ID: blobID, Kind: gitstore.KindBlob},
			})
			require.NoError(t, err)

			t.Run("flattens nested trees", func(t *testing.T) {
				want, err := binary.GetAllFilesInTree(treeID)
				require.NoError(t, err)

				got, err := fast.GetAllFilesInTree(treeID)
				require.NoError(t, err)
				assert.Equal(t, want, got)
				assert.Contains(t, got, "a/b/c/deep.json")
			})

			t.Run("empty tree yields nil, not an empty map", func(t *testing.T) {
				emptyTree, err := binary.EmptyTree()
				require.NoError(t, err)

				want, err := binary.GetAllFilesInTree(emptyTree)
				require.NoError(t, err)
				require.Nil(t, want)

				got, err := fast.GetAllFilesInTree(emptyTree)
				require.NoError(t, err)
				assert.Nil(t, got)
			})

			t.Run("submodule gitlink is included as a leaf", func(t *testing.T) {
				commitID, err := binary.Commit(treeID, "refs/heads/sub2", "sub\n", false)
				require.NoError(t, err)

				gitlinkTree := git(t, binary,
					fmt.Sprintf("160000 commit %s\tsubmodule\n", commitID.String()),
					"mktree")
				gitlinkTreeID, err := githash.NewHash(gitlinkTree)
				require.NoError(t, err)

				want, err := binary.GetAllFilesInTree(gitlinkTreeID)
				require.NoError(t, err)
				require.Contains(t, want, "submodule")

				got, err := fast.GetAllFilesInTree(gitlinkTreeID)
				require.NoError(t, err)
				assert.Equal(t, want, got)
			})
		})
	}
}

func TestGetPathIDInTree(t *testing.T) {
	t.Parallel()

	for _, objectFormat := range objectFormats {
		t.Run(string(objectFormat), func(t *testing.T) {
			t.Parallel()

			binary, fast := newBackends(t, objectFormat)

			blobID, err := binary.WriteBlob([]byte("contents"))
			require.NoError(t, err)
			treeID, err := binary.WriteTree([]gitstore.TreeEntry{
				{Path: "root.json", ID: blobID, Kind: gitstore.KindBlob},
				{Path: "a/b/deep.json", ID: blobID, Kind: gitstore.KindBlob},
			})
			require.NoError(t, err)

			for _, treePath := range []string{"root.json", "a", "a/", "a/b", "a/b/deep.json"} {
				t.Run(treePath, func(t *testing.T) {
					want, err := binary.GetPathIDInTree(treeID, treePath)
					require.NoError(t, err)

					got, err := fast.GetPathIDInTree(treeID, treePath)
					require.NoError(t, err)
					assert.Equal(t, want, got)
				})
			}

			t.Run("missing path", func(t *testing.T) {
				_, wantErr := binary.GetPathIDInTree(treeID, "a/absent.json")
				require.ErrorIs(t, wantErr, gitinterface.ErrTreeDoesNotHavePath)

				_, gotErr := fast.GetPathIDInTree(treeID, "a/absent.json")
				assert.ErrorIs(t, gotErr, gitinterface.ErrTreeDoesNotHavePath)
			})
		})
	}
}

func TestGetReference(t *testing.T) {
	t.Parallel()

	for _, objectFormat := range objectFormats {
		t.Run(string(objectFormat), func(t *testing.T) {
			t.Parallel()

			binary, fast := newBackends(t, objectFormat)
			ids := commitChain(t, binary, "refs/heads/main", 2)

			t.Run("full reference name", func(t *testing.T) {
				want, err := binary.GetReference("refs/heads/main")
				require.NoError(t, err)
				require.Equal(t, ids[1], want)

				got, err := fast.GetReference("refs/heads/main")
				require.NoError(t, err)
				assert.Equal(t, want, got)
			})

			t.Run("missing reference reports the zero hash", func(t *testing.T) {
				want, wantErr := binary.GetReference("refs/heads/absent")
				require.ErrorIs(t, wantErr, gitstore.ErrReferenceNotFound)

				got, gotErr := fast.GetReference("refs/heads/absent")
				assert.ErrorIs(t, gotErr, gitstore.ErrReferenceNotFound)
				assert.Equal(t, want, got)
				assert.True(t, got.IsZero())
			})

			t.Run("packed refs are visible", func(t *testing.T) {
				git(t, binary, "", "pack-refs", "--all")

				got, err := fast.GetReference("refs/heads/main")
				require.NoError(t, err)
				assert.Equal(t, ids[1], got)
			})

			// rev-parse takes revision expressions go-git cannot resolve, so
			// these must fall through to the git binary.
			t.Run("revision expressions are delegated", func(t *testing.T) {
				for _, revision := range []string{"main", ids[1].String(), "refs/heads/main^{commit}", "refs/heads/main~1", "refs/heads/main@{0}"} {
					want, err := binary.GetReference(revision)
					require.NoError(t, err)

					got, err := fast.GetReference(revision)
					require.NoError(t, err, "revision %s", revision)
					assert.Equal(t, want, got)
				}
			})
		})
	}
}

func TestGetTagTarget(t *testing.T) {
	t.Parallel()

	for _, objectFormat := range objectFormats {
		t.Run(string(objectFormat), func(t *testing.T) {
			t.Parallel()

			binary, fast := newBackends(t, objectFormat)
			ids := commitChain(t, binary, "refs/heads/main", 1)

			blobID, err := binary.WriteBlob([]byte("contents"))
			require.NoError(t, err)
			treeID, err := gitinterface.NewTreeBuilder(binary).WriteTreeFromEntries([]gitinterface.TreeEntry{gitinterface.NewEntryBlob("file", blobID)})
			require.NoError(t, err)

			commitTagID, err := binary.TagUsingSpecificKey(ids[0], "v1", "release\n", artifacts.SSHRSAPrivate)
			require.NoError(t, err)
			treeTagID, err := binary.TagUsingSpecificKey(treeID, "tree", "tree\n", artifacts.SSHRSAPrivate)
			require.NoError(t, err)
			blobTagID, err := binary.TagUsingSpecificKey(blobID, "blob", "blob\n", artifacts.SSHRSAPrivate)
			require.NoError(t, err)
			nestedTagID, err := binary.TagUsingSpecificKey(treeTagID, "nested", "nested\n", artifacts.SSHRSAPrivate)
			require.NoError(t, err)

			tests := map[string]struct {
				objectID githash.Hash
				wantID   githash.Hash
			}{
				"tag pointing at commit":    {objectID: commitTagID, wantID: ids[0]},
				"tag pointing at tree":      {objectID: treeTagID, wantID: treeID},
				"tag pointing at blob":      {objectID: blobTagID, wantID: blobID},
				"tag pointing at tag":       {objectID: nestedTagID, wantID: treeID},
				"commit resolves to itself": {objectID: ids[0], wantID: ids[0]},
				"tree resolves to itself":   {objectID: treeID, wantID: treeID},
				"blob resolves to itself":   {objectID: blobID, wantID: blobID},
			}

			for name, test := range tests {
				t.Run(name, func(t *testing.T) {
					t.Parallel()

					want, err := binary.GetTagTarget(test.objectID)
					require.NoError(t, err)
					require.Equal(t, test.wantID, want)

					got, err := fast.GetTagTarget(test.objectID)
					require.NoError(t, err)
					assert.Equal(t, want, got)
				})
			}

			t.Run("unstored empty tree", func(t *testing.T) {
				t.Parallel()

				binary, fast := newBackends(t, objectFormat)
				emptyTree, err := binary.EmptyTree()
				require.NoError(t, err)
				// Git accepts the empty tree as a tag target without storing it.
				// go-git does not, so the tag is written with mktag.
				tag := fmt.Sprintf("object %s\ntype tree\ntag empty\ntagger Jane Doe <jane.doe@example.com> 0 +0000\n\nempty\n", emptyTree)
				emptyTreeTagID, err := githash.NewHash(git(t, binary, tag, "mktag"))
				require.NoError(t, err)

				for _, objectID := range []githash.Hash{emptyTree, emptyTreeTagID} {
					want, err := binary.GetTagTarget(objectID)
					require.NoError(t, err)
					require.Equal(t, emptyTree, want)

					got, err := fast.GetTagTarget(objectID)
					require.NoError(t, err)
					assert.Equal(t, want, got)
				}
			})

			t.Run("tag with mismatched type header", func(t *testing.T) {
				t.Parallel()

				binary, fast := newBackends(t, objectFormat)
				blobID, err := binary.WriteBlob([]byte("contents"))
				require.NoError(t, err)
				emptyTree, err := binary.EmptyTree()
				require.NoError(t, err)
				writeTag := func(target githash.Hash, claimedType string) githash.Hash {
					tag := fmt.Sprintf("object %s\ntype %s\ntag liar\ntagger Jane Doe <jane.doe@example.com> 0 +0000\n\nliar\n", target, claimedType)
					tagID, err := githash.NewHash(git(t, binary, tag, "hash-object", "-t", "tag", "--literally", "-w", "--stdin"))
					require.NoError(t, err)
					return tagID
				}
				validTagID := writeTag(blobID, "blob")

				tests := map[string]githash.Hash{
					"blob claimed as commit":      writeTag(blobID, "commit"),
					"empty tree claimed as blob":  writeTag(emptyTree, "blob"),
					"tag claimed as commit":       writeTag(validTagID, "commit"),
					"chain ending in a lying tag": writeTag(writeTag(blobID, "tree"), "tag"),
				}

				for name, tagID := range tests {
					t.Run(name, func(t *testing.T) {
						t.Parallel()

						_, wantErr := binary.GetTagTarget(tagID)
						_, gotErr := fast.GetTagTarget(tagID)
						assert.ErrorContains(t, wantErr, "unable to resolve tag's target ID")
						assert.ErrorContains(t, gotErr, "unable to resolve tag's target ID")
					})
				}
			})

			t.Run("missing object", func(t *testing.T) {
				t.Parallel()

				missingID := binary.ZeroHash()
				_, wantErr := binary.GetTagTarget(missingID)
				_, gotErr := fast.GetTagTarget(missingID)
				assert.ErrorContains(t, wantErr, "unable to resolve tag's target ID")
				assert.ErrorContains(t, gotErr, "unable to resolve tag's target ID")
			})

			t.Run("malformed tag", func(t *testing.T) {
				t.Parallel()

				malformedID, err := githash.NewHash(git(t, binary, "not a tag\n", "hash-object", "-t", "tag", "--literally", "-w", "--stdin"))
				require.NoError(t, err)
				_, wantErr := binary.GetTagTarget(malformedID)
				_, gotErr := fast.GetTagTarget(malformedID)
				assert.ErrorContains(t, wantErr, "unable to resolve tag's target ID")
				assert.ErrorContains(t, gotErr, "unable to resolve tag's target ID")
			})

			t.Run("tag cycle", func(t *testing.T) {
				t.Parallel()

				// A tag cannot hold its own hash, so a cycle exists only when tags
				// are stored under IDs that do not match their contents. Write
				// such loose objects directly. Git rejects them with a hash
				// mismatch; the go-git store must not peel them forever.
				hexLen := len(binary.ZeroHash().String())
				tagA, err := githash.NewHash(strings.Repeat("a", hexLen))
				require.NoError(t, err)
				tagB, err := githash.NewHash(strings.Repeat("b", hexLen))
				require.NoError(t, err)

				writeTagAt := func(repo *gitinterface.Repository, id, target githash.Hash) {
					body := fmt.Sprintf("object %s\ntype tag\ntag cycle\ntagger Jane Doe <jane.doe@example.com> 0 +0000\n\ncycle\n", target)
					var buf bytes.Buffer
					zw := zlib.NewWriter(&buf)
					_, err := fmt.Fprintf(zw, "tag %d\x00%s", len(body), body)
					require.NoError(t, err)
					require.NoError(t, zw.Close())

					dir := filepath.Join(repo.GetGitDir(), "objects", id.String()[:2])
					require.NoError(t, os.MkdirAll(dir, 0o755))
					require.NoError(t, os.WriteFile(filepath.Join(dir, id.String()[2:]), buf.Bytes(), 0o644))
				}

				// Each case lists tags as {id, target} pairs.
				tests := map[string][][2]githash.Hash{
					"self-referential tag": {{tagA, tagA}},
					"two-tag cycle":        {{tagA, tagB}, {tagB, tagA}},
				}

				for name, links := range tests {
					t.Run(name, func(t *testing.T) {
						t.Parallel()

						binary, fast := newBackends(t, objectFormat)
						for _, link := range links {
							writeTagAt(binary, link[0], link[1])
						}

						for _, link := range links {
							tagID := link[0]
							_, wantErr := binary.GetTagTarget(tagID)
							_, gotErr := fast.GetTagTarget(tagID)
							assert.ErrorContains(t, wantErr, "unable to resolve tag's target ID")
							assert.ErrorContains(t, gotErr, "unable to resolve tag's target ID")
						}
					})
				}
			})
		})
	}
}

func TestGetObjectSignature(t *testing.T) {
	t.Parallel()

	for _, objectFormat := range objectFormats {
		t.Run(string(objectFormat), func(t *testing.T) {
			t.Parallel()

			binary, fast := newBackends(t, objectFormat)

			treeID, err := binary.EmptyTree()
			require.NoError(t, err)

			signedID, err := binary.Commit(treeID, "refs/heads/signed", "signed\n", true)
			require.NoError(t, err)
			unsignedID, err := binary.Commit(treeID, "refs/heads/unsigned", "unsigned\n", false)
			require.NoError(t, err)
			tagID, err := binary.TagUsingSpecificKey(signedID, "v1", "release\n", artifacts.SSHRSAPrivate)
			require.NoError(t, err)
			compatTagID := common.CreateTestTagWithCompatSignature(t, binary, "v2", signedID, artifacts.SSHRSAPrivate, artifacts.SSHED25519Private)
			compatOnlyTagID := common.CreateTestTagWithCompatSignature(t, binary, "v3", signedID, nil, artifacts.SSHED25519Private)

			cases := map[string]githash.Hash{
				"signed commit":                  signedID,
				"unsigned commit":                unsignedID,
				"signed tag":                     tagID,
				"tag with compat signature":      compatTagID,
				"tag with only compat signature": compatOnlyTagID,
			}

			for name, objectID := range cases {
				t.Run(name, func(t *testing.T) {
					wantPayload, wantSignature, err := binary.GetObjectSignature(objectID)
					require.NoError(t, err)

					gotPayload, gotSignature, err := fast.GetObjectSignature(objectID)
					require.NoError(t, err)
					assert.Equal(t, wantPayload, gotPayload)
					assert.Equal(t, wantSignature, gotSignature)
				})
			}

			t.Run("signed commit actually carries a signature", func(t *testing.T) {
				_, signature, err := fast.GetObjectSignature(signedID)
				require.NoError(t, err)
				assert.NotEmpty(t, signature)
			})

			t.Run("tag signature ignores gpgsig-sha256 header", func(t *testing.T) {
				goGitRepo, err := binary.GetGoGitRepository()
				require.NoError(t, err)
				compatTag, err := goGitRepo.TagObject(plumbing.NewHash(compatTagID.String()))
				require.NoError(t, err)
				require.NotEmpty(t, compatTag.Signature)
				require.NotEmpty(t, compatTag.SignatureSHA256)

				payload, signature, err := fast.GetObjectSignature(compatTagID)
				require.NoError(t, err)
				assert.Equal(t, compatTag.Signature, string(signature))
				assert.Equal(t, fmt.Sprintf("object %s\ntype commit\ntag v2\ntagger Jane Doe <jane.doe@example.com> 814698000 +0000\n\nv2\n", signedID), string(payload))
			})

			t.Run("tag with only gpgsig-sha256 header is unsigned", func(t *testing.T) {
				payload, signature, err := fast.GetObjectSignature(compatOnlyTagID)
				require.NoError(t, err)
				assert.Empty(t, signature)
				assert.NotContains(t, string(payload), "gpgsig")
			})

			t.Run("blob is neither commit nor tag", func(t *testing.T) {
				blobID, err := binary.WriteBlob([]byte("contents"))
				require.NoError(t, err)

				_, _, wantErr := binary.GetObjectSignature(blobID)
				require.ErrorIs(t, wantErr, gitinterface.ErrNotCommitOrTag)

				_, _, gotErr := fast.GetObjectSignature(blobID)
				assert.ErrorIs(t, gotErr, gitinterface.ErrNotCommitOrTag)
			})
		})
	}
}

func TestDisabledBackendDelegates(t *testing.T) {
	t.Parallel()

	binary := gitinterface.CreateTestGitRepository(t, t.TempDir(), false)
	disabled := gogitstore.New(binary, false)

	blobID, err := binary.WriteBlob([]byte("contents"))
	require.NoError(t, err)

	want, err := binary.ReadBlob(blobID)
	require.NoError(t, err)

	got, err := disabled.ReadBlob(blobID)
	require.NoError(t, err)
	assert.Equal(t, want, got)
}
