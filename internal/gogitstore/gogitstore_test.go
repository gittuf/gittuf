// Copyright The gittuf Authors
// SPDX-License-Identifier: Apache-2.0

package gogitstore_test

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/gittuf/gittuf/internal/gogitstore"
	"github.com/gittuf/gittuf/pkg/githash"
	"github.com/gittuf/gittuf/pkg/gitinterface"
	"github.com/gittuf/gittuf/pkg/gitstore"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var objectFormats = []gitinterface.ObjectFormat{
	gitinterface.ObjectFormatSHA1,
	gitinterface.ObjectFormatSHA256,
}

const (
	emptyTreeSHA1   = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
	emptyTreeSHA256 = "6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321"
)

func otherFormatEmptyTreeID(t *testing.T, objectFormat gitinterface.ObjectFormat) githash.Hash {
	t.Helper()

	id := emptyTreeSHA256
	if objectFormat == gitinterface.ObjectFormatSHA256 {
		id = emptyTreeSHA1
	}

	hash, err := githash.NewHash(id)
	require.Nil(t, err)

	return hash
}

// newBackends returns both backends over the same repository.
func newBackends(t *testing.T, objectFormat gitinterface.ObjectFormat) (*gitinterface.Repository, *gogitstore.Storer) {
	t.Helper()

	binary := gitinterface.CreateTestGitRepository(t, t.TempDir(), false, gitinterface.WithObjectFormat(objectFormat))
	return binary, gogitstore.New(binary, true)
}

func TestReadBlob(t *testing.T) {
	t.Parallel()

	for _, objectFormat := range objectFormats {
		t.Run(string(objectFormat), func(t *testing.T) {
			t.Parallel()

			binary, fast := newBackends(t, objectFormat)

			blobID, err := binary.WriteBlob([]byte("hello there"))
			require.Nil(t, err)

			want, err := binary.ReadBlob(blobID)
			require.Nil(t, err)

			got, err := fast.ReadBlob(blobID)
			require.Nil(t, err)
			assert.Equal(t, want, got)
		})
	}
}

func commitChain(t *testing.T, repo *gitinterface.Repository, refName string, n int) []githash.Hash {
	t.Helper()

	treeID, err := repo.EmptyTree()
	require.Nil(t, err)

	ids := make([]githash.Hash, 0, n)
	for i := range n {
		id, err := repo.Commit(treeID, refName, fmt.Sprintf("commit %d\n", i), false)
		require.Nil(t, err)
		ids = append(ids, id)
	}

	return ids
}

func TestGetCommitInfo(t *testing.T) {
	t.Parallel()

	for _, objectFormat := range objectFormats {
		t.Run(string(objectFormat), func(t *testing.T) {
			t.Parallel()

			binary, fast := newBackends(t, objectFormat)
			ids := commitChain(t, binary, "refs/heads/main", 2)

			treeID, err := binary.EmptyTree()
			require.NoError(t, err)
			mergeID, err := githash.NewHash(git(t, binary, "", "commit-tree", "-p", ids[1].String(), "-p", ids[0].String(), "-m", "merge", treeID.String()))
			require.NoError(t, err)

			blobID, err := binary.WriteBlob([]byte("not a commit"))
			require.NoError(t, err)

			t.Run("initial commit has no parents", func(t *testing.T) {
				want, err := binary.GetCommitInfo(ids[0])
				require.NoError(t, err)
				require.Nil(t, want.ParentIDs)

				got, err := fast.GetCommitInfo(ids[0])
				require.NoError(t, err)
				assert.Equal(t, want, got)
			})

			t.Run("commit with a parent", func(t *testing.T) {
				want, err := binary.GetCommitInfo(ids[1])
				require.NoError(t, err)

				got, err := fast.GetCommitInfo(ids[1])
				require.NoError(t, err)
				assert.Equal(t, want, got)
			})

			t.Run("merge commit keeps parent order", func(t *testing.T) {
				want, err := binary.GetCommitInfo(mergeID)
				require.NoError(t, err)
				require.Equal(t, []githash.Hash{ids[1], ids[0]}, want.ParentIDs)

				got, err := fast.GetCommitInfo(mergeID)
				require.NoError(t, err)
				assert.Equal(t, want, got)
			})

			t.Run("non-commit object", func(t *testing.T) {
				_, err := binary.GetCommitInfo(blobID)
				assert.NotNil(t, err)

				_, err = fast.GetCommitInfo(blobID)
				assert.NotNil(t, err)
			})
		})
	}
}

func TestKnowsCommit(t *testing.T) {
	t.Parallel()

	for _, objectFormat := range objectFormats {
		t.Run(string(objectFormat), func(t *testing.T) {
			t.Parallel()

			binary, fast := newBackends(t, objectFormat)
			ids := commitChain(t, binary, "refs/heads/main", 3)

			t.Run("ancestor", func(t *testing.T) {
				want, err := binary.KnowsCommit(ids[2], ids[0])
				require.Nil(t, err)
				require.True(t, want)

				got, err := fast.KnowsCommit(ids[2], ids[0])
				require.Nil(t, err)
				assert.Equal(t, want, got)
			})

			t.Run("not an ancestor", func(t *testing.T) {
				want, err := binary.KnowsCommit(ids[0], ids[2])
				require.Nil(t, err)
				require.False(t, want)

				got, err := fast.KnowsCommit(ids[0], ids[2])
				require.Nil(t, err)
				assert.Equal(t, want, got)
			})

			t.Run("commit knows itself", func(t *testing.T) {
				want, err := binary.KnowsCommit(ids[1], ids[1])
				require.Nil(t, err)

				got, err := fast.KnowsCommit(ids[1], ids[1])
				require.Nil(t, err)
				assert.Equal(t, want, got)
			})
		})
	}
}

func TestShallowHistory(t *testing.T) {
	t.Parallel()
	for _, format := range objectFormats {
		t.Run(string(format), func(t *testing.T) {
			t.Parallel()
			binary, fast := newBackends(t, format)
			ids := commitChain(t, binary, "refs/heads/main", 3)
			require.NoError(t, os.WriteFile(filepath.Join(binary.GetGitDir(), "shallow"), []byte(ids[1].String()+"\n"), 0o600))
			for _, pair := range [][2]int{{2, 1}, {2, 0}, {1, 0}, {1, 1}} {
				want, err := binary.KnowsCommit(ids[pair[0]], ids[pair[1]])
				require.NoError(t, err)
				got, err := fast.KnowsCommit(ids[pair[0]], ids[pair[1]])
				require.NoError(t, err)
				assert.Equal(t, want, got)
			}
			for _, id := range ids {
				want, err := binary.GetCommitInfo(id)
				require.NoError(t, err)
				got, err := fast.GetCommitInfo(id)
				require.NoError(t, err)
				assert.Equal(t, want, got)
			}
		})
	}
}

func TestGetCommitInfoEncoding(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		header  string
		message string
		tz      string
		wantErr bool
	}{
		// accepted
		"no header, valid UTF-8":         {message: "café\n"},
		"explicit UTF-8":                 {header: "encoding UTF-8\n", message: "café\n"},
		"duplicate headers, UTF-8 first": {header: "encoding UTF-8\nencoding ISO-8859-1\n", message: "café\n"},

		// rejected
		"UTF-7, negative timezone":            {header: "encoding UTF-7\n", message: "caf+AOk-\n", tz: "-0700", wantErr: true},
		"ISO-2022-JP escapes":                 {header: "encoding ISO-2022-JP\n", message: "\x1b$B$3$s$K$A$O\x1b(B\n", wantErr: true},
		"UTF8 spelling":                       {header: "encoding UTF8\n", message: "café\n", wantErr: true},
		"unsupported encoding":                {header: "encoding bogus\n", message: "café\n", wantErr: true},
		"malformed Shift_JIS":                 {header: "encoding Shift_JIS\n", message: "\x82\n", wantErr: true},
		"valid Shift_JIS":                     {header: "encoding Shift_JIS\n", message: "\x82\xb1\x82\xf1\n", wantErr: true},
		"no header, invalid UTF-8":            {message: "caf\xe9\n", wantErr: true},
		"duplicate headers, ISO-8859-1 first": {header: "encoding ISO-8859-1\nencoding UTF-8\n", message: "café\n", wantErr: true},
	}

	for _, objectFormat := range objectFormats {
		t.Run(string(objectFormat), func(t *testing.T) {
			t.Parallel()

			binary, fast := newBackends(t, objectFormat)
			treeID, err := binary.EmptyTree()
			require.NoError(t, err)

			for name, test := range tests {
				t.Run(name, func(t *testing.T) {
					tz := test.tz
					if tz == "" {
						tz = "+0000"
					}

					raw := "tree " + treeID.String() + "\n" +
						"author Jane Doe <jane.doe@example.com> 0 " + tz + "\n" +
						"committer Jane Doe <jane.doe@example.com> 0 " + tz + "\n" +
						test.header + "\n" + test.message

					id, err := githash.NewHash(git(t, binary, raw, "hash-object", "-t", "commit", "-w", "--literally", "--stdin"))
					require.NoError(t, err)

					if test.wantErr {
						_, err = binary.GetCommitInfo(id)
						assert.ErrorIs(t, err, gitstore.ErrInvalidCommitEncoding)

						_, err = fast.GetCommitInfo(id)
						assert.ErrorIs(t, err, gitstore.ErrInvalidCommitEncoding)
						return
					}

					want, err := binary.GetCommitInfo(id)
					require.NoError(t, err)
					got, err := fast.GetCommitInfo(id)
					require.NoError(t, err)

					assert.Equal(t, want, got)
					assert.Equal(t, "café", got.Message)
				})
			}
		})
	}
}

func TestGetCommitInfoIgnoresLogOutputEncoding(t *testing.T) {
	t.Parallel()

	for _, objectFormat := range objectFormats {
		t.Run(string(objectFormat), func(t *testing.T) {
			t.Parallel()

			binary, fast := newBackends(t, objectFormat)
			git(t, binary, "", "config", "i18n.logOutputEncoding", "ISO-8859-1")

			treeID, err := binary.EmptyTree()
			require.NoError(t, err)
			id, err := binary.Commit(treeID, "refs/heads/main", "café\n", false)
			require.NoError(t, err)

			want, err := binary.GetCommitInfo(id)
			require.NoError(t, err)
			got, err := fast.GetCommitInfo(id)
			require.NoError(t, err)

			assert.Equal(t, want, got)
			assert.Equal(t, "café", got.Message)
		})
	}
}
