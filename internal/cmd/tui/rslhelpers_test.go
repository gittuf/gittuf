// Copyright The gittuf Authors
// SPDX-License-Identifier: Apache-2.0

package tui

import (
	"testing"

	"github.com/gittuf/gittuf/pkg/githash"
	"github.com/gittuf/gittuf/pkg/gitinterface"
	"github.com/gittuf/gittuf/pkg/rsl"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// commitRSLEntry commits entry to the RSL of repo and returns its ID.
func commitRSLEntry(t *testing.T, repo *gitinterface.Repository, entry rsl.Entry) githash.Hash {
	t.Helper()

	require.NoError(t, entry.Commit(repo, false))
	latest, err := rsl.GetLatestEntry(repo)
	require.NoError(t, err)
	return latest.GetID()
}

func TestRSLReaderReadPage(t *testing.T) {
	t.Run("empty RSL", func(t *testing.T) {
		repo := gitinterface.CreateTestGitRepository(t, t.TempDir(), false)

		reader := newRSLReader(repo)
		rows, done, err := reader.readPage(10)
		require.NoError(t, err)
		assert.Empty(t, rows)
		assert.True(t, done)

		// Reading again after the end returns nothing more.
		rows, done, err = reader.readPage(10)
		require.NoError(t, err)
		assert.Empty(t, rows)
		assert.True(t, done)
	})

	t.Run("entry types, annotations and custom fields", func(t *testing.T) {
		repo := gitinterface.CreateTestGitRepository(t, t.TempDir(), false)

		mainID := commitRSLEntry(t, repo, rsl.NewReferenceEntry("refs/heads/main", gitinterface.ZeroHash,
			rsl.WithCustomFields(rsl.CustomFields{"custom.example.com/pusher": "jane"})))
		policyID := commitRSLEntry(t, repo, rsl.NewReferenceEntry("refs/gittuf/policy", gitinterface.ZeroHash))
		propagationID := commitRSLEntry(t, repo, rsl.NewPropagationEntry("refs/heads/main", gitinterface.ZeroHash,
			"https://example.com/upstream", policyID))
		noteID := commitRSLEntry(t, repo, rsl.NewAnnotationEntry([]githash.Hash{mainID}, false, "first note"))
		skipID := commitRSLEntry(t, repo, rsl.NewAnnotationEntry([]githash.Hash{mainID, policyID}, true, "skip both"))

		reader := newRSLReader(repo)
		rows, done, err := reader.readPage(10)
		require.NoError(t, err)
		assert.True(t, done)

		// Annotation entries are folded into the rows they refer to.
		require.Len(t, rows, 3)

		assert.Equal(t, propagationID.String(), rows[0].id)
		assert.Equal(t, rslKindPropagation, rows[0].kind)
		assert.Equal(t, "https://example.com/upstream", rows[0].upstreamRepository)
		assert.Equal(t, policyID.String(), rows[0].upstreamEntryID)
		assert.Equal(t, uint64(3), rows[0].number)
		assert.Empty(t, rows[0].annotations)

		assert.Equal(t, policyID.String(), rows[1].id)
		assert.Equal(t, "refs/gittuf/policy", rows[1].refName)
		require.Len(t, rows[1].annotations, 1)
		assert.Equal(t, skipID.String(), rows[1].skippedBy())

		assert.Equal(t, mainID.String(), rows[2].id)
		assert.Equal(t, rslKindReference, rows[2].kind)
		assert.Equal(t, gitinterface.ZeroHash.String(), rows[2].targetID)
		assert.Equal(t, uint64(1), rows[2].number)
		assert.Equal(t, map[string]string{"custom.example.com/pusher": "jane"}, rows[2].customFields)

		// Annotations are listed newest first.
		require.Len(t, rows[2].annotations, 2)
		assert.Equal(t, skipID.String(), rows[2].annotations[0].id)
		assert.True(t, rows[2].annotations[0].skip)
		assert.Equal(t, "skip both", rows[2].annotations[0].message)
		assert.Equal(t, noteID.String(), rows[2].annotations[1].id)
		assert.False(t, rows[2].annotations[1].skip)
		assert.Equal(t, uint64(4), rows[2].annotations[1].number)
	})

	t.Run("pages", func(t *testing.T) {
		repo := gitinterface.CreateTestGitRepository(t, t.TempDir(), false)

		var ids []githash.Hash
		for range 5 {
			ids = append(ids, commitRSLEntry(t, repo, rsl.NewReferenceEntry("refs/heads/main", gitinterface.ZeroHash)))
		}
		// The annotation is read on the first page, but its entry is only
		// reached on the last one.
		commitRSLEntry(t, repo, rsl.NewAnnotationEntry([]githash.Hash{ids[0]}, true, "oldest"))

		reader := newRSLReader(repo)

		rows, done, err := reader.readPage(2)
		require.NoError(t, err)
		assert.False(t, done)
		require.Len(t, rows, 2)
		assert.Equal(t, uint64(5), rows[0].number)
		assert.Equal(t, uint64(4), rows[1].number)

		rows, done, err = reader.readPage(2)
		require.NoError(t, err)
		assert.False(t, done)
		require.Len(t, rows, 2)
		assert.Equal(t, uint64(3), rows[0].number)
		assert.Equal(t, uint64(2), rows[1].number)

		rows, done, err = reader.readPage(2)
		require.NoError(t, err)
		assert.True(t, done)
		require.Len(t, rows, 1)
		assert.Equal(t, ids[0].String(), rows[0].id)
		require.Len(t, rows[0].annotations, 1)
		assert.Equal(t, "oldest", rows[0].annotations[0].message)

		rows, done, err = reader.readPage(2)
		require.NoError(t, err)
		assert.True(t, done)
		assert.Empty(t, rows)
	})
}

func TestRSLRowSkippedBy(t *testing.T) {
	row := rslRow{}
	assert.Empty(t, row.skippedBy())

	row.annotations = []rslAnnotation{{id: "note"}}
	assert.Empty(t, row.skippedBy())

	row.annotations = append(row.annotations, rslAnnotation{id: "skip-1", skip: true}, rslAnnotation{id: "skip-2", skip: true})
	assert.Equal(t, "skip-1", row.skippedBy())
}

func TestRSLFilter(t *testing.T) {
	rows := []rslRow{
		{id: "1", refName: "refs/heads/main"},
		{id: "2", refName: "refs/gittuf/policy"},
		{id: "3", refName: "refs/heads/feature"},
		{id: "4", refName: "refs/heads/main"},
	}

	ids := func(rows []rslRow) []string {
		out := []string{}
		for _, row := range rows {
			out = append(out, row.id)
		}
		return out
	}

	tests := map[string]struct {
		filter   rslFilter
		expected []string
	}{
		"no filter":                  {filter: rslFilter{}, expected: []string{"1", "2", "3", "4"}},
		"single ref":                 {filter: rslFilter{ref: "refs/heads/main"}, expected: []string{"1", "4"}},
		"hide gittuf refs":           {filter: rslFilter{hideGittuf: true}, expected: []string{"1", "3", "4"}},
		"gittuf ref while hidden":    {filter: rslFilter{ref: "refs/gittuf/policy", hideGittuf: true}, expected: []string{}},
		"ref that is not in the RSL": {filter: rslFilter{ref: "refs/heads/other"}, expected: []string{}},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, test.expected, ids(test.filter.apply(rows)))
		})
	}
}

func TestRSLRefs(t *testing.T) {
	rows := []rslRow{
		{refName: "refs/heads/main"},
		{refName: "refs/gittuf/policy"},
		{refName: "refs/heads/feature"},
		{refName: "refs/heads/main"},
	}

	assert.Equal(t, []string{"refs/gittuf/policy", "refs/heads/feature", "refs/heads/main"}, rslRefs(rows, false))
	assert.Equal(t, []string{"refs/heads/feature", "refs/heads/main"}, rslRefs(rows, true))
	assert.Empty(t, rslRefs(nil, false))
}

func TestNextRefFilter(t *testing.T) {
	refs := []string{"refs/heads/feature", "refs/heads/main"}

	tests := map[string]struct {
		current  string
		refs     []string
		expected string
	}{
		"all to first":         {current: "", refs: refs, expected: "refs/heads/feature"},
		"first to second":      {current: "refs/heads/feature", refs: refs, expected: "refs/heads/main"},
		"last back to all":     {current: "refs/heads/main", refs: refs, expected: ""},
		"unknown back to all":  {current: "refs/heads/gone", refs: refs, expected: ""},
		"no refs stays at all": {current: "", refs: nil, expected: ""},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, test.expected, nextRefFilter(test.current, test.refs))
		})
	}
}

func TestShortID(t *testing.T) {
	assert.Equal(t, "0123456789ab", shortID("0123456789abcdef0123456789abcdef01234567"))
	assert.Equal(t, "abc", shortID("abc"))
	assert.Equal(t, "", shortID(""))
}
