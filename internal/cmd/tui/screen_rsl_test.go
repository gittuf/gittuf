// Copyright The gittuf Authors
// SPDX-License-Identifier: Apache-2.0

package tui

import (
	"context"
	"errors"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/gittuf/gittuf/experimental/gittuf"
	"github.com/gittuf/gittuf/pkg/githash"
	"github.com/gittuf/gittuf/pkg/gitinterface"
	"github.com/gittuf/gittuf/pkg/rsl"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newRSLTestModel returns a model on the home screen for a repository whose
// RSL is filled in by setup.
func newRSLTestModel(t *testing.T, setup func(repo *gitinterface.Repository)) model {
	t.Helper()

	tmpDir := t.TempDir()
	repo := gitinterface.CreateTestGitRepository(t, tmpDir, false)
	if setup != nil {
		setup(repo)
	}

	m := initialModel(context.Background(), &options{readOnly: true, targetRef: "policy"})
	loaded, err := gittuf.LoadRepository(tmpDir)
	require.NoError(t, err)
	m.repo = loaded
	m.readOnly = true
	m.screen = screenChoice
	m.width = 100
	m.height = 40
	m.resizeLists()
	return m
}

// sendKey passes key to the model and returns the new model and command.
func sendKey(t *testing.T, m model, key string) (model, tea.Cmd) {
	t.Helper()

	var msg tea.KeyMsg
	switch key {
	case "enter":
		msg = tea.KeyMsg{Type: tea.KeyEnter}
	case "esc":
		msg = tea.KeyMsg{Type: tea.KeyEsc}
	case "down":
		msg = tea.KeyMsg{Type: tea.KeyDown}
	default:
		msg = tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(key)}
	}
	updated, cmd := m.Update(msg)
	return updated.(model), cmd
}

// runCmd runs cmd and passes its message back to the model.
func runCmd(t *testing.T, m model, cmd tea.Cmd) model {
	t.Helper()

	require.NotNil(t, cmd)
	updated, _ := m.Update(cmd())
	return updated.(model)
}

// openHistory selects History on the home screen and waits for the first page.
func openHistory(t *testing.T, m model) model {
	t.Helper()

	for i, it := range m.homeScreen.choiceList.Items() {
		if it.(item).title == "History" {
			m.homeScreen.choiceList.Select(i)
		}
	}
	m, cmd := sendKey(t, m, "enter")
	require.Equal(t, screenRSL, m.screen)
	assert.True(t, m.rslScreen.loading)
	return runCmd(t, m, cmd)
}

// commitTestRSL records two main entries, one policy entry and an annotation
// on the first main entry.
func commitTestRSL(t *testing.T) func(repo *gitinterface.Repository) {
	return func(repo *gitinterface.Repository) {
		firstMain := commitRSLEntry(t, repo, rsl.NewReferenceEntry("refs/heads/main", gitinterface.ZeroHash))
		commitRSLEntry(t, repo, rsl.NewReferenceEntry("refs/gittuf/policy", gitinterface.ZeroHash))
		commitRSLEntry(t, repo, rsl.NewReferenceEntry("refs/heads/main", gitinterface.ZeroHash))
		commitRSLEntry(t, repo, rsl.NewAnnotationEntry([]githash.Hash{firstMain}, false, "reviewed by the release team"))
	}
}

func TestRSLScreenOpenFromHome(t *testing.T) {
	m := newRSLTestModel(t, commitTestRSL(t))
	m = openHistory(t, m)

	assert.False(t, m.rslScreen.loading)
	assert.True(t, m.rslScreen.done)
	require.Len(t, m.rslScreen.rows, 3)
	assert.Len(t, m.rslScreen.list.Items(), 3)
	assert.Equal(t, "Home › History", m.currentScreenTitle())

	view := m.View()
	assert.Contains(t, view, "Home › History")
	assert.Contains(t, view, "3 of 3 entries")
	assert.Contains(t, view, "end of log")
	assert.Contains(t, view, "#3  refs/heads/main")
	assert.Contains(t, view, "#2  refs/gittuf/policy")
	assert.Contains(t, view, "1 annotation")
	// All entries are read, so there is nothing more to load.
	assert.NotContains(t, view, "more")
}

func TestRSLScreenEmptyRSL(t *testing.T) {
	m := newRSLTestModel(t, nil)
	m = openHistory(t, m)

	assert.True(t, m.rslScreen.done)
	assert.Empty(t, m.rslScreen.rows)
	assert.Contains(t, m.View(), "No RSL entries recorded yet.")

	// Enter does nothing without an entry to open.
	m, _ = sendKey(t, m, "enter")
	assert.Equal(t, screenRSL, m.screen)
}

func TestRSLScreenRepositoryNotLoaded(t *testing.T) {
	m := newRSLTestModel(t, nil)
	m.repo = nil

	for i, it := range m.homeScreen.choiceList.Items() {
		if it.(item).title == "History" {
			m.homeScreen.choiceList.Select(i)
		}
	}
	m, cmd := sendKey(t, m, "enter")
	assert.Nil(t, cmd)
	assert.Equal(t, screenChoice, m.screen)
	assert.Contains(t, m.errorMsg, "repository is not loaded")
}

func TestRSLScreenDetailAndBack(t *testing.T) {
	m := newRSLTestModel(t, commitTestRSL(t))
	m = openHistory(t, m)

	// The oldest entry carries the annotation.
	m.rslScreen.list.Select(2)
	selected := m.rslScreen.visible[2]

	m, _ = sendKey(t, m, "enter")
	require.Equal(t, screenRSLDetail, m.screen)
	assert.Equal(t, "Home › History › Entry", m.currentScreenTitle())

	view := m.View()
	assert.Contains(t, view, selected.id)
	assert.Contains(t, view, "Reference entry")
	assert.Contains(t, view, "Annotations (1)")
	assert.Contains(t, view, "reviewed by the release team")

	// Keys that mean something on the list do nothing in the detail view.
	m, cmd := sendKey(t, m, "m")
	assert.Nil(t, cmd)
	assert.Equal(t, screenRSLDetail, m.screen)

	m, _ = sendKey(t, m, "esc")
	assert.Equal(t, screenRSL, m.screen)
	assert.Equal(t, 2, m.rslScreen.list.Index())

	m, _ = sendKey(t, m, "esc")
	assert.Equal(t, screenChoice, m.screen)
}

func TestRSLScreenDetailResizes(t *testing.T) {
	m := newRSLTestModel(t, commitTestRSL(t))
	m = openHistory(t, m)
	m, _ = sendKey(t, m, "enter")
	require.Equal(t, screenRSLDetail, m.screen)

	updated, _ := m.Update(tea.WindowSizeMsg{Width: 60, Height: 30})
	m = updated.(model)

	width, height := contentSize(&m)
	assert.Equal(t, width, m.rslScreen.detail.Width)
	assert.Equal(t, height, m.rslScreen.detail.Height)
}

func TestRSLScreenFilters(t *testing.T) {
	m := newRSLTestModel(t, commitTestRSL(t))
	m = openHistory(t, m)
	require.Len(t, m.rslScreen.visible, 3)

	// Refs are cycled in sorted order, then back to all refs.
	m, _ = sendKey(t, m, "f")
	assert.Equal(t, "refs/gittuf/policy", m.rslScreen.filter.ref)
	assert.Len(t, m.rslScreen.visible, 1)
	assert.Contains(t, m.View(), "ref: refs/gittuf/policy")

	m, _ = sendKey(t, m, "f")
	assert.Equal(t, "refs/heads/main", m.rslScreen.filter.ref)
	assert.Len(t, m.rslScreen.visible, 2)
	assert.Equal(t, 0, m.rslScreen.list.Index())

	m, _ = sendKey(t, m, "f")
	assert.Empty(t, m.rslScreen.filter.ref)
	assert.Len(t, m.rslScreen.visible, 3)

	// Hiding gittuf refs while one of them is selected also clears the ref.
	m, _ = sendKey(t, m, "f")
	require.Equal(t, "refs/gittuf/policy", m.rslScreen.filter.ref)
	m, _ = sendKey(t, m, "g")
	assert.True(t, m.rslScreen.filter.hideGittuf)
	assert.Empty(t, m.rslScreen.filter.ref)
	assert.Len(t, m.rslScreen.visible, 2)
	assert.Contains(t, m.View(), "gittuf refs: hidden")

	// With gittuf refs hidden, they are left out of the cycle.
	m, _ = sendKey(t, m, "f")
	assert.Equal(t, "refs/heads/main", m.rslScreen.filter.ref)

	m, _ = sendKey(t, m, "g")
	assert.False(t, m.rslScreen.filter.hideGittuf)
	assert.Equal(t, "refs/heads/main", m.rslScreen.filter.ref)
}

func TestRSLScreenNoMatchingEntries(t *testing.T) {
	m := newRSLTestModel(t, func(repo *gitinterface.Repository) {
		commitRSLEntry(t, repo, rsl.NewReferenceEntry("refs/gittuf/policy", gitinterface.ZeroHash))
	})
	m = openHistory(t, m)

	m, _ = sendKey(t, m, "g")
	assert.Empty(t, m.rslScreen.visible)
	assert.Contains(t, m.View(), "No entries match the filter.")

	// When more entries can be loaded, the empty state says so.
	m.rslScreen.done = false
	assert.Contains(t, m.View(), "Press 'm' to load more entries.")
}

func TestRSLScreenLoadMore(t *testing.T) {
	m := newRSLTestModel(t, func(repo *gitinterface.Repository) {
		for range rslPageSize + 1 {
			commitRSLEntry(t, repo, rsl.NewReferenceEntry("refs/heads/main", gitinterface.ZeroHash))
		}
	})
	m = openHistory(t, m)

	assert.Len(t, m.rslScreen.rows, rslPageSize)
	assert.False(t, m.rslScreen.done)
	assert.Contains(t, m.View(), "more with 'm'")

	m, cmd := sendKey(t, m, "m")
	assert.True(t, m.rslScreen.loading)
	assert.Contains(t, m.View(), "reading...")

	// A second request while the first is running is ignored.
	_, second := sendKey(t, m, "m")
	assert.Nil(t, second)

	m = runCmd(t, m, cmd)
	assert.Len(t, m.rslScreen.rows, rslPageSize+1)
	assert.True(t, m.rslScreen.done)
	assert.Equal(t, uint64(1), m.rslScreen.rows[rslPageSize].number)

	// Nothing is left to load.
	_, cmd = sendKey(t, m, "m")
	assert.Nil(t, cmd)
}

func TestRSLScreenPageForEarlierOpeningIsDropped(t *testing.T) {
	m := newRSLTestModel(t, commitTestRSL(t))
	m = openHistory(t, m)
	oldGeneration := m.rslScreen.generation

	// Leave and open the screen again; the new read is still running.
	m, _ = sendKey(t, m, "esc")
	for i, it := range m.homeScreen.choiceList.Items() {
		if it.(item).title == "History" {
			m.homeScreen.choiceList.Select(i)
		}
	}
	m, _ = sendKey(t, m, "enter")
	require.True(t, m.rslScreen.loading)
	require.Empty(t, m.rslScreen.rows)

	updated, _ := m.Update(rslPageMsg{generation: oldGeneration, rows: []rslRow{{id: "stale"}}, done: true})
	m = updated.(model)
	assert.Empty(t, m.rslScreen.rows)
	assert.True(t, m.rslScreen.loading)
}

func TestRSLScreenReadError(t *testing.T) {
	m := newRSLTestModel(t, commitTestRSL(t))
	m = openHistory(t, m)

	updated, _ := m.Update(rslPageMsg{generation: m.rslScreen.generation, done: true, err: errors.New("broken entry")})
	m = updated.(model)
	assert.Equal(t, "Reading the RSL failed: broken entry", m.errorMsg)
	assert.False(t, m.rslScreen.loading)

	// Errors for an earlier opening are not shown.
	m.errorMsg = ""
	updated, _ = m.Update(rslPageMsg{generation: m.rslScreen.generation - 1, err: errors.New("old")})
	m = updated.(model)
	assert.Empty(t, m.errorMsg)
}

func TestRSLScreenStatusLineFitsWidth(t *testing.T) {
	s := rslScreen{
		rows:    []rslRow{{refName: "refs/heads/a-very-long-branch-name-for-testing"}},
		visible: []rslRow{{refName: "refs/heads/a-very-long-branch-name-for-testing"}},
		filter:  rslFilter{ref: "refs/heads/a-very-long-branch-name-for-testing"},
		done:    true,
	}

	line := s.statusLine(40)
	assert.LessOrEqual(t, lipgloss.Width(line), 40)
	assert.NotContains(t, line, "\n")
	assert.Contains(t, s.statusLine(0), "end of log")
}

func TestRSLRowDescription(t *testing.T) {
	tests := map[string]struct {
		row      rslRow
		expected string
	}{
		"reference entry": {
			row:      rslRow{kind: rslKindReference, targetID: "0123456789abcdef"},
			expected: "target 0123456789ab",
		},
		"propagation entry": {
			row:      rslRow{kind: rslKindPropagation, targetID: "abc", upstreamRepository: "https://example.com/up"},
			expected: "propagated from https://example.com/up, target abc",
		},
		"one annotation": {
			row:      rslRow{targetID: "abc", annotations: []rslAnnotation{{id: "a"}}},
			expected: "target abc · 1 annotation",
		},
		"two annotations": {
			row:      rslRow{targetID: "abc", annotations: []rslAnnotation{{id: "a"}, {id: "b"}}},
			expected: "target abc · 2 annotations",
		},
		"skipped wins over count": {
			row:      rslRow{targetID: "abc", annotations: []rslAnnotation{{id: "a"}, {id: "b", skip: true}}},
			expected: "target abc · skipped",
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, test.expected, rslRowDescription(test.row))
		})
	}
}

func TestRenderRSLEntryDetail(t *testing.T) {
	t.Run("propagation entry with skip and custom fields", func(t *testing.T) {
		row := rslRow{
			id:                 "1111111111111111111111111111111111111111",
			kind:               rslKindPropagation,
			refName:            "refs/heads/main",
			targetID:           "2222222222222222222222222222222222222222",
			number:             7,
			upstreamRepository: "https://example.com/upstream",
			upstreamEntryID:    "3333333333333333333333333333333333333333",
			customFields: map[string]string{
				"custom.example.com/z": "last",
				"custom.example.com/a": "first",
			},
			annotations: []rslAnnotation{{
				id:           "4444444444444444444444444444444444444444",
				number:       8,
				skip:         true,
				message:      "line one\nline two\n",
				customFields: map[string]string{"custom.example.com/by": "jane"},
			}},
		}

		detail := renderRSLEntryDetail(row, 0)
		for _, expected := range []string{
			"Entry:", row.id,
			"Propagation entry",
			"Ref:", "refs/heads/main",
			"Target:", row.targetID,
			"Number:", "7",
			"Upstream repo:", "https://example.com/upstream",
			"Upstream entry:", row.upstreamEntryID,
			"Skipped: annotation 444444444444",
			"Custom fields (advisory, not used in verification):",
			"Annotations (1)",
			"Skip:", "yes",
			"custom.example.com/by: jane",
			"    line one\n    line two",
		} {
			assert.Contains(t, detail, expected)
		}
		// Custom fields are sorted by key.
		assert.Less(t, strings.Index(detail, "custom.example.com/a"), strings.Index(detail, "custom.example.com/z"))
	})

	t.Run("reference entry without annotations", func(t *testing.T) {
		detail := renderRSLEntryDetail(rslRow{id: "abc", kind: rslKindReference, refName: "refs/heads/main"}, 0)
		assert.Contains(t, detail, "Reference entry")
		assert.Contains(t, detail, "Annotations (0)")
		assert.Contains(t, detail, "None")
		assert.NotContains(t, detail, "Upstream")
		assert.NotContains(t, detail, "Skipped")
		assert.NotContains(t, detail, "Custom fields")
	})

	t.Run("wraps to width", func(t *testing.T) {
		row := rslRow{
			id:          "abc",
			annotations: []rslAnnotation{{id: "def", message: strings.Repeat("word ", 30)}},
		}
		for _, line := range strings.Split(renderRSLEntryDetail(row, 40), "\n") {
			assert.LessOrEqual(t, lipgloss.Width(line), 40)
		}
	})
}

func TestRSLHelpEntries(t *testing.T) {
	s := helpScreen{previousScreen: screenRSL}
	keys := map[string]bool{}
	for _, entry := range s.helpEntries(true) {
		keys[entry[0]] = true
	}
	for _, key := range []string{"Enter", "f", "g", "m", "esc", "q"} {
		assert.True(t, keys[key], "missing help entry for %q", key)
	}

	s.previousScreen = screenRSLDetail
	entries := s.helpEntries(true)
	assert.Equal(t, "↑ ↓ / PgUp PgDn", entries[0][0])
	for _, entry := range entries {
		assert.NotEqual(t, "f", entry[0])
	}
}
