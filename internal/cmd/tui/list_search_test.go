// Copyright The gittuf Authors
// SPDX-License-Identifier: Apache-2.0

package tui

import (
	"context"
	"testing"

	"github.com/charmbracelet/bubbles/list"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/stretchr/testify/assert"
)

func keyRunes(s string) tea.KeyMsg {
	return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)}
}

// sendKeys sends each message to the model, along with any filter results the
// list produces, the way the Bubble Tea runtime would.
func sendKeys(t *testing.T, m model, msgs ...tea.Msg) model {
	t.Helper()
	for _, msg := range msgs {
		updated, cmd := m.Update(msg)
		m = updated.(model)
		m = runFilterCmds(m, cmd)
	}
	return m
}

func runFilterCmds(m model, cmd tea.Cmd) model {
	if cmd == nil {
		return m
	}
	switch msg := cmd().(type) {
	case tea.BatchMsg:
		for _, c := range msg {
			m = runFilterCmds(m, c)
		}
	case list.FilterMatchesMsg:
		updated, _ := m.Update(msg)
		m = updated.(model)
	}
	return m
}

func newSearchTestModel(t *testing.T) model {
	t.Helper()
	m := initialModel(context.Background(), &options{targetRef: "policy"})
	m.width, m.height = 100, 40
	m.policyRulesScreen.rules = []rule{
		{name: "protect-main", pattern: "git:refs/heads/main", key: "alice", threshold: 1},
		{name: "protect-release", pattern: "git:refs/heads/release", key: "bob", threshold: 1},
		{name: "docs", pattern: "file:docs/*", key: "carol", threshold: 1},
	}
	m.policyRulesScreen.updateRuleList()
	m.resizeLists()
	m.screen = screenPolicyRules
	return m
}

func TestPolicyRulesSearch(t *testing.T) {
	t.Run("typed keys go to the search box", func(t *testing.T) {
		m := newSearchTestModel(t)
		m = sendKeys(t, m, keyRunes("/"), keyRunes("h"), keyRunes("q"), keyRunes("d"))

		assert.Equal(t, screenPolicyRules, m.screen)
		assert.False(t, m.policyRulesScreen.confirmDelete)
		assert.Equal(t, list.Filtering, m.policyRulesScreen.ruleList.FilterState())
		assert.Equal(t, "hqd", m.policyRulesScreen.ruleList.FilterValue())
	})

	t.Run("search narrows the list and esc clears it", func(t *testing.T) {
		m := newSearchTestModel(t)
		m = sendKeys(t, m, keyRunes("/"), keyRunes("d"), keyRunes("o"), keyRunes("c"), tea.KeyMsg{Type: tea.KeyEnter})

		assert.Equal(t, list.FilterApplied, m.policyRulesScreen.ruleList.FilterState())
		visible := m.policyRulesScreen.ruleList.VisibleItems()
		if assert.Len(t, visible, 1) {
			assert.Equal(t, "docs", visible[0].(item).title)
		}

		m = sendKeys(t, m, tea.KeyMsg{Type: tea.KeyEsc})
		assert.Equal(t, screenPolicyRules, m.screen)
		assert.Equal(t, list.Unfiltered, m.policyRulesScreen.ruleList.FilterState())
		assert.Len(t, m.policyRulesScreen.ruleList.VisibleItems(), 3)

		m = sendKeys(t, m, tea.KeyMsg{Type: tea.KeyEsc})
		assert.Equal(t, screenPolicy, m.screen)
	})

	t.Run("applied search stays visible", func(t *testing.T) {
		m := newSearchTestModel(t)
		m = sendKeys(t, m, keyRunes("/"), keyRunes("d"), keyRunes("o"), keyRunes("c"), tea.KeyMsg{Type: tea.KeyEnter})

		view := m.policyRulesScreen.ruleList.View()
		assert.Contains(t, view, "“doc”")
		assert.Contains(t, view, "2 filtered")

		m = sendKeys(t, m, tea.KeyMsg{Type: tea.KeyEsc})
		assert.False(t, m.policyRulesScreen.ruleList.ShowStatusBar())
	})

	t.Run("reorder is blocked while a search is applied", func(t *testing.T) {
		m := newSearchTestModel(t)
		m = sendKeys(t, m, keyRunes("/"), keyRunes("d"), keyRunes("o"), keyRunes("c"), tea.KeyMsg{Type: tea.KeyEnter})
		m = sendKeys(t, m, keyRunes("k"))

		assert.Equal(t, "Clear the search (esc) to reorder rules.", m.footer)
		assert.Equal(t, "protect-main", m.policyRulesScreen.rules[0].name)
		assert.Equal(t, "docs", m.policyRulesScreen.rules[2].name)
	})

	t.Run("applied search follows list changes", func(t *testing.T) {
		m := newSearchTestModel(t)
		m = sendKeys(t, m, keyRunes("/"), keyRunes("p"), keyRunes("r"), keyRunes("o"), tea.KeyMsg{Type: tea.KeyEnter})
		assert.Len(t, m.policyRulesScreen.ruleList.VisibleItems(), 2)

		m.policyRulesScreen.rules = m.policyRulesScreen.rules[1:]
		m.policyRulesScreen.updateRuleList()

		visible := m.policyRulesScreen.ruleList.VisibleItems()
		if assert.Len(t, visible, 1) {
			assert.Equal(t, "protect-release", visible[0].(item).title)
		}
	})
}

func TestSearchOnlyOnGrowingLists(t *testing.T) {
	m := initialModel(context.Background(), &options{targetRef: "policy"})

	assert.True(t, m.policyRulesScreen.ruleList.FilteringEnabled())
	assert.True(t, m.trustGlobalRulesScreen.globalRuleList.FilteringEnabled())
	assert.True(t, m.policyPrincipalsScreen.list.FilteringEnabled())

	assert.False(t, m.homeScreen.choiceList.FilteringEnabled())
	assert.False(t, m.policyScreen.policyScreenList.FilteringEnabled())
	assert.False(t, m.trustScreen.trustScreenList.FilteringEnabled())
}
