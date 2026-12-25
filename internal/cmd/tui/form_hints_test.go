// Copyright The gittuf Authors
// SPDX-License-Identifier: Apache-2.0

package tui

import (
	"context"
	"testing"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFormShortcutHints(t *testing.T) {
	singleField := [][2]string{{"enter", "submit"}, {"esc", "back"}}
	multiField := [][2]string{{"tab", "next field"}, {"enter", "submit"}, {"esc", "back"}}

	openVerifyRef := func(m *model) {
		m.verifyRefScreen.reset()
		m.screen = screenVerifyRefForm
	}
	openVerifyMergeable := func(m *model) {
		m.verifyMergeableScreen.reset()
		m.screen = screenVerifyMergeableForm
	}
	openGitHubApp := func(action string) func(*model) {
		return func(m *model) { m.trustGitHubAppScreen.selectAction(action, m) }
	}
	openPropagation := func(action string) func(*model) {
		return func(m *model) { m.trustPropagationScreen.selectAction(action, m) }
	}
	openRepoNetwork := func(action string) func(*model) {
		return func(m *model) { m.trustRepoNetworkScreen.selectAction(action, m) }
	}

	verifyRefInputs := func(m model) []textinput.Model { return m.verifyRefScreen.form.inputs }
	verifyMergeableInputs := func(m model) []textinput.Model { return m.verifyMergeableScreen.form.inputs }
	gitHubAppInputs := func(m model) []textinput.Model { return m.trustGitHubAppScreen.inputs }
	propagationInputs := func(m model) []textinput.Model { return m.trustPropagationScreen.inputs }
	repoNetworkInputs := func(m model) []textinput.Model { return m.trustRepoNetworkScreen.inputs }

	tests := map[string]struct {
		readOnly   bool
		open       func(*model)
		inputs     func(model) []textinput.Model
		screen     screen
		backScreen screen
		hints      [][2]string
	}{
		"verify reference, read-only":    {true, openVerifyRef, verifyRefInputs, screenVerifyRefForm, screenVerify, singleField},
		"verify reference":               {false, openVerifyRef, verifyRefInputs, screenVerifyRefForm, screenVerify, singleField},
		"verify mergeability, read-only": {true, openVerifyMergeable, verifyMergeableInputs, screenVerifyMergeableForm, screenVerify, multiField},
		"verify mergeability":            {false, openVerifyMergeable, verifyMergeableInputs, screenVerifyMergeableForm, screenVerify, multiField},
		"add GitHub app":                 {false, openGitHubApp("Add GitHub App"), gitHubAppInputs, screenTrustAddGitHubAppForm, screenTrustGitHubApp, multiField},
		"remove GitHub app":              {false, openGitHubApp("Remove GitHub App"), gitHubAppInputs, screenTrustGitHubAppActionForm, screenTrustGitHubApp, singleField},
		"add directive":                  {false, openPropagation("Add Directive"), propagationInputs, screenTrustAddPropagationForm, screenTrustPropagation, multiField},
		"update directive":               {false, openPropagation("Update Directive"), propagationInputs, screenTrustUpdatePropagationForm, screenTrustPropagation, multiField},
		"remove directive":               {false, openPropagation("Remove Directive"), propagationInputs, screenTrustRemovePropagationForm, screenTrustPropagation, singleField},
		"add controller repository":      {false, openRepoNetwork("Add Controller Repository"), repoNetworkInputs, screenTrustRepoForm, screenTrustRepoNetwork, multiField},
		"set repository location":        {false, openRepoNetwork("Set Repository Location"), repoNetworkInputs, screenTrustRepoLocationForm, screenTrustRepoNetwork, singleField},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			m := initialModel(context.Background(), &options{readOnly: test.readOnly, targetRef: "policy"})
			// readOnly is normally set once the repository has loaded.
			m.readOnly = test.readOnly
			m.width = 120
			m.height = 40

			test.open(&m)
			require.Equal(t, test.screen, m.screen)

			view := m.View()
			assert.Contains(t, view, renderStyledHelp(test.hints))
			for _, hint := range []string{"review diff", "help", "quit", "delete"} {
				assert.NotContains(t, view, hint)
			}

			// The shortcuts left out of the hints are typed into the field.
			for _, key := range "vhq" {
				updated, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{key}})
				m = updated.(model)
			}
			assert.Equal(t, test.screen, m.screen)
			assert.Equal(t, "vhq", test.inputs(m)[0].Value())

			// Tab moves to the next field on forms that have more than one.
			if len(test.inputs(m)) > 1 {
				updated, _ := m.Update(tea.KeyMsg{Type: tea.KeyTab})
				m = updated.(model)
				assert.False(t, test.inputs(m)[0].Focused())
				assert.True(t, test.inputs(m)[1].Focused())
			}

			updated, _ := m.Update(tea.KeyMsg{Type: tea.KeyEsc})
			assert.Equal(t, test.backScreen, updated.(model).screen)
		})
	}
}
