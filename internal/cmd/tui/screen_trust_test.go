// Copyright The gittuf Authors
// SPDX-License-Identifier: Apache-2.0

package tui

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/bubbles/list"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/exp/teatest"
	"github.com/gittuf/gittuf/pkg/gitinterface"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func selectItemByTitle(t *testing.T, l *list.Model, title string) {
	t.Helper()
	for i, it := range l.Items() {
		if item, ok := it.(item); ok && item.title == title {
			l.Select(i)
			return
		}
	}
	t.Fatalf("menu item %q not found", title)
}

func TestTrustScreenMenuSelectionAndRendering(t *testing.T) {
	tmpDir := t.TempDir()
	t.Chdir(tmpDir)
	gitinterface.CreateTestGitRepository(t, tmpDir, false)

	o := &options{
		readOnly:   true,
		targetRef:  "policy",
		signingKey: "dummy-key",
	}

	m := initialModel(context.Background(), o)
	m.screen = screenTrust
	s := &m.trustScreen

	// Test View rendering
	viewStr := s.View(&m)
	assert.Contains(t, viewStr, "Home › Trust")

	// Test selecting "View Global Rules"
	selectItemByTitle(t, &s.trustScreenList, "View Global Rules")
	updatedModel, _ := s.Update(tea.KeyMsg{Type: tea.KeyEnter}, &m)
	resModel := updatedModel.(model)
	assert.Equal(t, screenTrustGlobalRules, resModel.screen)
}

func TestTrustScreenInteractiveNavigation(t *testing.T) {
	tmpDir := t.TempDir()
	t.Chdir(tmpDir)
	gitinterface.CreateTestGitRepository(t, tmpDir, false)

	o := &options{
		readOnly:   true,
		targetRef:  "policy",
		signingKey: "dummy-key",
	}

	m := initialModel(context.Background(), o)
	tm := teatest.NewTestModel(t, m, teatest.WithInitialTermSize(80, 24))

	// Wait for home screen Policy option
	teatest.WaitFor(t, tm.Output(), func(out []byte) bool {
		return strings.Contains(string(out), "Policy")
	}, teatest.WithCheckInterval(time.Millisecond*50), teatest.WithDuration(time.Second*15))

	// Dynamically calculate number of Down presses to reach "Trust"
	var trustIndex = -1
	for i, it := range m.homeScreen.choiceList.Items() {
		if it.(item).title == "Trust" {
			trustIndex = i
			break
		}
	}
	require.GreaterOrEqual(t, trustIndex, 0, "Trust menu item should be found")

	for i := 0; i < trustIndex; i++ {
		tm.Send(tea.KeyMsg{Type: tea.KeyDown})
	}

	// Press Enter to enter Trust screen
	tm.Send(tea.KeyMsg{Type: tea.KeyEnter})

	// Wait for Trust screen
	teatest.WaitFor(t, tm.Output(), func(out []byte) bool {
		return strings.Contains(string(out), "Home › Trust")
	}, teatest.WithCheckInterval(time.Millisecond*50), teatest.WithDuration(time.Second*15))

	// Quit with 'q' from non-form screen
	tm.Send(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("q")})
	tm.WaitFinished(t, teatest.WithFinalTimeout(time.Second*15))
}

func TestTrustKeysThresholdsFormRendersErrorDialog(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name         string
		actionTitle  string
		wantScreen   screen
		formTitle    string
		errorTitle   string
		errorMessage string
	}{
		{
			name:         "key form",
			actionTitle:  "Add Root Key",
			wantScreen:   screenTrustKeyForm,
			formTitle:    "Trust Key Form",
			errorTitle:   "Add Root Key Failed",
			errorMessage: "unable to load public key",
		},
		{
			name:         "threshold form",
			actionTitle:  "Update Root Threshold",
			wantScreen:   screenTrustThresholdForm,
			formTitle:    "Threshold Form",
			errorTitle:   "Update Root Threshold Failed",
			errorMessage: "threshold exceeds number of keys",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			m := initialModel(context.Background(), &options{
				readOnly:   false,
				targetRef:  "policy",
				signingKey: "dummy-key",
			})
			m.width = 100
			m.height = 30

			m.trustKeysScreen.selectAction(tc.actionTitle, &m)
			require.Equal(t, tc.wantScreen, m.screen)

			m.openErrorDialog(tc.errorTitle, tc.errorMessage)
			viewWithDialog := m.View()
			assert.Contains(t, viewWithDialog, tc.errorTitle)
			assert.Contains(t, viewWithDialog, tc.errorMessage)
			assert.Contains(t, viewWithDialog, "Press Enter or Esc to close.")

			updated, _ := m.updateInternal(tea.KeyMsg{Type: tea.KeyEsc})
			resModel := updated.(model)
			assert.Nil(t, resModel.errorDialog)

			viewAfterDismiss := resModel.View()
			assert.Contains(t, viewAfterDismiss, tc.formTitle)
			assert.NotContains(t, viewAfterDismiss, tc.errorTitle)
			assert.NotContains(t, viewAfterDismiss, "Press Enter or Esc to close.")
		})
	}
}
