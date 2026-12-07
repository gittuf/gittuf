// Copyright The gittuf Authors
// SPDX-License-Identifier: Apache-2.0

package tui

import (
	"context"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/gittuf/gittuf/internal/policy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTrustLifecycleTestModel(ctx context.Context, signingKey string) model {
	m := initialModel(ctx, &options{targetRef: "policy", signingKey: signingKey})
	m.screen = screenTrustLifecycle
	return m
}

func TestTrustLifecycleSelectAction(t *testing.T) {
	tests := []struct {
		title  string
		action trustLifecycleAction
	}{
		{title: "Stage Trust Changes", action: trustLifecycleActionStage},
		{title: "Sign Trust Changes", action: trustLifecycleActionSign},
		{title: "Apply Trust Changes", action: trustLifecycleActionApply},
		{title: "Unknown", action: trustLifecycleActionNone},
	}

	for _, tt := range tests {
		t.Run(tt.title, func(t *testing.T) {
			s := &trustLifecycleScreen{selectedAction: trustLifecycleActionApply}
			s.selectAction(tt.title)
			assert.Equal(t, tt.action, s.selectedAction)
		})
	}
}

func TestTrustLifecycleMenuItems(t *testing.T) {
	assert.Empty(t, trustLifecycleMenuItems(true))

	items := trustLifecycleMenuItems(false)
	require.Len(t, items, 3)
	for i, title := range []string{"Stage Trust Changes", "Sign Trust Changes", "Apply Trust Changes"} {
		assert.Equal(t, title, items[i].(item).title)
	}
}

func TestTrustLifecycleUpdateIgnoresOtherScreens(t *testing.T) {
	m := newTrustLifecycleTestModel(t.Context(), "")
	m.screen = screenTrust

	updated, cmd := m.trustLifecycleScreen.Update(tea.KeyMsg{Type: tea.KeyEnter}, &m)
	typed := updated.(model)

	assert.Nil(t, cmd)
	assert.Equal(t, screenTrust, typed.screen)
	assert.Equal(t, trustLifecycleActionNone, typed.trustLifecycleScreen.selectedAction)
	assert.Nil(t, typed.errorDialog)
}

func TestTrustLifecycleUpdateReadOnly(t *testing.T) {
	t.Run("menu items present", func(t *testing.T) {
		// The menu is normally emptied in read-only mode, but the screen must
		// still refuse to run an action if one is somehow selected.
		m := newTrustLifecycleTestModel(t.Context(), "")
		m.readOnly = true

		updated, cmd := m.trustLifecycleScreen.Update(tea.KeyMsg{Type: tea.KeyEnter}, &m)
		typed := updated.(model)

		assert.Nil(t, cmd)
		assert.Equal(t, "cannot perform action in read-only mode", typed.errorMsg)
		assert.Equal(t, trustLifecycleActionNone, typed.trustLifecycleScreen.selectedAction)
		assert.Nil(t, typed.errorDialog)
	})

	t.Run("menu items hidden", func(t *testing.T) {
		m := newTrustLifecycleTestModel(t.Context(), "")
		m.readOnly = true
		m.applyReadOnlyMenus()

		updated, _ := m.trustLifecycleScreen.Update(tea.KeyMsg{Type: tea.KeyEnter}, &m)
		typed := updated.(model)

		assert.Empty(t, typed.errorMsg)
		assert.Empty(t, typed.footer)
		assert.Nil(t, typed.errorDialog)
	})

	t.Run("run action directly", func(t *testing.T) {
		m := newTrustLifecycleTestModel(t.Context(), "")
		m.readOnly = true
		s := &trustLifecycleScreen{selectedAction: trustLifecycleActionApply}

		runSelectedLifecycleAction(s, &m)

		assert.Equal(t, "cannot perform action in read-only mode", m.errorMsg)
		assert.Equal(t, trustLifecycleActionApply, s.selectedAction)
	})
}

func TestTrustLifecycleRunWithoutAction(t *testing.T) {
	m := newTrustLifecycleTestModel(t.Context(), "")
	s := &trustLifecycleScreen{}

	runSelectedLifecycleAction(s, &m)

	assert.Equal(t, "No lifecycle action selected.", m.footer)
	assert.Nil(t, m.errorDialog)
}

func TestTrustLifecycleBackendErrors(t *testing.T) {
	tests := []struct {
		title       string
		dialogTitle string
	}{
		{title: "Stage Trust Changes", dialogTitle: "Stage Trust Changes Failed"},
		{title: "Sign Trust Changes", dialogTitle: "Sign Trust Changes Failed"},
		{title: "Apply Trust Changes", dialogTitle: "Apply Trust Changes Failed"},
	}

	for _, tt := range tests {
		t.Run(tt.title, func(t *testing.T) {
			// Not a Git repository, so loading the repository fails.
			t.Chdir(t.TempDir())

			m := newTrustLifecycleTestModel(t.Context(), "")
			selectItemByTitle(t, &m.trustLifecycleScreen.operationList, tt.title)

			updated, cmd := m.trustLifecycleScreen.Update(tea.KeyMsg{Type: tea.KeyEnter}, &m)
			typed := updated.(model)

			assert.Nil(t, cmd)
			require.NotNil(t, typed.errorDialog)
			assert.Equal(t, tt.dialogTitle, typed.errorDialog.title)
			assert.NotEmpty(t, typed.errorDialog.message)
			assert.Empty(t, typed.footer)
			assert.Equal(t, screenTrustLifecycle, typed.screen)
		})
	}
}

func TestTrustLifecycleStageSignApply(t *testing.T) {
	repo, keyPath := newTrustTestRepository(t)
	m := newTrustLifecycleTestModel(t.Context(), keyPath)

	run := func(title, footer string) {
		t.Helper()
		selectItemByTitle(t, &m.trustLifecycleScreen.operationList, title)

		updated, _ := m.trustLifecycleScreen.Update(tea.KeyMsg{Type: tea.KeyEnter}, &m)
		m = updated.(model)

		if m.errorDialog != nil {
			t.Fatalf("%s failed: %s", title, m.errorDialog.message)
		}
		assert.Equal(t, footer, m.footer)
		assert.Empty(t, m.errorMsg)
		assert.Equal(t, screenTrustLifecycle, m.screen)
		assert.Equal(t, trustLifecycleActionNone, m.trustLifecycleScreen.selectedAction)
	}

	// Signing commits to the staging ref without an RSL entry, so the signed
	// changes are staged before they are applied.
	run("Sign Trust Changes", "Trust changes signed!")

	run("Stage Trust Changes", "Trust changes staged!")
	_, err := policy.LoadCurrentState(t.Context(), repo.GetStorer(), policy.PolicyStagingRef)
	require.NoError(t, err)

	run("Apply Trust Changes", "Trust changes applied!")
	state, err := policy.LoadCurrentState(t.Context(), repo.GetStorer(), policy.PolicyRef)
	require.NoError(t, err)
	_, err = state.GetRootMetadata(false)
	require.NoError(t, err)
}

func TestTrustLifecycleView(t *testing.T) {
	m := newTrustLifecycleTestModel(t.Context(), "")
	updated, _ := m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	m = updated.(model)

	view := m.trustLifecycleScreen.View(&m)
	assert.Contains(t, view, "Home › Trust › Lifecycle")
	assert.Contains(t, view, "Stage Trust Changes")

	m.screen = screenTrust
	assert.Empty(t, m.trustLifecycleScreen.View(&m))
}
