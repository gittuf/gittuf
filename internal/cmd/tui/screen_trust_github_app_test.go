// Copyright The gittuf Authors
// SPDX-License-Identifier: Apache-2.0

package tui

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/gittuf/gittuf/experimental/gittuf"
	"github.com/gittuf/gittuf/internal/policy"
	artifacts "github.com/gittuf/gittuf/internal/testartifacts"
	"github.com/gittuf/gittuf/internal/tuf"
	"github.com/gittuf/gittuf/pkg/gitinterface"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newTrustTestRepository creates a Git repository in a temporary directory,
// changes into it, and initializes gittuf root of trust metadata signed by a
// test SSH key. It returns the repository and the path to the private key.
func newTrustTestRepository(t *testing.T) (*gittuf.Repository, string) {
	t.Helper()

	tmpDir := t.TempDir()
	t.Chdir(tmpDir)
	gitinterface.CreateTestGitRepository(t, tmpDir, false)

	keyPath := filepath.Join(tmpDir, "test-key")
	require.NoError(t, os.WriteFile(keyPath, artifacts.SSHED25519Private, 0o600))
	require.NoError(t, os.WriteFile(keyPath+".pub", artifacts.SSHED25519PublicSSH, 0o600))

	repo, err := gittuf.LoadRepository(".")
	require.NoError(t, err)
	signer, err := gittuf.LoadSigner(repo, keyPath)
	require.NoError(t, err)
	require.NoError(t, repo.InitializeRoot(t.Context(), signer, false))

	return repo, keyPath
}

// loadStagedRootMetadata records the pending policy changes in the RSL and
// returns the root metadata from the policy staging ref.
func loadStagedRootMetadata(t *testing.T, repo *gittuf.Repository) tuf.RootMetadata {
	t.Helper()

	require.NoError(t, repo.StagePolicy(t.Context(), "", true, false))
	state, err := policy.LoadCurrentState(t.Context(), repo.GetStorer(), policy.PolicyStagingRef)
	require.NoError(t, err)
	rootMetadata, err := state.GetRootMetadata(false)
	require.NoError(t, err)
	return rootMetadata
}

func newGitHubAppTestModel(ctx context.Context, signingKey string) model {
	m := initialModel(ctx, &options{targetRef: "policy", signingKey: signingKey})
	m.screen = screenTrustGitHubApp
	return m
}

func TestTrustGitHubAppSelectAction(t *testing.T) {
	tests := []struct {
		title      string
		action     trustGitHubAppAction
		screen     screen
		inputCount int
		label      string
	}{
		{title: "Add GitHub App", action: trustGitHubAppActionAdd, screen: screenTrustAddGitHubAppForm, inputCount: 2, label: "Add a trusted GitHub App"},
		{title: "Remove GitHub App", action: trustGitHubAppActionRemove, screen: screenTrustGitHubAppActionForm, inputCount: 1, label: "Remove a trusted GitHub App"},
		{title: "Enable App Approvals", action: trustGitHubAppActionEnableApprovals, screen: screenTrustGitHubAppActionForm, inputCount: 1, label: "Enable GitHub App approvals"},
		{title: "Disable App Approvals", action: trustGitHubAppActionDisableApprovals, screen: screenTrustGitHubAppActionForm, inputCount: 1, label: "Disable GitHub App approvals"},
	}

	for _, tt := range tests {
		t.Run(tt.title, func(t *testing.T) {
			m := newGitHubAppTestModel(t.Context(), "")
			s := &m.trustGitHubAppScreen

			s.selectAction(tt.title, &m)

			assert.Equal(t, tt.action, s.selectedAction)
			assert.Equal(t, tt.screen, m.screen)
			assert.Equal(t, 0, s.focusIndex)
			require.Len(t, s.inputs, tt.inputCount)
			assert.Equal(t, tuf.GitHubAppRoleName, s.inputs[0].Placeholder)
			assert.True(t, s.inputs[0].Focused())
			assert.Equal(t, tt.label, s.actionLabel())
		})
	}

	t.Run("unknown title", func(t *testing.T) {
		m := newGitHubAppTestModel(t.Context(), "")
		s := &m.trustGitHubAppScreen
		s.selectedAction = trustGitHubAppActionAdd

		s.selectAction("Unknown", &m)

		assert.Equal(t, trustGitHubAppActionNone, s.selectedAction)
		assert.Equal(t, screenTrustGitHubApp, m.screen)
		assert.Equal(t, "GitHub App action", s.actionLabel())
	})

	t.Run("read-only mode", func(t *testing.T) {
		m := newGitHubAppTestModel(t.Context(), "")
		m.readOnly = true
		s := &m.trustGitHubAppScreen

		s.selectAction("Add GitHub App", &m)

		assert.Equal(t, trustGitHubAppActionNone, s.selectedAction)
		assert.Equal(t, screenTrustGitHubApp, m.screen)
		assert.Nil(t, s.inputs)
		assert.Equal(t, "Read-only mode: action unavailable.", m.footer)
	})
}

func TestTrustGitHubAppMenuEnterOpensForm(t *testing.T) {
	m := newGitHubAppTestModel(t.Context(), "")
	selectItemByTitle(t, &m.trustGitHubAppScreen.operationList, "Enable App Approvals")

	updated, cmd := m.trustGitHubAppScreen.Update(tea.KeyMsg{Type: tea.KeyEnter}, &m)
	typed := updated.(model)

	assert.Nil(t, cmd)
	assert.Equal(t, screenTrustGitHubAppActionForm, typed.screen)
	assert.Equal(t, trustGitHubAppActionEnableApprovals, typed.trustGitHubAppScreen.selectedAction)
}

func TestTrustGitHubAppCycleFocus(t *testing.T) {
	s := &trustGitHubAppScreen{}

	// No inputs: cycling must be a no-op rather than panic.
	s.cycleFocus("tab")
	assert.Equal(t, 0, s.focusIndex)

	m := newGitHubAppTestModel(t.Context(), "")
	s.selectAction("Add GitHub App", &m)

	s.cycleFocus("tab")
	assert.Equal(t, 1, s.focusIndex)
	assert.False(t, s.inputs[0].Focused())
	assert.True(t, s.inputs[1].Focused())

	// Moving forward from the last input wraps to the first.
	s.cycleFocus("down")
	assert.Equal(t, 0, s.focusIndex)

	// Moving backward from the first input wraps to the last.
	s.cycleFocus("shift+tab")
	assert.Equal(t, 1, s.focusIndex)

	s.cycleFocus("up")
	assert.Equal(t, 0, s.focusIndex)
	assert.True(t, s.inputs[0].Focused())
}

func TestTrustGitHubAppFormKeysCycleFocusAndClearFooter(t *testing.T) {
	m := newGitHubAppTestModel(t.Context(), "")
	m.trustGitHubAppScreen.selectAction("Add GitHub App", &m)
	m.footer = "stale message"

	updated, _ := m.trustGitHubAppScreen.Update(tea.KeyMsg{Type: tea.KeyTab}, &m)
	typed := updated.(model)

	assert.Equal(t, 1, typed.trustGitHubAppScreen.focusIndex)
	assert.Empty(t, typed.footer)
	assert.Equal(t, screenTrustAddGitHubAppForm, typed.screen)
}

func TestTrustGitHubAppFormTyping(t *testing.T) {
	m := newGitHubAppTestModel(t.Context(), "")
	m.trustGitHubAppScreen.selectAction("Remove GitHub App", &m)

	updated, _ := m.trustGitHubAppScreen.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("my-app")}, &m)
	typed := updated.(model)

	assert.Equal(t, "my-app", typed.trustGitHubAppScreen.inputs[0].Value())
}

func TestTrustGitHubAppView(t *testing.T) {
	m := newGitHubAppTestModel(t.Context(), "")
	s := &m.trustGitHubAppScreen

	assert.Contains(t, s.View(&m), "Home › Trust › GitHub App")

	s.selectAction("Add GitHub App", &m)
	view := s.View(&m)
	assert.Contains(t, view, "Home › Trust › GitHub App › Add")
	assert.Contains(t, view, "App Name: ")
	assert.Contains(t, view, "App Key: ")

	s.selectAction("Disable App Approvals", &m)
	view = s.View(&m)
	assert.Contains(t, view, "Home › Trust › GitHub App › Action")
	assert.Contains(t, view, "Disable GitHub App approvals")
	assert.NotContains(t, view, "App Key: ")

	m.screen = screenTrust
	assert.Empty(t, s.View(&m))
}

func TestTrustGitHubAppFormSubmitValidation(t *testing.T) {
	t.Run("read-only mode", func(t *testing.T) {
		m := newGitHubAppTestModel(t.Context(), "")
		m.trustGitHubAppScreen.selectAction("Remove GitHub App", &m)
		m.readOnly = true

		updated, _ := m.trustGitHubAppScreen.handleFormSubmit(&m)
		typed := updated.(model)

		assert.Equal(t, "cannot perform action in read-only mode", typed.errorMsg)
		assert.Nil(t, typed.errorDialog)
		assert.Equal(t, screenTrustGitHubAppActionForm, typed.screen)
	})

	t.Run("missing app key", func(t *testing.T) {
		m := newGitHubAppTestModel(t.Context(), "")
		m.trustGitHubAppScreen.selectAction("Add GitHub App", &m)
		m.trustGitHubAppScreen.inputs[1].SetValue("   ")

		updated, _ := m.trustGitHubAppScreen.handleFormSubmit(&m)
		typed := updated.(model)

		assert.Equal(t, "App key is required", typed.errorMsg)
		assert.Nil(t, typed.errorDialog)
		assert.Equal(t, screenTrustAddGitHubAppForm, typed.screen)
	})

	t.Run("no action selected", func(t *testing.T) {
		m := newGitHubAppTestModel(t.Context(), "")

		updated, _ := m.trustGitHubAppScreen.handleFormSubmit(&m)
		typed := updated.(model)

		assert.Equal(t, "No GitHub App action selected.", typed.footer)
		assert.Nil(t, typed.errorDialog)
	})
}

func TestTrustGitHubAppFormSubmitBackendErrors(t *testing.T) {
	tests := []struct {
		title       string
		dialogTitle string
	}{
		{title: "Add GitHub App", dialogTitle: "Add GitHub App Failed"},
		{title: "Remove GitHub App", dialogTitle: "Remove GitHub App Failed"},
		{title: "Enable App Approvals", dialogTitle: "Enable App Approvals Failed"},
		{title: "Disable App Approvals", dialogTitle: "Disable App Approvals Failed"},
	}

	for _, tt := range tests {
		t.Run(tt.title, func(t *testing.T) {
			// Not a Git repository, so loading the repository fails.
			t.Chdir(t.TempDir())

			m := newGitHubAppTestModel(t.Context(), "")
			s := &m.trustGitHubAppScreen
			s.selectAction(tt.title, &m)
			if s.selectedAction == trustGitHubAppActionAdd {
				s.inputs[1].SetValue("key.pub")
			}

			updated, _ := s.handleFormSubmit(&m)
			typed := updated.(model)

			require.NotNil(t, typed.errorDialog)
			assert.Equal(t, tt.dialogTitle, typed.errorDialog.title)
			assert.NotEmpty(t, typed.errorDialog.message)
			// The success message must not be shown alongside the error.
			assert.Empty(t, typed.footer)
			// The form stays open so the user can correct their input.
			assert.NotEqual(t, trustGitHubAppActionNone, typed.trustGitHubAppScreen.selectedAction)
			assert.NotEqual(t, screenTrustGitHubApp, typed.screen)
		})
	}
}

func TestTrustGitHubAppFormSubmitUpdatesRootMetadata(t *testing.T) {
	repo, keyPath := newTrustTestRepository(t)
	m := newGitHubAppTestModel(t.Context(), keyPath)
	s := &m.trustGitHubAppScreen

	// Use an app key that is different from the root key, so the test checks
	// that the key entered in the form is the one that gets stored.
	appKeyPath := filepath.Join(filepath.Dir(keyPath), "app-key.pub")
	require.NoError(t, os.WriteFile(appKeyPath, artifacts.SSHRSAPublicSSH, 0o600))
	appKey, err := gittuf.LoadPublicKey(repo, appKeyPath)
	require.NoError(t, err)
	rootKey, err := gittuf.LoadPublicKey(repo, keyPath+".pub")
	require.NoError(t, err)
	require.NotEqual(t, rootKey.ID(), appKey.ID())

	submit := func(title, appName string) {
		t.Helper()
		s.selectAction(title, &m)
		s.inputs[0].SetValue(appName)
		if s.selectedAction == trustGitHubAppActionAdd {
			s.inputs[1].SetValue(appKeyPath)
		}

		updated, _ := s.handleFormSubmit(&m)
		m = updated.(model)
		s = &m.trustGitHubAppScreen

		require.Nil(t, m.errorDialog, "unexpected error dialog for %q", title)
		assert.Empty(t, m.errorMsg)
		assert.Equal(t, screenTrustGitHubApp, m.screen)
		assert.Equal(t, trustGitHubAppActionNone, s.selectedAction)
		assert.Nil(t, s.inputs)
	}

	// A blank name falls back to the default GitHub App role name.
	submit("Add GitHub App", "")
	assert.Equal(t, "GitHub App added!", m.footer)
	rootMetadata := loadStagedRootMetadata(t, repo)
	principals, err := rootMetadata.GetGitHubAppPrincipals(tuf.GitHubAppRoleName)
	require.NoError(t, err)
	require.Len(t, principals, 1)
	assert.Equal(t, appKey.ID(), principals[0].ID())
	assert.False(t, rootMetadata.IsGitHubAppApprovalTrusted(tuf.GitHubAppRoleName))

	submit("Enable App Approvals", "  "+tuf.GitHubAppRoleName+"  ")
	assert.Equal(t, "GitHub App approvals enabled!", m.footer)
	rootMetadata = loadStagedRootMetadata(t, repo)
	assert.True(t, rootMetadata.IsGitHubAppApprovalTrusted(tuf.GitHubAppRoleName))

	submit("Disable App Approvals", tuf.GitHubAppRoleName)
	assert.Equal(t, "GitHub App approvals disabled!", m.footer)
	rootMetadata = loadStagedRootMetadata(t, repo)
	assert.False(t, rootMetadata.IsGitHubAppApprovalTrusted(tuf.GitHubAppRoleName))

	submit("Remove GitHub App", tuf.GitHubAppRoleName)
	assert.Equal(t, "GitHub App removed!", m.footer)
	rootMetadata = loadStagedRootMetadata(t, repo)
	_, err = rootMetadata.GetGitHubAppPrincipals(tuf.GitHubAppRoleName)
	assert.ErrorIs(t, err, tuf.ErrGitHubAppInformationNotFoundInRoot)
}

func TestTrustGitHubAppMenuHiddenInReadOnly(t *testing.T) {
	assert.Empty(t, trustGitHubAppMenuItems(true))

	items := trustGitHubAppMenuItems(false)
	titles := make([]string, 0, len(items))
	for _, it := range items {
		titles = append(titles, it.(item).title)
	}
	assert.Equal(t, "Add GitHub App,Remove GitHub App,Enable App Approvals,Disable App Approvals", strings.Join(titles, ","))
}
