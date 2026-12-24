// Copyright The gittuf Authors
// SPDX-License-Identifier: Apache-2.0

package tui

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/gittuf/gittuf/experimental/gittuf"
	"github.com/gittuf/gittuf/internal/policy"
	artifacts "github.com/gittuf/gittuf/internal/testartifacts"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// lifecycleCmdRunner is a minimal Bubble Tea model that runs a single command
// and records the policyLifecycleResultMsg it produces.
type lifecycleCmdRunner struct {
	cmd    tea.Cmd
	result *policyLifecycleResultMsg
}

func (r lifecycleCmdRunner) Init() tea.Cmd { return r.cmd }

func (r lifecycleCmdRunner) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	if result, ok := msg.(policyLifecycleResultMsg); ok {
		*r.result = result
		return r, tea.Quit
	}
	return r, nil
}

func (r lifecycleCmdRunner) View() string { return "" }

// runLifecycleCmd executes cmd in a headless Bubble Tea program, which is
// required for commands built with tea.Exec, and returns the resulting
// message.
func runLifecycleCmd(t *testing.T, cmd tea.Cmd) policyLifecycleResultMsg {
	t.Helper()
	require.NotNil(t, cmd)

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	result := &policyLifecycleResultMsg{}
	p := tea.NewProgram(lifecycleCmdRunner{cmd: cmd, result: result},
		tea.WithContext(ctx),
		tea.WithInput(strings.NewReader("")),
		tea.WithOutput(io.Discard),
		tea.WithoutRenderer(),
		tea.WithoutSignalHandler(),
	)
	_, err := p.Run()
	require.NoError(t, err)
	return *result
}

func newPolicyLifecycleTestModel(ctx context.Context, policyName string) model {
	m := initialModel(ctx, &options{targetRef: "policy", policyName: policyName})
	m.screen = screenPolicyLifecycle
	return m
}

func TestPolicyLifecycleInitInputs(t *testing.T) {
	tests := []struct {
		action      string
		policyName  string
		value       string
		placeholder string
	}{
		{action: "Initialize Policy", value: "targets", placeholder: "Enter policy/role name (default: targets)"},
		{action: "Increment Version", value: "targets", placeholder: "Enter policy/role name (default: targets)"},
		{action: "Sign Policy", policyName: "protect-main", value: "protect-main", placeholder: "Enter policy/role name (default: protect-main)"},
		{action: "Stage Changes", value: "", placeholder: "Enter remote name (leave blank for local-only)"},
		{action: "Apply Changes", value: "", placeholder: "Enter remote name (leave blank for local-only)"},
		{action: "Pull Policy", value: "origin", placeholder: "Enter remote name (default: origin)"},
		{action: "Push Policy", value: "origin", placeholder: "Enter remote name (default: origin)"},
	}

	for _, tt := range tests {
		t.Run(tt.action, func(t *testing.T) {
			m := newPolicyLifecycleTestModel(t.Context(), tt.policyName)
			s := &m.policyLifecycleScreen
			s.focusIndex = 3

			s.initInputs(tt.action, &m)

			assert.Equal(t, tt.action, s.action)
			assert.Equal(t, 0, s.focusIndex)
			require.Len(t, s.inputs, 1)
			assert.Equal(t, tt.value, s.inputs[0].Value())
			assert.Equal(t, tt.placeholder, s.inputs[0].Placeholder)
			assert.True(t, s.inputs[0].Focused())
		})
	}
}

func TestPolicyLifecycleCycleFocusSingleInput(t *testing.T) {
	m := newPolicyLifecycleTestModel(t.Context(), "")
	s := &m.policyLifecycleScreen
	s.initInputs("Pull Policy", &m)

	for _, key := range []string{"tab", "down", "shift+tab", "up"} {
		s.cycleFocus(key)
		assert.Equal(t, 0, s.focusIndex, "key %q", key)
		assert.True(t, s.inputs[0].Focused(), "key %q", key)
	}
}

func TestPolicyLifecycleMenuNavigation(t *testing.T) {
	t.Run("enter opens form", func(t *testing.T) {
		m := newPolicyLifecycleTestModel(t.Context(), "")
		m.errorMsg = "old error"
		selectItemByTitle(t, &m.policyLifecycleScreen.list, "Push Policy")

		updated, cmd := m.policyLifecycleScreen.Update(tea.KeyMsg{Type: tea.KeyEnter}, &m)
		typed := updated.(model)

		assert.Nil(t, cmd)
		assert.Equal(t, screenPolicyLifecycleForm, typed.screen)
		assert.Equal(t, "Push Policy", typed.policyLifecycleScreen.action)
		assert.Empty(t, typed.errorMsg)
	})

	t.Run("discard runs without form", func(t *testing.T) {
		m := newPolicyLifecycleTestModel(t.Context(), "")
		selectItemByTitle(t, &m.policyLifecycleScreen.list, "Discard Changes")

		updated, cmd := m.policyLifecycleScreen.Update(tea.KeyMsg{Type: tea.KeyEnter}, &m)
		typed := updated.(model)

		assert.NotNil(t, cmd)
		assert.Equal(t, screenPolicyLifecycle, typed.screen)
		assert.Nil(t, typed.policyLifecycleScreen.inputs)
	})

	t.Run("read-only discard", func(t *testing.T) {
		m := newPolicyLifecycleTestModel(t.Context(), "")
		m.readOnly = true
		selectItemByTitle(t, &m.policyLifecycleScreen.list, "Discard Changes")

		updated, cmd := m.policyLifecycleScreen.Update(tea.KeyMsg{Type: tea.KeyEnter}, &m)
		typed := updated.(model)

		assert.Nil(t, cmd)
		require.NotNil(t, typed.errorDialog)
		assert.Equal(t, "Discard Changes Failed", typed.errorDialog.title)
	})

	for _, key := range []tea.KeyMsg{{Type: tea.KeyEsc}, {Type: tea.KeyBackspace}} {
		t.Run(key.String()+" returns to policy menu", func(t *testing.T) {
			m := newPolicyLifecycleTestModel(t.Context(), "")
			m.errorMsg = "old error"

			updated, _ := m.policyLifecycleScreen.Update(key, &m)
			typed := updated.(model)

			assert.Equal(t, screenPolicy, typed.screen)
			assert.Empty(t, typed.errorMsg)
		})
	}
}

func TestPolicyLifecycleFormInput(t *testing.T) {
	m := newPolicyLifecycleTestModel(t.Context(), "")
	m.policyLifecycleScreen.initInputs("Stage Changes", &m)
	m.screen = screenPolicyLifecycleForm
	m.footer = "stale message"

	updated, _ := m.policyLifecycleScreen.Update(tea.KeyMsg{Type: tea.KeyTab}, &m)
	m = updated.(model)
	assert.Empty(t, m.footer)

	updated, _ = m.policyLifecycleScreen.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("upstream")}, &m)
	m = updated.(model)
	assert.Equal(t, "upstream", m.policyLifecycleScreen.inputs[0].Value())

	updated, cmd := m.policyLifecycleScreen.Update(tea.KeyMsg{Type: tea.KeyEnter}, &m)
	m = updated.(model)
	assert.NotNil(t, cmd)
	assert.Equal(t, screenPolicyLifecycle, m.screen)
}

func TestPolicyLifecycleCommandReadOnly(t *testing.T) {
	m := newPolicyLifecycleTestModel(t.Context(), "")
	m.readOnly = true

	cmd := handlePolicyLifecycleCommand(&m, "Push Policy", "", "origin", false)
	require.NotNil(t, cmd)

	msg, ok := cmd().(policyLifecycleResultMsg)
	require.True(t, ok)
	assert.Equal(t, "Push Policy", msg.action)
	assert.Empty(t, msg.msg)
	assert.EqualError(t, msg.err, "cannot perform action in read-only mode")
}

func TestPolicyLifecycleCommandUnknownAction(t *testing.T) {
	m := newPolicyLifecycleTestModel(t.Context(), "")

	result := runLifecycleCmd(t, handlePolicyLifecycleCommand(&m, "Rename Policy", "", "", false))

	assert.Equal(t, "Rename Policy", result.action)
	assert.EqualError(t, result.err, "unknown action: Rename Policy")
}

func TestPolicyLifecycleBackendExec(t *testing.T) {
	called := false
	exec := backendExec{run: func() error {
		called = true
		return errors.New("backend failed")
	}}

	// The I/O setters are no-ops and must not panic.
	exec.SetStdin(nil)
	exec.SetStdout(nil)
	exec.SetStderr(nil)

	assert.EqualError(t, exec.Run(), "backend failed")
	assert.True(t, called)
}

func TestPolicyLifecycleFormSubmitEndToEnd(t *testing.T) {
	repo, keyPath := newTrustTestRepository(t)

	m := newPolicyLifecycleTestModel(t.Context(), "")
	m.repo = repo
	signer, err := gittuf.LoadSigner(repo, keyPath)
	require.NoError(t, err)
	m.signer = signer

	// The root of trust must authorize a policy key before policy changes can
	// be applied. A second policy key is authorized so that signing can be
	// checked with a key that has not already signed the metadata.
	policyKey, err := gittuf.LoadPublicKey(repo, keyPath+".pub")
	require.NoError(t, err)
	require.NoError(t, repo.AddTopLevelTargetsKey(t.Context(), signer, policyKey, false))

	secondKeyPath := filepath.Join(filepath.Dir(keyPath), "second-key")
	require.NoError(t, os.WriteFile(secondKeyPath, artifacts.SSHECDSAPrivate, 0o600))
	require.NoError(t, os.WriteFile(secondKeyPath+".pub", artifacts.SSHECDSAPublicSSH, 0o600))
	secondPolicyKey, err := gittuf.LoadPublicKey(repo, secondKeyPath+".pub")
	require.NoError(t, err)
	require.NoError(t, repo.AddTopLevelTargetsKey(t.Context(), signer, secondPolicyKey, false))
	secondSigner, err := gittuf.LoadSigner(repo, secondKeyPath)
	require.NoError(t, err)

	submit := func(action, input string) policyLifecycleResultMsg {
		t.Helper()
		m.policyLifecycleScreen.initInputs(action, &m)
		m.policyLifecycleScreen.inputs[0].SetValue(input)
		m.screen = screenPolicyLifecycleForm

		updated, cmd := m.policyLifecycleScreen.handleFormSubmit(&m)
		m = updated.(model)
		assert.Equal(t, screenPolicyLifecycle, m.screen)

		result := runLifecycleCmd(t, cmd)
		assert.Equal(t, action, result.action)
		return result
	}

	// A blank policy name falls back to the top-level targets policy.
	result := submit("Initialize Policy", "")
	require.NoError(t, result.err)
	assert.Equal(t, `Successfully initialized policy "targets".`, result.msg)

	// Sign with the second key, which did not sign the initial metadata.
	m.signer = secondSigner
	result = submit("Sign Policy", "  ")
	require.NoError(t, result.err)
	assert.Equal(t, `Successfully signed policy "targets".`, result.msg)

	// A blank remote name means the changes are staged and applied locally.
	result = submit("Stage Changes", "")
	require.NoError(t, result.err)
	assert.Equal(t, "Successfully staged policy changes locally.", result.msg)

	result = submit("Apply Changes", "")
	require.NoError(t, result.err)
	assert.Equal(t, "Successfully applied policy changes locally.", result.msg)

	state, err := policy.LoadCurrentState(t.Context(), repo.GetStorer(), policy.PolicyRef)
	require.NoError(t, err)
	assert.True(t, state.HasTargetsRole(policy.TargetsRoleName))

	// The applied targets metadata must carry signatures from both keys.
	require.NotNil(t, state.Metadata.TargetsEnvelope)
	signedBy := map[string]bool{}
	for _, signature := range state.Metadata.TargetsEnvelope.Signatures {
		signedBy[signature.KeyID] = true
	}
	assert.True(t, signedBy[policyKey.ID()], "targets metadata is not signed by the first key")
	assert.True(t, signedBy[secondPolicyKey.ID()], "targets metadata is not signed by the second key")

	// A blank remote name for pull and push falls back to origin, which does
	// not exist in the test repository.
	result = submit("Pull Policy", "")
	assert.Error(t, result.err)
	assert.Equal(t, `Successfully pulled policy from remote "origin".`, result.msg)

	result = submit("Push Policy", "")
	assert.Error(t, result.err)
}

func TestPolicyLifecycleView(t *testing.T) {
	m := newPolicyLifecycleTestModel(t.Context(), "")
	updated, _ := m.Update(tea.WindowSizeMsg{Width: 100, Height: 40})
	m = updated.(model)
	s := &m.policyLifecycleScreen

	view := s.View(&m)
	assert.Contains(t, view, "Home › Policy › Lifecycle")
	assert.Contains(t, view, "Initialize Policy")

	s.initInputs("Increment Version", &m)
	m.screen = screenPolicyLifecycleForm
	m.errorMsg = "something went wrong"
	view = s.View(&m)
	assert.Contains(t, view, "Home › Policy › Lifecycle › Increment Version")
	assert.Contains(t, view, "Warning: This is an advanced operation")
	assert.Contains(t, view, "Policy/Role Name: ")
	assert.Contains(t, view, "something went wrong")

	s.initInputs("Sign Policy", &m)
	view = s.View(&m)
	assert.NotContains(t, view, "Warning: This is an advanced operation")

	m.screen = screenPolicy
	assert.Empty(t, s.View(&m))
}
