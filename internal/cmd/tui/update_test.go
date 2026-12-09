// Copyright The gittuf Authors
// SPDX-License-Identifier: Apache-2.0

package tui

import (
	"bufio"
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/charmbracelet/bubbles/spinner"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/stretchr/testify/assert"
)

func TestUpdateInitDoneMsg(t *testing.T) {
	o := &options{
		readOnly:   false,
		targetRef:  "policy",
		signingKey: "dummy-key",
	}

	m := initialModel(context.Background(), o)

	// 1. Success initDoneMsg
	msgSuccess := initDoneMsg{
		readOnly: false,
		footer:   "Ready",
		rules: []rule{
			{name: "rule-1"},
		},
		globalRules: []globalRule{
			{ruleName: "global-1"},
		},
	}

	updatedModel, _ := m.Update(msgSuccess)
	resModel := updatedModel.(model)
	assert.Equal(t, screenChoice, resModel.screen)
	assert.Equal(t, "Ready", resModel.footer)

	// 2. Error initDoneMsg
	msgErr := initDoneMsg{
		err: fmt.Errorf("git repo error"),
	}
	updatedModel, _ = m.Update(msgErr)
	resModel = updatedModel.(model)
	assert.Contains(t, resModel.errorMsg, "Initialization failed: git repo error")
}

func TestUpdatePolicyLifecycleResultMsg(t *testing.T) {
	o := &options{
		readOnly:   false,
		targetRef:  "policy",
		signingKey: "dummy-key",
	}

	m := initialModel(context.Background(), o)

	// 1. Success message
	msgSuccess := policyLifecycleResultMsg{
		action: "Initialize Policy",
		msg:    "Successfully initialized policy",
		err:    nil,
	}
	updatedModel, _ := m.Update(msgSuccess)
	resModel := updatedModel.(model)
	assert.Equal(t, "Successfully initialized policy", resModel.footer)

	// 2. Error message
	msgError := policyLifecycleResultMsg{
		action: "Initialize Policy",
		err:    fmt.Errorf("already initialized"),
	}
	updatedModel, _ = m.Update(msgError)
	resModel = updatedModel.(model)
	assert.NotNil(t, resModel.errorDialog)
}

func TestUpdateWindowSizeAndSpinner(t *testing.T) {
	o := &options{
		readOnly:   false,
		targetRef:  "policy",
		signingKey: "dummy-key",
	}

	m := initialModel(context.Background(), o)

	// WindowSizeMsg
	wsMsg := tea.WindowSizeMsg{Width: 100, Height: 40}
	updatedModel, _ := m.Update(wsMsg)
	resModel := updatedModel.(model)
	assert.Equal(t, 100, resModel.width, "width")
	assert.Equal(t, 40, resModel.height, "height")

	// Small WindowSizeMsg (testing <= 4 width and <= 6 height branches)
	wsSmallMsg := tea.WindowSizeMsg{Width: 2, Height: 4}
	updatedModel, _ = m.Update(wsSmallMsg)
	resModel = updatedModel.(model)
	assert.Equal(t, 2, resModel.logViewport.Width, "viewport width")
	assert.Equal(t, 4, resModel.logViewport.Height, "viewport height")

	// Spinner TickMsg while loading
	m.screen = screenLoading
	spMsg := spinner.TickMsg{}
	m.Update(spMsg)
}

func TestUpdateGlobalKeybindings(t *testing.T) {
	o := &options{
		readOnly:   false,
		targetRef:  "policy",
		signingKey: "dummy-key",
	}

	m := initialModel(context.Background(), o)

	// 1. Ctrl+C quits
	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
	assert.NotNil(t, cmd, "ctrl+c")

	// 2. 'h' toggles help screen
	m.screen = screenChoice
	updatedModel, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("h")})
	resModel := updatedModel.(model)
	assert.Equal(t, screenHelp, resModel.screen, "after h")

	// Pressing 'h' again toggles back
	updatedModel, _ = resModel.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("h")})
	resModel = updatedModel.(model)
	assert.Equal(t, screenChoice, resModel.screen, "after h again")

	// 3. 'q' quits from non-form screens
	m.screen = screenPolicy
	_, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("q")})
	assert.NotNil(t, cmd, "q on non-form screen")

	// 4. 'q' ignored as quit command in form screens (types 'q' into text input instead)
	m.screen = screenPolicyAddRule
	m.policyRulesScreen.initRuleInputs()
	updatedModel, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("q")})
	resModel = updatedModel.(model)
	assert.Equal(t, screenPolicyAddRule, resModel.screen, "q typed into form")
}

func TestUpdatePolicyLifecycleFormTyping(t *testing.T) {
	for _, action := range []string{"Initialize Policy", "Push Policy"} {
		for _, key := range []string{"x", "q", "h", "v"} {
			t.Run(action+"/"+key, func(t *testing.T) {
				m := initialModel(t.Context(), &options{})
				m.screen = screenPolicyLifecycleForm
				m.policyLifecycleScreen.initInputs(action, &m)
				m.policyLifecycleScreen.inputs[0].SetValue("")

				updatedModel, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(key)})
				resModel := updatedModel.(model)
				assert.Equal(t, screenPolicyLifecycleForm, resModel.screen)
				assert.Equal(t, key, resModel.policyLifecycleScreen.inputs[0].Value())
				assert.False(t, resModel.showDiffOverlay)
				if cmd != nil {
					_, quit := cmd().(tea.QuitMsg)
					assert.False(t, quit)
				}
			})
		}
	}
}

func TestUpdateEscNavigationAcrossScreens(t *testing.T) {
	o := &options{
		readOnly:   false,
		targetRef:  "policy",
		signingKey: "dummy-key",
	}

	m := initialModel(context.Background(), o)

	escScreens := []struct {
		name     string
		start    screen
		expected screen
	}{
		{"screenPolicy to screenChoice", screenPolicy, screenChoice},
		{"screenTrust to screenChoice", screenTrust, screenChoice},
		{"screenVerify to screenChoice", screenVerify, screenChoice},
		{"screenPolicyLifecycle to screenPolicy", screenPolicyLifecycle, screenPolicy},
		{"screenPolicyLifecycleForm to screenPolicyLifecycle", screenPolicyLifecycleForm, screenPolicyLifecycle},
		{"screenPolicyAddRule to screenPolicyRules", screenPolicyAddRule, screenPolicyRules},
		{"screenPolicyEditRule to screenPolicyRules", screenPolicyEditRule, screenPolicyRules},
		{"screenVerifyRefForm to screenVerify", screenVerifyRefForm, screenVerify},
		{"screenVerifyMergeableForm to screenVerify", screenVerifyMergeableForm, screenVerify},
	}

	for _, tc := range escScreens {
		t.Run(tc.name, func(t *testing.T) {
			m.screen = tc.start
			updatedModel, _ := m.Update(tea.KeyMsg{Type: tea.KeyEsc})
			resModel := updatedModel.(model)
			assert.Equal(t, tc.expected, resModel.screen)
		})
	}
}

func TestUpdateErrorDialogKeyHandling(t *testing.T) {
	o := &options{
		readOnly:   false,
		targetRef:  "policy",
		signingKey: "dummy-key",
	}

	m := initialModel(context.Background(), o)
	m.openErrorDialog("Test Title", "Test Message")

	// 1. 'q' in error dialog quits
	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("q")})
	assert.NotNil(t, cmd, "q in error dialog")

	// 2. 'enter' in error dialog dismisses dialog
	updatedModel, _ := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	resModel := updatedModel.(model)
	assert.Nil(t, resModel.errorDialog, "after Enter")
}

func TestLogStreamingHelpers(t *testing.T) {
	// Test splitAndTrim
	parts := splitAndTrim("  a , b,c  ")
	assert.Equal(t, []string{"a", "b", "c"}, parts)

	// Test collectLogsCmd and drainLogChannel
	scanner := bufio.NewScanner(strings.NewReader("line1\nline2\n"))
	ch := make(chan string, 10)
	cmd := collectLogsCmd(scanner, ch)
	cmd() // execute goroutine logic synchronously

	lines := drainLogChannel(ch)
	assert.Equal(t, []string{"line1", "line2"}, lines)

	// Test logFlushTick
	tickCmd := logFlushTick(ch)
	assert.NotNil(t, tickCmd)
}
