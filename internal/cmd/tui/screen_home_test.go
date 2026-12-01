// Copyright The gittuf Authors
// SPDX-License-Identifier: Apache-2.0

package tui

import (
	"context"
	"testing"

	"github.com/charmbracelet/bubbles/list"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/gittuf/gittuf/internal/cmd/policy/persistent"
	"github.com/stretchr/testify/assert"
)

func TestHomeScreenMenuSelections(t *testing.T) {
	o := &options{
		readOnly:  false,
		targetRef: "policy",
		p:         &persistent.Options{SigningKey: "dummy-key"},
	}

	m := initialModel(context.Background(), o)
	s := &m.homeScreen
	m.screen = screenChoice

	// 1. Select Policy
	s.choiceList = list.New([]list.Item{item{title: "Policy"}}, list.NewDefaultDelegate(), 80, 20)
	updatedModel, _ := s.Update(tea.KeyMsg{Type: tea.KeyEnter}, &m)
	resModel := updatedModel.(model)
	assert.Equal(t, screenPolicy, resModel.screen)

	// 2. Select Trust
	s.choiceList = list.New([]list.Item{item{title: "Trust"}}, list.NewDefaultDelegate(), 80, 20)
	updatedModel, _ = s.Update(tea.KeyMsg{Type: tea.KeyEnter}, &m)
	resModel = updatedModel.(model)
	assert.Equal(t, screenTrust, resModel.screen)

	// 3. Select Verify
	s.choiceList = list.New([]list.Item{item{title: "Verify"}}, list.NewDefaultDelegate(), 80, 20)
	updatedModel, _ = s.Update(tea.KeyMsg{Type: tea.KeyEnter}, &m)
	resModel = updatedModel.(model)
	assert.Equal(t, screenVerify, resModel.screen)
}

func TestHomeScreenViewRendering(t *testing.T) {
	o := &options{
		readOnly:  false,
		targetRef: "policy",
		p:         &persistent.Options{SigningKey: "dummy-key"},
	}

	m := initialModel(context.Background(), o)
	s := &m.homeScreen

	viewStr := s.View(&m)
	assert.Contains(t, viewStr, "Home")
}
