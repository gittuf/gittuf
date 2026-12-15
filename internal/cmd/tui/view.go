// Copyright The gittuf Authors
// SPDX-License-Identifier: Apache-2.0

package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/bubbles/list"
	"github.com/charmbracelet/lipgloss"
)

const (
	colorRegularText = "#FFFFFF"
	colorFocus       = "#007AFF"
	colorAccent      = "#007AFF"
	colorBorder      = "#1E3A5F"
	colorBlur        = "#A0A0A0"
	colorFooter      = "#007AFF"
	colorSubtext     = "#A0A0A0"
	colorErrorMsg    = "#FF5252"
	colorSuccessMsg  = "#4CAF50"
	colorStatusBg    = "#1A1A2E"
	colorEditMode    = "#007AFF"
	colorReadOnly    = "#FF6B6B"
	colorHelpKeyBg   = "#2A2A3E"
)

var (
	titleStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color(colorAccent)).
			Padding(0, 2).
			MarginTop(1).
			Bold(true)

	itemStyle = lipgloss.NewStyle().
			PaddingLeft(4).
			Foreground(lipgloss.Color(colorRegularText))

	selectedItemStyle = lipgloss.NewStyle().
				PaddingLeft(4).
				Foreground(lipgloss.Color("#FFFFFF")).
				Background(lipgloss.Color(colorFocus)).
				Bold(true)

	focusedStyle = lipgloss.NewStyle().
			PaddingLeft(4)

	blurredStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color(colorBlur))

	cursorStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color(colorAccent))

	statusTitleStyle = lipgloss.NewStyle().
				Foreground(lipgloss.Color(colorAccent)).
				Background(lipgloss.Color(colorStatusBg)).
				Bold(true).
				Padding(0, 1)

	statusScreenStyle = lipgloss.NewStyle().
				Foreground(lipgloss.Color(colorBlur)).
				Background(lipgloss.Color(colorStatusBg)).
				Padding(0, 1)

	statusEditModeStyle = lipgloss.NewStyle().
				Background(lipgloss.Color(colorEditMode)).
				Foreground(lipgloss.Color("#FFFFFF")).
				Padding(0, 1).
				Bold(true)

	statusReadOnlyStyle = lipgloss.NewStyle().
				Background(lipgloss.Color(colorReadOnly)).
				Foreground(lipgloss.Color("#FFFFFF")).
				Padding(0, 1).
				Bold(true)

	statusSetupStyle = lipgloss.NewStyle().
				Background(lipgloss.Color("#2ea043")).
				Foreground(lipgloss.Color("#FFFFFF")).
				Padding(0, 1).
				Bold(true)

	// Screen box — border around the content
	screenBoxStyle = lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(lipgloss.Color(colorBorder)).
			Padding(0, 1)

	// Help bar key and description styles
	helpKeyStyle = lipgloss.NewStyle().
			Background(lipgloss.Color(colorHelpKeyBg)).
			Foreground(lipgloss.Color(colorAccent)).
			Padding(0, 1)

	helpDescStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color(colorBlur)).
			Padding(0, 1)

	errorDialogStyle = lipgloss.NewStyle().
				Border(lipgloss.RoundedBorder()).
				BorderForeground(lipgloss.Color(colorErrorMsg)).
				Background(lipgloss.Color(colorStatusBg)).
				Padding(1, 2)

	successStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color(colorSuccessMsg)).
			Bold(true)
)

// renderWithMargin wraps content in the standard margin used by all screens.
func renderWithMargin(content string) string {
	return lipgloss.NewStyle().Margin(1, 2).Render(content)
}

// isSuccessMessage returns true if the footer text indicates a successful operation.
func isSuccessMessage(text string) bool {
	if text == "" {
		return false
	}
	lower := strings.ToLower(text)
	if strings.HasPrefix(text, "✓") || strings.HasPrefix(text, "✔") {
		return true
	}
	if strings.Contains(lower, "successfully") || strings.Contains(lower, "successful") {
		return true
	}
	if strings.HasSuffix(text, "!") && !strings.Contains(lower, "error") && !strings.Contains(lower, "fail") && !strings.Contains(lower, "read-only") {
		return true
	}
	return false
}

// renderFooter returns the footer text styled in green for success or blue for standard info.
func renderFooter(text string) string {
	if text == "" {
		return ""
	}
	if isSuccessMessage(text) {
		formattedText := text
		if !strings.HasPrefix(formattedText, "✓") && !strings.HasPrefix(formattedText, "✔") {
			formattedText = "✓ " + formattedText
		}
		return successStyle.Render(formattedText)
	}
	return lipgloss.NewStyle().Foreground(lipgloss.Color(colorFooter)).Render(text)
}

// renderFooterBox wraps the footer in a rich info box if the user requests help in read-only mode.
func renderFooterBox(m model) string {
	baseFooter := renderFooter(m.footer)
	var signerNotice string

	if m.signerError != "" {
		signerNoticeWidth := m.width - 6
		if signerNoticeWidth < 20 {
			signerNoticeWidth = 20
		}
		wrappedErr := lipgloss.NewStyle().Width(signerNoticeWidth).Render("Notice: " + m.signerError)
		signerNotice = lipgloss.NewStyle().Foreground(lipgloss.Color(colorBlur)).Italic(true).Render(wrappedErr)
	}

	if m.readOnly && m.showHelp {
		box := lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(lipgloss.Color(colorReadOnly)).
			Padding(1, 2).
			MarginTop(1)

		title := lipgloss.NewStyle().Foreground(lipgloss.Color(colorReadOnly)).Bold(true).Render("Read-only mode")
		explainWidth := m.width - 10
		if explainWidth < 20 {
			explainWidth = 20
		}
		explain := lipgloss.NewStyle().Foreground(lipgloss.Color(colorRegularText)).Width(explainWidth).Render("You are currently in read-only mode.")
		if m.signerError != "" {
			explain = lipgloss.NewStyle().Foreground(lipgloss.Color(colorRegularText)).Width(explainWidth).Render(m.signerError)
		}
		tip := lipgloss.NewStyle().Foreground(lipgloss.Color(colorFocus)).Render("Tip: You can still use the TUI to navigate and view all rules.")
		fix := lipgloss.NewStyle().Foreground(lipgloss.Color(colorSubtext)).Render("Fix steps:\n  - Run: " + lipgloss.NewStyle().Foreground(lipgloss.Color(colorFocus)).Bold(true).Render("gittuf trust init") + "\n  - Ensure your GPG/SSH/Fulcio key is correctly configured in Git")

		inner := lipgloss.JoinVertical(lipgloss.Left, title, "", explain, tip, "", fix, "", baseFooter)
		return box.Render(inner)
	}

	if signerNotice != "" {
		// The status bar already shows the "Read-only" badge, so the footer text
		// is redundant here. Use a double newline so there is one clear blank line
		// of breathing room between the help key bar and the notice.
		return "\n\n" + signerNotice
	}

	return baseFooter
}

func renderErrorMsg(text string) string {
	if text == "" {
		return ""
	}
	return "\n" + lipgloss.NewStyle().Foreground(lipgloss.Color(colorErrorMsg)).Render(text)
}

func renderErrorDialog(m model) string {
	if m.errorDialog == nil {
		return ""
	}

	width := m.width - 12
	if width > 72 {
		width = 72
	}
	if width < 24 {
		width = 24
	}

	title := lipgloss.NewStyle().
		Foreground(lipgloss.Color(colorErrorMsg)).
		Bold(true).
		Render(m.errorDialog.title)
	message := lipgloss.NewStyle().
		Foreground(lipgloss.Color(colorRegularText)).
		Render(m.errorDialog.message)
	hint := lipgloss.NewStyle().
		Foreground(lipgloss.Color(colorSubtext)).
		Render("Press Enter or Esc to close.")

	return errorDialogStyle.Width(width).Render(
		lipgloss.JoinVertical(lipgloss.Left, title, "", message, "", hint),
	)
}

func renderPopupDialog(m model) string {
	if m.showDiffOverlay {
		return renderDiffOverlay(m)
	}
	if m.showSetupWizard {
		return renderSetupWizardDialog(m)
	}
	dialog := renderErrorDialog(m)
	if dialog == "" {
		return ""
	}

	return dialog
}

func renderDiffOverlay(m model) string {
	if !m.showDiffOverlay {
		return ""
	}

	h, v := lipgloss.NewStyle().Margin(1, 2).GetFrameSize()
	availableWidth := m.width - h - 4
	availableHeight := m.height - v - 6

	w := availableWidth - 6
	if w > 74 {
		w = 74
	}
	if w < 28 {
		w = 28
	}

	vh := availableHeight - 6
	if vh < 4 {
		vh = 4
	}

	m.diffViewport.Width = w
	m.diffViewport.Height = vh

	title := lipgloss.NewStyle().
		Foreground(lipgloss.Color(colorFocus)).
		Bold(true).
		Render("Staged Policy & Trust Changes (Diff)")

	content := lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(lipgloss.Color(colorFocus)).
		Padding(1, 2).
		Width(w).
		Render(lipgloss.JoinVertical(lipgloss.Left,
			title,
			"",
			m.diffViewport.View(),
			"",
			lipgloss.NewStyle().Foreground(lipgloss.Color(colorSubtext)).Render("Press Esc or 'v' to close • Arrow keys to scroll"),
		))

	return content
}

// renderStatusBar renders the top status bar showing screen name and current mode.
func renderStatusBar(screenName string, readOnly bool, width int, modeTagOverride ...string) string {
	if width == 0 {
		width = 80
	}
	title := statusTitleStyle.Render("gittuf")
	screen := statusScreenStyle.Render("› " + screenName)
	left := lipgloss.JoinHorizontal(lipgloss.Top, title, screen)

	var modeTag string
	switch {
	case len(modeTagOverride) > 0 && modeTagOverride[0] != "":
		modeTag = modeTagOverride[0]
	case readOnly:
		modeTag = statusReadOnlyStyle.Render(" Read-only ")
	default:
		modeTag = statusEditModeStyle.Render(" Edit Mode ")
	}

	// Calculate remaining space for the gap. bar has Padding(0, 1) = 2 chars total.
	gapWidth := width - lipgloss.Width(left) - lipgloss.Width(modeTag) - 2
	if gapWidth < 0 {
		gapWidth = 0
	}

	gap := lipgloss.NewStyle().
		Background(lipgloss.Color(colorStatusBg)).
		Width(gapWidth).
		Render("")

	return lipgloss.NewStyle().
		Background(lipgloss.Color(colorStatusBg)).
		Foreground(lipgloss.Color(colorRegularText)).
		Padding(0, 1).
		Width(width).
		Render(lipgloss.JoinHorizontal(lipgloss.Top, left, gap, modeTag))
}

// renderHelpKey renders a single styled key + description pair.
func renderHelpKey(key, desc string) string {
	return helpKeyStyle.Render(key) + helpDescStyle.Render(desc)
}

// renderStyledHelp formats keybinding pairs into a single horizontal help bar.
func renderStyledHelp(keys [][2]string) string {
	var parts []string
	for _, pair := range keys {
		parts = append(parts, renderHelpKey(pair[0], pair[1]))
	}
	return strings.Join(parts, " ")
}

// renderActionHints returns the consistent action hints requested for the bottom of screens.
func renderActionHints(readOnly bool) string {
	if readOnly {
		return "\n" + renderStyledHelp([][2]string{
			{"v", "review diff"},
			{"h", "help"},
			{"esc", "back"},
			{"q", "quit"},
		})
	}
	return "\n" + renderStyledHelp([][2]string{
		{"a", "add"},
		{"e", "edit"},
		{"d", "delete"},
		{"v", "review diff"},
		{"h", "help"},
		{"esc", "back"},
		{"q", "quit"},
	})
}

// renderDeleteOverlay renders the delete confirmation prompt.
func renderDeleteOverlay(target string) string {
	return lipgloss.NewStyle().
		Foreground(lipgloss.Color("#FF0000")).
		Bold(true).
		Render(fmt.Sprintf("Delete rule %q? [y/n]", target))
}

// renderScreen provides unified boilerplate layout containing the title, central visual box, and footers.
func (m model) renderScreen(title string, listContent string, overlays string) string {
	h, v := lipgloss.NewStyle().Margin(1, 2).GetFrameSize()

	boxWidth := m.width - h - 2
	if boxWidth < 0 {
		boxWidth = 0
	}

	// When diff overlay or setup wizard is active, adjust bottom action hints.
	effectiveOverlays := overlays
	if m.showDiffOverlay {
		effectiveOverlays = ""
	} else if m.showSetupWizard {
		var helpPairs [][2]string
		switch m.setupWizard.step {
		case wizardStepError:
			helpPairs = [][2]string{{"enter", "retry"}, {"esc", "skip to read-only"}, {"q", "quit"}}
		case wizardStepComplete:
			helpPairs = [][2]string{{"enter", "open TUI"}, {"q", "quit"}}
		case wizardStepCustomKeyInput, wizardStepPrincipal, wizardStepBranch:
			helpPairs = [][2]string{{"enter", "confirm"}, {"esc", "back"}}
		case wizardStepKey:
			helpPairs = [][2]string{{"enter", "select"}, {"↑/↓", "navigate"}, {"esc", "back"}}
		default:
			helpPairs = [][2]string{{"enter", "begin setup"}, {"esc", "skip to read-only"}, {"q", "quit"}}
		}
		effectiveOverlays = "\n" + renderStyledHelp(helpPairs)
	}

	bottomHeight := 1
	if effectiveOverlays != "" {
		bottomHeight += strings.Count(effectiveOverlays, "\n") + 1
	}
	footerBox := renderFooterBox(m)
	if m.showSetupWizard {
		footerBox = ""
	}
	if footerBox != "" {
		bottomHeight += strings.Count(footerBox, "\n") + 1
	}
	errorMsg := renderErrorMsg(m.errorMsg)
	if errorMsg != "" {
		bottomHeight += strings.Count(errorMsg, "\n") + 1
	}

	boxHeight := m.height - v - 4 - bottomHeight
	if boxHeight < 0 {
		boxHeight = 0
	}

	contentBody := listContent
	if dialog := renderPopupDialog(m); dialog != "" {
		contentBody = lipgloss.Place(boxWidth-2, boxHeight, lipgloss.Center, lipgloss.Center, dialog)
	}

	content := screenBoxStyle.Width(boxWidth).Height(boxHeight).Render(contentBody)

	errMsg := ""
	if m.errorMsg != "" {
		errMsg = "\n" + renderErrorMsg(m.errorMsg)
	}

	footerContent := ""
	if footerBox != "" {
		footerContent = "\n" + footerBox
	}

	statusBarTitle := title
	var modeTagOverride string
	if m.showSetupWizard {
		statusBarTitle = "Setup"
		modeTagOverride = statusSetupStyle.Render(" Setup ")
	}

	return lipgloss.JoinVertical(lipgloss.Left,
		renderStatusBar(statusBarTitle, m.readOnly, m.width, modeTagOverride),
		renderWithMargin(
			content+"\n"+
				effectiveOverlays+
				footerContent+
				errMsg,
		),
	)
}

// renderListOrEmpty generates dynamic content evaluating array length against fallback empty states.
func (m model) renderListOrEmpty(l list.Model, length int, emptyTitleText, itemNoun string) string {
	if length > 0 {
		return l.View()
	}

	if itemNoun == "" {
		itemNoun = "item"
	}

	h, v := lipgloss.NewStyle().Margin(1, 2).GetFrameSize()

	emptyTitle := lipgloss.NewStyle().Foreground(lipgloss.Color(colorRegularText)).Bold(true).Render(emptyTitleText)
	emptyState := emptyTitle
	if !m.readOnly {
		emptyDesc := lipgloss.NewStyle().Foreground(lipgloss.Color(colorSubtext)).Render(
			fmt.Sprintf("Get started by adding your first %s.\n\nPress 'a' to add %s", itemNoun, itemNoun),
		)
		emptyState = lipgloss.JoinVertical(lipgloss.Center, emptyTitle, "\n", emptyDesc)
	}

	boxWidth := m.width - h - 2
	heightOffset := 8
	if m.readOnly {
		heightOffset = 10
		if m.signerError != "" {
			heightOffset = 12
		}
	}
	boxHeight := m.height - v - heightOffset
	if boxWidth < 0 {
		boxWidth = 0
	}
	if boxHeight < 0 {
		boxHeight = 0
	}

	return lipgloss.Place(boxWidth, boxHeight, lipgloss.Center, lipgloss.Center, emptyState)
}

// View renders the TUI.
func (m model) View() string {
	if m.width == 0 || m.height == 0 {
		return m.spinner.View() + " Loading TUI...\n"
	}

	if m.verifying {
		content := lipgloss.JoinVertical(lipgloss.Left,
			m.spinner.View()+" "+m.loadingMsg,
			"",
			lipgloss.NewStyle().
				Border(lipgloss.RoundedBorder()).
				Width(m.logViewport.Width).
				Height(m.logViewport.Height).
				Render(m.logViewport.View()),
		)
		return renderWithMargin(
			titleStyle.Render("gittuf TUI") + "\n\n" + content,
		)
	}

	// Diff overlay takes over the full screen below the status bar.
	// We determine the current screen's title to keep the status bar correct.
	if m.showDiffOverlay {
		screenTitle := m.currentScreenTitle()
		statusBar := renderStatusBar(screenTitle, m.readOnly, m.width)
		// Height available below status bar (1 row) minus margin (2 rows top+bottom)
		overlayHeight := m.height - 3
		if overlayHeight < 6 {
			overlayHeight = 6
		}
		overlayWidth := m.width - 6
		if overlayWidth > 76 {
			overlayWidth = 76
		}
		if overlayWidth < 28 {
			overlayWidth = 28
		}
		// viewport fits inside the box: subtract border(2) + padding(2) + title(1) + blank(1) + hint(1) + blank(1) = 8
		vpHeight := overlayHeight - 8
		if vpHeight < 2 {
			vpHeight = 2
		}
		m.diffViewport.Width = overlayWidth - 4
		m.diffViewport.Height = vpHeight

		title := lipgloss.NewStyle().
			Foreground(lipgloss.Color(colorFocus)).
			Bold(true).
			Render("Staged Policy & Trust Changes (Diff)")

		overlayBox := lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(lipgloss.Color(colorFocus)).
			Padding(1, 2).
			Width(overlayWidth).
			Height(overlayHeight).
			Render(lipgloss.JoinVertical(lipgloss.Left,
				title,
				"",
				m.diffViewport.View(),
				"",
				lipgloss.NewStyle().Foreground(lipgloss.Color(colorSubtext)).Render("Press Esc or 'v' to close • Arrow keys to scroll"),
			))

		centeredOverlay := lipgloss.Place(m.width, overlayHeight, lipgloss.Center, lipgloss.Top, overlayBox)

		return lipgloss.JoinVertical(lipgloss.Left,
			statusBar,
			centeredOverlay,
		)
	}

	var view string

	switch m.screen {
	case screenLoading:
		if m.errorMsg != "" {
			view = renderWithMargin(
				titleStyle.Render("gittuf TUI") + "\n\n" +
					renderErrorMsg(m.errorMsg) + "\n\n" +
					lipgloss.NewStyle().Foreground(lipgloss.Color(colorBlur)).Render("Press Q or Ctrl+C to quit."),
			)
			break
		}
		view = renderWithMargin(
			titleStyle.Render("gittuf TUI") + "\n\n" +
				m.spinner.View() + " Loading, please wait...\n",
		)

	case screenChoice:
		view = m.homeScreen.View(&m)

	case screenPolicy:
		view = m.policyScreen.View(&m)

	case screenPolicyLifecycle, screenPolicyLifecycleForm:
		view = m.policyLifecycleScreen.View(&m)

	case screenTrust:
		view = m.trustScreen.View(&m)

	case screenPolicyRules:
		view = m.policyRulesScreen.View(&m)

	case screenTrustGlobalRules, screenTrustAddGlobalRule, screenTrustEditGlobalRule:
		view = m.trustGlobalRulesScreen.View(&m)

	case screenTrustKeysThresholds, screenTrustKeyForm, screenTrustThresholdForm:
		return m.trustKeysScreen.View(&m)

	case screenPolicyPrincipals:
		view = m.policyPrincipalsScreen.View(&m)

	case screenPolicyPrincipalsForm:
		view = m.policyPrincipalsFormScreen.View(&m)

	case screenTrustLifecycle:
		return m.trustLifecycleScreen.View(&m)

	case screenTrustPropagation, screenTrustAddPropagationForm, screenTrustUpdatePropagationForm, screenTrustRemovePropagationForm:
		return m.trustPropagationScreen.View(&m)

	case screenTrustGitHubApp, screenTrustAddGitHubAppForm, screenTrustGitHubAppActionForm:
		return m.trustGitHubAppScreen.View(&m)

	case screenTrustRepoNetwork, screenTrustRepoForm, screenTrustRepoLocationForm:
		return m.trustRepoNetworkScreen.View(&m)

	case screenPolicyAddRule, screenPolicyEditRule:
		view = m.policyRulesScreen.View(&m)

	case screenHelp:
		view = m.helpScreen.View(&m)

	case screenVerify:
		return m.verifyScreen.View(&m)

	case screenVerifyRefForm:
		return m.verifyRefScreen.View(&m)

	case screenVerifyMergeableForm:
		return m.verifyMergeableScreen.View(&m)

	default:
		view = "Unknown screen"
	}

	return view
}
