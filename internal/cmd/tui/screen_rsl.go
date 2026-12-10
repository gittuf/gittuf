// Copyright The gittuf Authors
// SPDX-License-Identifier: Apache-2.0

package tui

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/charmbracelet/bubbles/list"
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/gittuf/gittuf/pkg/gitstore"
)

// rslPageSize is the number of reference and propagation entries read from
// the RSL at a time.
const rslPageSize = 50

// rslPageMsg carries a page of RSL entries read in the background.
type rslPageMsg struct {
	generation int
	rows       []rslRow
	done       bool
	err        error
}

// rslScreen lists the entries of the Reference State Log, newest first, and
// shows the details of a selected entry.
type rslScreen struct {
	reader     *rslReader
	generation int
	rows       []rslRow
	visible    []rslRow
	filter     rslFilter
	loading    bool
	done       bool
	list       list.Model
	detail     viewport.Model
	selected   *rslRow
}

func loadRSLPageCmd(reader *rslReader, generation, limit int) tea.Cmd {
	return func() tea.Msg {
		rows, done, err := reader.readPage(limit)
		return rslPageMsg{generation: generation, rows: rows, done: done, err: err}
	}
}

// open clears the screen and starts reading the RSL from its latest entry.
func (s *rslScreen) open(storer gitstore.Storer) tea.Cmd {
	s.generation++
	s.reader = newRSLReader(storer)
	s.rows = nil
	s.filter = rslFilter{}
	s.selected = nil
	s.done = false
	s.loading = true
	s.refreshList()
	s.list.Select(0)
	return loadRSLPageCmd(s.reader, s.generation, rslPageSize)
}

// loadMore reads the next page, unless a read is running or the first entry
// of the RSL has already been reached.
func (s *rslScreen) loadMore() tea.Cmd {
	if s.reader == nil || s.loading || s.done {
		return nil
	}
	s.loading = true
	return loadRSLPageCmd(s.reader, s.generation, rslPageSize)
}

// applyPage adds a page to the screen. Pages read for an earlier opening of
// the screen are dropped, and false is returned for them.
func (s *rslScreen) applyPage(msg rslPageMsg) bool {
	if msg.generation != s.generation {
		return false
	}
	s.loading = false
	s.done = msg.done
	s.rows = append(s.rows, msg.rows...)
	s.refreshList()
	return true
}

func (s *rslScreen) refreshList() {
	s.visible = s.filter.apply(s.rows)
	items := make([]list.Item, len(s.visible))
	for i, row := range s.visible {
		items[i] = item{
			title: fmt.Sprintf("#%d  %s", row.number, row.refName),
			desc:  rslRowDescription(row),
		}
	}
	s.list.SetItems(items)
}

func (s *rslScreen) cycleRefFilter() {
	s.filter.ref = nextRefFilter(s.filter.ref, rslRefs(s.rows, s.filter.hideGittuf))
	s.refreshList()
	s.list.Select(0)
}

func (s *rslScreen) toggleGittufRefs() {
	s.filter.hideGittuf = !s.filter.hideGittuf
	if s.filter.hideGittuf && strings.HasPrefix(s.filter.ref, gittufRefPrefix) {
		s.filter.ref = ""
	}
	s.refreshList()
	s.list.Select(0)
}

func (s *rslScreen) selectedRow() (rslRow, bool) {
	index := s.list.Index()
	if index < 0 || index >= len(s.visible) {
		return rslRow{}, false
	}
	return s.visible[index], true
}

func (s *rslScreen) openDetail(row rslRow, width, height int) {
	s.selected = &row
	s.detail = viewport.New(0, 0)
	s.resize(width, height)
}

// resize fits the list and the detail view to the content area of the
// screen. The list loses two lines to the status line above it.
func (s *rslScreen) resize(width, height int) {
	listHeight := height - 2
	if listHeight < 0 {
		listHeight = 0
	}
	s.list.SetSize(width, listHeight)

	if s.selected == nil {
		return
	}
	s.detail.Width = width
	s.detail.Height = height
	s.detail.SetContent(renderRSLEntryDetail(*s.selected, width))
}

func (s *rslScreen) Update(msg tea.Msg, m *model) (tea.Model, tea.Cmd) {
	var cmd tea.Cmd

	if m.screen == screenRSLDetail {
		s.detail, cmd = s.detail.Update(msg)
		return *m, cmd
	}

	if keyMsg, ok := msg.(tea.KeyMsg); ok {
		switch keyMsg.String() {
		case "enter":
			if row, ok := s.selectedRow(); ok {
				width, height := contentSize(m)
				s.openDetail(row, width, height)
				m.screen = screenRSLDetail
			}
			return *m, nil
		case "f":
			s.cycleRefFilter()
			return *m, nil
		case "g":
			s.toggleGittufRefs()
			return *m, nil
		case "m":
			return *m, s.loadMore()
		}
	}

	s.list, cmd = s.list.Update(msg)
	return *m, cmd
}

func (s *rslScreen) View(m *model) string {
	if m.screen == screenRSLDetail {
		hints := "\n" + renderStyledHelp([][2]string{
			{"↑ ↓", "scroll"},
			{"h", "help"},
			{"esc", "back"},
			{"q", "quit"},
		})
		return m.renderScreen("Home › History › Entry", s.detail.View(), hints)
	}

	width, _ := contentSize(m)
	return m.renderScreen("Home › History", s.statusLine(width)+"\n\n"+s.listContent(m), s.hints())
}

// statusLine summarizes the loaded entries and the filter on one line, cut to
// width so that it never wraps and pushes the screen down.
func (s *rslScreen) statusLine(width int) string {
	ref := "all"
	if s.filter.ref != "" {
		ref = s.filter.ref
	}
	gittufRefs := "shown"
	if s.filter.hideGittuf {
		gittufRefs = "hidden"
	}
	progress := "end of log"
	switch {
	case s.loading:
		progress = "reading..."
	case !s.done:
		progress = "more with 'm'"
	}

	style := lipgloss.NewStyle().Foreground(lipgloss.Color(colorSubtext))
	if width > 0 {
		style = style.MaxWidth(width)
	}
	return style.Render(fmt.Sprintf(
		"%d of %d entries · ref: %s · gittuf refs: %s · %s",
		len(s.visible), len(s.rows), ref, gittufRefs, progress,
	))
}

func (s *rslScreen) listContent(m *model) string {
	if len(s.visible) > 0 {
		return s.list.View()
	}

	var title, desc string
	switch {
	case s.loading:
		title = "Reading the Reference State Log..."
	case len(s.rows) == 0:
		title = "No RSL entries recorded yet."
		desc = "Entries are added by 'gittuf rsl record <ref>' and when policy changes are applied."
	case !s.done:
		title = "No loaded entries match the filter."
		desc = "Press 'm' to load more entries."
	default:
		title = "No entries match the filter."
		desc = "Press 'f' or 'g' to change the filter."
	}

	content := lipgloss.NewStyle().Foreground(lipgloss.Color(colorRegularText)).Bold(true).Render(title)
	if desc != "" {
		content = lipgloss.JoinVertical(lipgloss.Center, content, "",
			lipgloss.NewStyle().Foreground(lipgloss.Color(colorSubtext)).Render(desc))
	}

	width, height := contentSize(m)
	return lipgloss.Place(width, height-2, lipgloss.Center, lipgloss.Center, content)
}

func (s *rslScreen) hints() string {
	keys := [][2]string{
		{"enter", "details"},
		{"f", "ref filter"},
		{"g", "gittuf refs"},
	}
	if !s.done {
		keys = append(keys, [2]string{"m", "more"})
	}
	keys = append(keys,
		[2]string{"h", "help"},
		[2]string{"esc", "back"},
		[2]string{"q", "quit"},
	)
	return "\n" + renderStyledHelp(keys)
}

// contentSize returns the width and height inside the screen box of a screen
// with a one-line hint bar. It follows renderScreen: the status bar, margins,
// border and hint bar take nine lines, and the footer and error message take
// the lines they need.
func contentSize(m *model) (int, int) {
	width := m.width - 8
	if width < 0 {
		width = 0
	}

	height := m.height - 9
	if footer := renderFooterBox(*m); footer != "" {
		height -= strings.Count(footer, "\n") + 1
	}
	if errorMsg := renderErrorMsg(m.errorMsg); errorMsg != "" {
		height -= strings.Count(errorMsg, "\n") + 1
	}
	if height < 0 {
		height = 0
	}
	return width, height
}

// rslRowDescription returns the second line of a row in the entry list.
func rslRowDescription(row rslRow) string {
	desc := "target " + shortID(row.targetID)
	if row.kind == rslKindPropagation {
		desc = fmt.Sprintf("propagated from %s, %s", row.upstreamRepository, desc)
	}

	switch {
	case row.skippedBy() != "":
		desc += " · skipped"
	case len(row.annotations) == 1:
		desc += " · 1 annotation"
	case len(row.annotations) > 1:
		desc += fmt.Sprintf(" · %d annotations", len(row.annotations))
	}
	return desc
}

// renderRSLEntryDetail returns the full details of an entry and its
// annotations. A positive width wraps long lines.
func renderRSLEntryDetail(row rslRow, width int) string {
	labelStyle := lipgloss.NewStyle().Foreground(lipgloss.Color(colorSubtext))
	sectionStyle := lipgloss.NewStyle().Foreground(lipgloss.Color(colorFocus)).Bold(true)
	warnStyle := lipgloss.NewStyle().Foreground(lipgloss.Color(colorReadOnly))

	var b strings.Builder
	field := func(indent, name, value string) {
		fmt.Fprintf(&b, "%s%s %s\n", indent, labelStyle.Render(fmt.Sprintf("%-15s", name+":")), value)
	}

	kind := "Reference entry"
	if row.kind == rslKindPropagation {
		kind = "Propagation entry"
	}
	field("", "Entry", row.id)
	field("", "Type", kind)
	field("", "Ref", row.refName)
	field("", "Target", row.targetID)
	field("", "Number", strconv.FormatUint(row.number, 10))
	if row.kind == rslKindPropagation {
		field("", "Upstream repo", row.upstreamRepository)
		field("", "Upstream entry", row.upstreamEntryID)
	}

	if annotationID := row.skippedBy(); annotationID != "" {
		b.WriteString("\n" + warnStyle.Render(fmt.Sprintf(
			"Skipped: annotation %s marks this entry to be skipped, so gittuf skips it during verification.",
			shortID(annotationID),
		)) + "\n")
	}

	writeRSLCustomFields(&b, row.customFields, "", labelStyle)

	b.WriteString("\n" + sectionStyle.Render(fmt.Sprintf("Annotations (%d)", len(row.annotations))) + "\n")
	if len(row.annotations) == 0 {
		b.WriteString("  None\n")
	}
	for _, annotation := range row.annotations {
		b.WriteString("\n")
		field("  ", "Annotation", annotation.id)
		field("  ", "Number", strconv.FormatUint(annotation.number, 10))
		skip := "no"
		if annotation.skip {
			skip = "yes"
		}
		field("  ", "Skip", skip)
		writeRSLCustomFields(&b, annotation.customFields, "  ", labelStyle)
		if annotation.message != "" {
			b.WriteString("  " + labelStyle.Render("Message:") + "\n")
			for _, line := range strings.Split(strings.TrimRight(annotation.message, "\n"), "\n") {
				b.WriteString("    " + line + "\n")
			}
		}
	}

	content := strings.TrimRight(b.String(), "\n")
	if width > 0 {
		content = lipgloss.NewStyle().Width(width).Render(content)
	}
	return content
}

// writeRSLCustomFields writes custom fields sorted by key. They are labelled
// as advisory since gittuf never uses them during verification.
func writeRSLCustomFields(b *strings.Builder, fields map[string]string, indent string, labelStyle lipgloss.Style) {
	if len(fields) == 0 {
		return
	}
	b.WriteString(indent + labelStyle.Render("Custom fields (advisory, not used in verification):") + "\n")
	for _, key := range slices.Sorted(maps.Keys(fields)) {
		fmt.Fprintf(b, "%s  %s: %s\n", indent, key, fields[key])
	}
}
