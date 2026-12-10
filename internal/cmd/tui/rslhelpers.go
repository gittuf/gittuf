// Copyright The gittuf Authors
// SPDX-License-Identifier: Apache-2.0

package tui

import (
	"errors"
	"maps"
	"slices"
	"strings"

	"github.com/gittuf/gittuf/pkg/gitstore"
	"github.com/gittuf/gittuf/pkg/rsl"
)

const gittufRefPrefix = "refs/gittuf/"

type rslEntryKind string

const (
	rslKindReference   rslEntryKind = "reference"
	rslKindPropagation rslEntryKind = "propagation"
)

// rslAnnotation is an annotation entry attached to the entry it refers to.
type rslAnnotation struct {
	id           string
	number       uint64
	skip         bool
	message      string
	customFields map[string]string
}

// rslRow is one reference or propagation entry shown in the history screen,
// together with the annotations that refer to it.
type rslRow struct {
	id                 string
	kind               rslEntryKind
	refName            string
	targetID           string
	number             uint64
	upstreamRepository string
	upstreamEntryID    string
	customFields       map[string]string
	annotations        []rslAnnotation
}

// skippedBy returns the ID of the first annotation that marks the entry as
// skipped, or an empty string if no annotation does.
func (r rslRow) skippedBy() string {
	for _, a := range r.annotations {
		if a.skip {
			return a.id
		}
	}
	return ""
}

// rslReader walks the RSL from the latest entry to the first one, a page at a
// time. Annotation entries are newer than the entries they refer to, so by the
// time a walk reaches an entry, every annotation for it has been seen.
type rslReader struct {
	storer      gitstore.Storer
	started     bool
	done        bool
	next        rsl.Entry
	annotations map[string][]rslAnnotation
}

func newRSLReader(storer gitstore.Storer) *rslReader {
	return &rslReader{
		storer:      storer,
		annotations: map[string][]rslAnnotation{},
	}
}

// readPage returns up to limit reference or propagation entries, continuing
// from where the previous call stopped. It reports whether the first entry of
// the RSL has been reached.
func (r *rslReader) readPage(limit int) ([]rslRow, bool, error) {
	if !r.started {
		r.started = true
		latest, err := rsl.GetLatestEntry(r.storer)
		if err != nil {
			if errors.Is(err, rsl.ErrRSLEntryNotFound) {
				r.done = true
				return nil, true, nil
			}
			return nil, false, err
		}
		r.next = latest
	}

	rows := []rslRow{}
	for !r.done && len(rows) < limit {
		entry := r.next

		// Once the walk reaches an entry, no more annotations for it can
		// follow, so its annotations are taken out of the map.
		annotations := r.annotations[entry.GetID().String()]
		delete(r.annotations, entry.GetID().String())

		switch entry := entry.(type) {
		case *rsl.ReferenceEntry:
			rows = append(rows, rslRow{
				id:           entry.ID.String(),
				kind:         rslKindReference,
				refName:      entry.RefName,
				targetID:     entry.TargetID.String(),
				number:       entry.Number,
				customFields: maps.Clone(entry.CustomFields),
				annotations:  annotations,
			})
		case *rsl.PropagationEntry:
			rows = append(rows, rslRow{
				id:                 entry.ID.String(),
				kind:               rslKindPropagation,
				refName:            entry.RefName,
				targetID:           entry.TargetID.String(),
				number:             entry.Number,
				upstreamRepository: entry.UpstreamRepository,
				upstreamEntryID:    entry.UpstreamEntryID.String(),
				customFields:       maps.Clone(entry.CustomFields),
				annotations:        annotations,
			})
		case *rsl.AnnotationEntry:
			annotation := rslAnnotation{
				id:           entry.ID.String(),
				number:       entry.Number,
				skip:         entry.Skip,
				message:      entry.Message,
				customFields: maps.Clone(entry.CustomFields),
			}
			for _, targetID := range entry.RSLEntryIDs {
				r.annotations[targetID.String()] = append(r.annotations[targetID.String()], annotation)
			}
		}

		parent, err := rsl.GetParentForEntry(r.storer, entry)
		if err != nil {
			// Either the first entry was reached or the walk cannot go on.
			// In both cases, stop here so that a later call does not read
			// the current entry a second time.
			r.done = true
			r.next = nil
			if !errors.Is(err, rsl.ErrRSLEntryNotFound) {
				return rows, true, err
			}
			break
		}
		r.next = parent
	}

	return rows, r.done, nil
}

// rslFilter narrows the rows shown in the history screen.
type rslFilter struct {
	ref        string
	hideGittuf bool
}

func (f rslFilter) matches(row rslRow) bool {
	if f.hideGittuf && strings.HasPrefix(row.refName, gittufRefPrefix) {
		return false
	}
	return f.ref == "" || row.refName == f.ref
}

func (f rslFilter) apply(rows []rslRow) []rslRow {
	visible := []rslRow{}
	for _, row := range rows {
		if f.matches(row) {
			visible = append(visible, row)
		}
	}
	return visible
}

// rslRefs returns the sorted, distinct refs of rows. gittuf's own refs are
// left out when hideGittuf is set.
func rslRefs(rows []rslRow, hideGittuf bool) []string {
	seen := map[string]bool{}
	for _, row := range rows {
		if hideGittuf && strings.HasPrefix(row.refName, gittufRefPrefix) {
			continue
		}
		seen[row.refName] = true
	}
	return slices.Sorted(maps.Keys(seen))
}

// nextRefFilter returns the ref that follows current when cycling through
// refs. An empty string means all refs: the cycle goes from all refs, through
// each ref in order, and back to all refs.
func nextRefFilter(current string, refs []string) string {
	if len(refs) == 0 {
		return ""
	}
	if current == "" {
		return refs[0]
	}
	index := slices.Index(refs, current)
	if index < 0 || index == len(refs)-1 {
		return ""
	}
	return refs[index+1]
}

// shortID shortens a Git hash for list rows.
func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}
