// Copyright The gittuf Authors
// SPDX-License-Identifier: Apache-2.0

package display

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"slices"
	"strings"

	"github.com/gittuf/gittuf/internal/common/set"
	"github.com/gittuf/gittuf/pkg/gitstore"
	"github.com/gittuf/gittuf/pkg/rsl"
)

type options struct {
	refs *set.Set[string]
}

type Option func(*options)

func WithReferences(refs []string) Option {
	return func(o *options) {
		o.refs = set.NewSetFromItems(refs...)
	}
}

// RSLLog implements the display function for `gittuf rsl log`.
func RSLLog(repo gitstore.Storer, writer io.WriteCloser, opts ...Option) error {
	defer writer.Close() //nolint:errcheck

	options := &options{refs: set.NewSet[string]()}
	for _, fn := range opts {
		fn(options)
	}

	annotationsMap := make(map[string][]*rsl.AnnotationEntry)

	iteratorEntry, err := rsl.GetLatestEntry(repo)
	if err != nil {
		return err
	}

	for {
		hasParent := true // assume an entry has a parent
		parentEntry, err := rsl.GetParentForEntry(repo, iteratorEntry)
		if err != nil {
			if !errors.Is(err, rsl.ErrRSLEntryNotFound) {
				return err
			}

			// only reachable when err is ErrRSLEntryNotFound
			// Now we know the iteratorEntry does not have a parent
			hasParent = false
		}

		switch iteratorEntry := iteratorEntry.(type) {
		case *rsl.ReferenceEntry:
			if options.refs.Len() != 0 && !options.refs.Has(iteratorEntry.RefName) {
				// Skip this entry if it's not for the specified ref. Note that
				// we still want to track annotation entries for this entry (if
				// there are any) since they may apply to other entries that we
				// do want to display.
				slog.Debug("Skipping reference entry since it is for ref", "entryID", iteratorEntry.ID.String(), "refName", iteratorEntry.RefName)
				break
			}

			slog.Debug("Writing reference entry", "entryID", iteratorEntry.ID.String())
			if err := writeRSLReferenceEntry(writer, iteratorEntry, annotationsMap[iteratorEntry.ID.String()], hasParent); err != nil {
				// We return nil here to avoid noisy output when the writer is
				// unexpectedly closed, such as by killing the pager
				return nil
			}
		case *rsl.AnnotationEntry:
			slog.Debug("Tracking annotation entry", "entryID", iteratorEntry.ID.String())
			for _, targetID := range iteratorEntry.RSLEntryIDs {
				targetIDString := targetID.String()

				if _, has := annotationsMap[targetIDString]; !has {
					annotationsMap[targetIDString] = []*rsl.AnnotationEntry{}
				}

				annotationsMap[targetIDString] = append(annotationsMap[targetIDString], iteratorEntry)
			}

		case *rsl.PropagationEntry:
			if options.refs.Len() != 0 && !options.refs.Has(iteratorEntry.RefName) {
				// Skip this entry if it's not for the specified ref. Note that
				// we still want to track annotation entries for this entry (if
				// there are any) since they may apply to other entries that we
				// do want to display.
				slog.Debug("Skipping propagation entry since it is for ref", "entryID", iteratorEntry.ID.String(), "refName", iteratorEntry.RefName)
				break
			}

			slog.Debug("Writing propagation entry", "entryID", iteratorEntry.ID.String())
			if err := writeRSLPropagationEntry(writer, iteratorEntry, annotationsMap[iteratorEntry.ID.String()], hasParent); err != nil {
				// We return nil here to avoid noisy output when
				// the writer is unexpectedly closed, such as by
				// killing the pager
				return nil
			}
		}

		if !hasParent {
			// We're done
			return nil
		}

		iteratorEntry = parentEntry
	}
}

// writeRSLReferenceEntry prepares the output for the given entry and its
// annotations. It then writes the output to the provided writer. If hasParent
// is false, then the prepared output for the entry has a single trailing
// newline. Otherwise, an additional newline is added to separate entries from
// one another.
func writeRSLReferenceEntry(writer io.WriteCloser, entry *rsl.ReferenceEntry, annotations []*rsl.AnnotationEntry, hasParent bool) error {
	/* Output format:
	   entry <entryID> (skipped)

	     Ref:    <refName>
	     Target: <targetID>
	     Number: <number>
	     Custom Fields:
	       <key>: <value>

	       Annotation ID: <annotationID>
	       Skip:          <yes/no>
	       Number:        <number>
	       Custom Fields:
	         <key>: <value>
	       Message:
	         <message>

	       Annotation ID: <annotationID>
	       Skip:          <yes/no>
	       Number:        <number>
	       Message:
	         <message>
	*/

	text := colorer(fmt.Sprintf("entry %s", entry.ID.String()), yellow)

	for _, annotation := range annotations {
		if annotation.Skip {
			text += fmt.Sprintf(" %s", colorer("(skipped)", red))
			break
		}
	}

	text += "\n"

	text += fmt.Sprintf("\n  Ref:    %s", entry.RefName)
	text += fmt.Sprintf("\n  Target: %s", entry.TargetID.String())
	if entry.Number != 0 {
		text += fmt.Sprintf("\n  Number: %d", entry.Number)
	}
	text = appendCustomFields(text, entry.CustomFields, "  ")

	text = appendAnnotations(text, annotations)

	text += "\n" // single trailing newline by default
	if hasParent {
		text += "\n" // extra newline for all intermediate (i.e., not last) entries
	}

	_, err := writer.Write([]byte(text))
	return err
}

// writeRSLPropagationEntry prepares the output for the given entry and its
// annotations. It then writes the output to the provided writer. If hasParent
// is false, then the prepared output for the entry has a single trailing
// newline. Otherwise, an additional newline is added to separate entries from
// one another.
func writeRSLPropagationEntry(writer io.WriteCloser, entry *rsl.PropagationEntry, annotations []*rsl.AnnotationEntry, hasParent bool) error {
	/* Output format:
	   propagation entry <entryID>
	     Ref:           <refName>
	     Target:        <targetID>
		 UpstreamRepo:  <upstreamRepoLocation>
		 UpstreamEntry: <upstreamEntryID>
	     Number:        <number>
	     Custom Fields:
	       <key>: <value>

	       Annotation ID: <annotationID>
	       Skip:          <yes/no>
	       Number:        <number>
	       Custom Fields:
	         <key>: <value>
	       Message:
	         <message>
	*/

	text := colorer(fmt.Sprintf("propagation entry %s", entry.ID.String()), yellow)
	text += "\n"

	text += fmt.Sprintf("\n  Ref:           %s", entry.RefName)
	text += fmt.Sprintf("\n  Target:        %s", entry.TargetID.String())
	text += fmt.Sprintf("\n  UpstreamRepo:  %s", entry.UpstreamRepository)
	text += fmt.Sprintf("\n  UpstreamEntry: %s", entry.UpstreamEntryID.String())
	if entry.Number != 0 {
		text += fmt.Sprintf("\n  Number:        %d", entry.Number)
	}
	text = appendCustomFields(text, entry.CustomFields, "  ")
	text = appendAnnotations(text, annotations)

	text += "\n" // single trailing newline by default
	if hasParent {
		text += "\n" // extra newline for all intermediate (i.e., not last) entries
	}

	_, err := writer.Write([]byte(text))
	return err
}

// appendAnnotations adds a block for each of the entry's annotations to the
// text prepared so far.
func appendAnnotations(text string, annotations []*rsl.AnnotationEntry) string {
	for _, annotation := range annotations {
		text += "\n\n"
		text += colorer(fmt.Sprintf("    Annotation ID: %s", annotation.ID.String()), green)
		text += "\n"
		if annotation.Skip {
			text += colorer("    Skip:          yes", red)
		} else {
			text += "    Skip:          no"
		}
		if annotation.Number != 0 {
			text += fmt.Sprintf("\n    Number:        %d", annotation.Number)
		}
		text = appendCustomFields(text, annotation.CustomFields, "    ")
		text += "\n    Message:"
		for _, line := range strings.Split(strings.TrimSpace(annotation.Message), "\n") {
			text += "\n"
			// Indent each line of the message so that multi-line messages stay
			// within the annotation's block, but don't add trailing whitespace
			// to blank lines.
			if line != "" {
				text += fmt.Sprintf("      %s", line)
			}
		}
	}

	return text
}

func appendCustomFields(text string, fields rsl.CustomFields, indent string) string {
	if len(fields) == 0 {
		return text
	}

	text += fmt.Sprintf("\n%sCustom Fields:", indent)
	for _, key := range slices.Sorted(maps.Keys(fields)) {
		text += fmt.Sprintf("\n%s  %s: %s", indent, key, fields[key])
	}
	return text
}
