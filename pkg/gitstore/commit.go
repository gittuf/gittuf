// Copyright The gittuf Authors
// SPDX-License-Identifier: Apache-2.0

package gitstore

import (
	"strings"
	"unicode/utf8"

	"github.com/gittuf/gittuf/pkg/githash"
)

// CommitInfo is the subset of a commit's contents read by GetCommitInfo.
// ParentIDs lists all parents in order and is nil when the commit has none or
// is a shallow boundary. Message is trimmed of leading and trailing whitespace.
type CommitInfo struct {
	TreeID    githash.Hash
	ParentIDs []githash.Hash
	Message   string
}

// ValidateCommitMessage returns ErrInvalidCommitEncoding if the commit's
// encoding header is set to anything other than UTF-8, or if the message is
// not valid UTF-8. An empty encoding means the object has no encoding header,
// which is accepted. This does not convert between encodings.
func ValidateCommitMessage(encoding, message string) error {
	if encoding != "" && !strings.EqualFold(encoding, "UTF-8") {
		return ErrInvalidCommitEncoding
	}
	if !utf8.ValidString(message) {
		return ErrInvalidCommitEncoding
	}
	return nil
}
