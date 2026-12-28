// Copyright The gittuf Authors
// SPDX-License-Identifier: Apache-2.0

package gitstore

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestValidateCommitMessage(t *testing.T) {
	tests := []struct {
		name     string
		encoding string
		message  string
		wantErr  bool
	}{
		{name: "no header, valid message", encoding: "", message: "café"},
		{name: "UTF-8 header", encoding: "UTF-8", message: "café"},
		{name: "lowercase utf-8 header", encoding: "utf-8", message: "café"},
		{name: "UTF8 header", encoding: "UTF8", message: "café", wantErr: true},
		{name: "ISO-8859-1 header", encoding: "ISO-8859-1", message: "café", wantErr: true},
		{name: "UTF-7 header", encoding: "UTF-7", message: "+AGE-", wantErr: true},
		{name: "no header, invalid bytes", encoding: "", message: "caf\xe9", wantErr: true},
		{name: "UTF-8 header, invalid bytes", encoding: "UTF-8", message: "caf\xe9", wantErr: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := ValidateCommitMessage(test.encoding, test.message)
			if test.wantErr {
				assert.ErrorIs(t, err, ErrInvalidCommitEncoding)
				return
			}
			assert.NoError(t, err)
		})
	}
}
