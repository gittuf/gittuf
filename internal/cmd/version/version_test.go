// Copyright The gittuf Authors
// SPDX-License-Identifier: Apache-2.0

package version

import (
	"testing"

	"github.com/gittuf/gittuf/internal/cmd"
	"github.com/stretchr/testify/assert"
)

func TestVersion(t *testing.T) {
	t.Run("default (no dev mode env var)", func(t *testing.T) {
		t.Setenv("GITTUF_DEV", "")

		_, stdOut, _, err := cmd.ExecuteCommandC(New())
		assert.NoError(t, err)

		output := stdOut.String()
		assert.Contains(t, output, "gittuf version")
		assert.NotContains(t, output, "gittuf is operating in developer mode")
	})

	t.Run("dev mode active", func(t *testing.T) {
		t.Setenv("GITTUF_DEV", "1")

		_, stdOut, _, err := cmd.ExecuteCommandC(New())
		assert.NoError(t, err)

		output := stdOut.String()
		assert.Contains(t, output, "gittuf version")
		assert.Contains(t, output, "gittuf is operating in developer mode")
	})
}

func TestFormatVersion(t *testing.T) {
	tests := map[string]struct {
		version  string
		expected string
	}{
		"version with v prefix": {
			version:  "v1.2.3",
			expected: "1.2.3",
		},
		"version without v prefix": {
			version:  "1.2.3",
			expected: "1.2.3",
		},
		"devel": {
			version:  "devel",
			expected: "devel",
		},
		"empty version": {
			version:  "",
			expected: "",
		},
		"only v": {
			version:  "v",
			expected: "",
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			assert.NotPanics(t, func() {
				assert.Equal(t, test.expected, formatVersion(test.version))
			})
		})
	}
}
