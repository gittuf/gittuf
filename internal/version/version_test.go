// Copyright The gittuf Authors
// SPDX-License-Identifier: Apache-2.0

package version

import (
	"runtime/debug"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestGetVersion(t *testing.T) {
	// GetVersion only returns gitVersion when the main module's version is
	// not set, which is the case for test binaries built by `go test`.
	buildInfo, ok := debug.ReadBuildInfo()
	if !ok || (buildInfo.Main.Version != "(devel)" && buildInfo.Main.Version != "") {
		t.Skip("build info main module version is set, gitVersion is not used")
	}

	tests := map[string]struct {
		gitVersion string
		expected   string
	}{
		"git version set": {
			gitVersion: "v1.2.3",
			expected:   "v1.2.3",
		},
		"git version is devel": {
			gitVersion: "devel",
			expected:   "devel",
		},
		"git version empty": {
			gitVersion: "",
			expected:   "devel",
		},
	}

	original := gitVersion
	t.Cleanup(func() { gitVersion = original })

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			gitVersion = test.gitVersion
			assert.Equal(t, test.expected, GetVersion())
		})
	}
}
