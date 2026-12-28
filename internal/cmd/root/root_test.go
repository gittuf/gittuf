// Copyright The gittuf Authors
// SPDX-License-Identifier: Apache-2.0

package root

import (
	"bytes"
	"testing"

	"github.com/gittuf/gittuf/experimental/gittuf"
	"github.com/gittuf/gittuf/internal/cmd"
	"github.com/gittuf/gittuf/internal/dev"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSelectStorerBackend(t *testing.T) {
	t.Run("rejects an unknown backend", func(t *testing.T) {
		t.Setenv(gittuf.StorerBackendEnvKey, "libgit2")

		assert.ErrorIs(t, selectStorerBackend(), gittuf.ErrUnknownStorerBackend)
	})

	t.Run("an unset environment selects the git binary backend", func(t *testing.T) {
		t.Setenv(gittuf.StorerBackendEnvKey, "")

		require.Nil(t, selectStorerBackend())
		assert.Equal(t, gittuf.StorerBackendBinary, gittuf.StorerBackendInUse())
	})

	t.Run("the go-git backend requires developer mode", func(t *testing.T) {
		t.Setenv(gittuf.StorerBackendEnvKey, string(gittuf.StorerBackendGoGit))
		t.Setenv(dev.DevModeKey, "")

		assert.ErrorIs(t, selectStorerBackend(), dev.ErrNotInDevMode)
	})

	t.Run("the go-git backend applies in developer mode", func(t *testing.T) {
		t.Setenv(gittuf.StorerBackendEnvKey, string(gittuf.StorerBackendGoGit))
		t.Setenv(dev.DevModeKey, "1")

		require.Nil(t, selectStorerBackend())
		assert.Equal(t, gittuf.StorerBackendGoGit, gittuf.StorerBackendInUse())
	})
}

func TestNoStorerFlag(t *testing.T) {
	assert.Nil(t, New().PersistentFlags().Lookup("storer"), "the backend is selected by "+gittuf.StorerBackendEnvKey+" alone")
}

func TestStorerTraceFlagsAreRegistered(t *testing.T) {
	flags := New().PersistentFlags()

	trace := flags.Lookup("storer-trace")
	require.NotNil(t, trace)
	assert.Equal(t, "false", trace.DefValue)

	file := flags.Lookup("storer-trace-file")
	require.NotNil(t, file)
	assert.Equal(t, "storer.trace", file.DefValue)
}

func TestReportStorerTraceIsSilentWhenDisabled(t *testing.T) {
	t.Setenv(gittuf.StorerBackendEnvKey, "")

	o := &options{storerTrace: false, storerTraceFile: "storer.trace"}
	require.Nil(t, o.PreRunE(nil, nil))

	out := &bytes.Buffer{}
	ReportStorerTrace(out)
	assert.Empty(t, out.String())
}

func TestNew(t *testing.T) {
	cmd := New()
	assert.NotNil(t, cmd)
	assert.Equal(t, "gittuf", cmd.Use)

	// Check if subcommands are added
	assert.True(t, cmd.HasSubCommands())

	// Check flags
	assert.NotNil(t, cmd.PersistentFlags().Lookup("no-color"))
	assert.NotNil(t, cmd.PersistentFlags().Lookup("verbose"))
	assert.NotNil(t, cmd.PersistentFlags().Lookup("profile"))
}

func TestGroupCommandSkipsStartup(t *testing.T) {
	// Both the go-git backend check and --profile live in PersistentPreRunE,
	// which a command that only groups others should not get to.
	t.Setenv(gittuf.StorerBackendEnvKey, string(gittuf.StorerBackendGoGit))
	t.Setenv(dev.DevModeKey, "")
	t.Chdir(t.TempDir())

	_, _, _, err := cmd.ExecuteCommandC(New(), "policy", "--profile")
	assert.NoError(t, err)

	_, _, _, err = cmd.ExecuteCommandC(New(), "policy", "nosuch", "--profile")
	assert.ErrorContains(t, err, `unknown command "nosuch" for "gittuf policy"`)

	assert.NoFileExists(t, "cpu.prof")
	assert.NoFileExists(t, "memory.prof")
}

func TestGroupCommandUnknownSubcommandOutput(t *testing.T) {
	// A typo in a subcommand should print the same as a typo on the root.
	_, _, stdErr, err := cmd.ExecuteCommandC(New(), "polcy")
	assert.Error(t, err)
	assert.Equal(t, "Error: unknown command \"polcy\" for \"gittuf\"\n\nDid you mean this?\n\tpolicy\n\nRun 'gittuf --help' for usage.\n", stdErr.String())

	_, _, stdErr, err = cmd.ExecuteCommandC(New(), "policy", "remot")
	assert.Error(t, err)
	assert.Equal(t, "Error: unknown command \"remot\" for \"gittuf policy\"\n\nDid you mean this?\n\tremote\n\nRun 'gittuf policy --help' for usage.\n", stdErr.String())

	_, _, stdErr, err = cmd.ExecuteCommandC(New(), "policy", "nosuch")
	assert.Error(t, err)
	assert.Equal(t, "Error: unknown command \"nosuch\" for \"gittuf policy\"\nRun 'gittuf policy --help' for usage.\n", stdErr.String())
}
