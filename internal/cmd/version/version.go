// Copyright The gittuf Authors
// SPDX-License-Identifier: Apache-2.0

package version //nolint:revive

import (
	"fmt"
	"strings"

	"github.com/gittuf/gittuf/internal/dev"
	"github.com/gittuf/gittuf/internal/version"
	"github.com/spf13/cobra"
)

type options struct{}

func (o *options) AddFlags(_ *cobra.Command) {}

func (o *options) Run(cmd *cobra.Command, _ []string) error {
	stdOut := cmd.OutOrStdout()
	if _, err := fmt.Fprintf(stdOut, "gittuf version %s\n", formatVersion(version.GetVersion())); err != nil {
		return err
	}

	if dev.InDevMode() {
		if _, err := fmt.Fprintf(stdOut, "gittuf is operating in developer mode. Override by setting %s=0.\n", dev.DevModeKey); err != nil {
			return err
		}
	}

	return nil
}

// formatVersion strips the leading "v" from a version string, if present. It
// must not panic on an empty or short string.
func formatVersion(v string) string {
	return strings.TrimPrefix(v, "v")
}

func New() *cobra.Command {
	o := &options{}
	cmd := &cobra.Command{
		Use:               "version",
		Short:             "Version of gittuf",
		Long:              "The 'version' command displays the current version of gittuf.",
		RunE:              o.Run,
		DisableAutoGenTag: true,
	}
	o.AddFlags(cmd)

	return cmd
}
