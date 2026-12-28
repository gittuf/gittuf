// Copyright The gittuf Authors
// SPDX-License-Identifier: Apache-2.0

package common //nolint:revive

import (
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

var ErrSigningKeyNotSet = errors.New("required flag \"signing-key\" not set")

// PublicKeys is a custom type to represent a list of paths
type PublicKeys []string

// String implements part of the pflag.Value interface.
func (p *PublicKeys) String() string {
	return strings.Join(*p, ", ")
}

// Set implements part of the pflag.Value interface.
func (p *PublicKeys) Set(value string) error {
	*p = append(*p, value)
	return nil
}

// Type implements part of the pflag.Value interface.
func (p *PublicKeys) Type() string {
	return "public-keys"
}

// SubcommandRequired is the Args function for commands that only group other
// commands, like "gittuf policy". Cobra only checks for an unknown subcommand
// on the root command, so without this "gittuf policy aplly" prints the help
// text and exits 0. With no arguments, the help text is still shown.
//
// Cobra checks Args before running the root command's PersistentPreRunE, so
// neither case goes through gittuf's startup code. Cobra only checks Args on a
// runnable command, so these commands also set RunE to ShowHelp.
//
// The error matches what cobra prints for an unknown command on the root,
// including the suggestions and the "Run '... --help' for usage." line.
func SubcommandRequired(cmd *cobra.Command, args []string) error {
	if len(args) == 0 {
		return pflag.ErrHelp
	}

	var suggestions strings.Builder
	if !cmd.DisableSuggestions {
		if cmd.SuggestionsMinimumDistance <= 0 {
			cmd.SuggestionsMinimumDistance = 2
		}
		if names := cmd.SuggestionsFor(args[0]); len(names) > 0 {
			suggestions.WriteString("\n\nDid you mean this?\n")
			for _, name := range names {
				fmt.Fprintf(&suggestions, "\t%s\n", name)
			}
		}
	}

	return fmt.Errorf("unknown command %q for %q%s\nRun '%s --help' for usage.", args[0], cmd.CommandPath(), suggestions.String(), cmd.CommandPath()) //nolint:revive,staticcheck // matches cobra's output for the root command
}

// ShowHelp prints the help text of the command. It is the RunE of commands
// that use SubcommandRequired.
func ShowHelp(cmd *cobra.Command, _ []string) error {
	return cmd.Help()
}
