// Copyright The gittuf Authors
// SPDX-License-Identifier: Apache-2.0

package verifymergeable

import (
	"fmt"

	"github.com/gittuf/gittuf/experimental/gittuf"
	"github.com/gittuf/gittuf/experimental/gittuf/options/verifymergeable"
	"github.com/spf13/cobra"
)

type options struct {
	baseBranch    string
	featureBranch string
	bypassRSL     bool
}

func (o *options) AddFlags(cmd *cobra.Command) {
	cmd.Flags().StringVar(
		&o.baseBranch,
		"base-branch",
		"",
		"base branch for proposed merge",
	)
	cmd.MarkFlagRequired("base-branch") //nolint:errcheck

	cmd.Flags().StringVar(
		&o.featureBranch,
		"feature-branch",
		"",
		"feature branch for proposed merge",
	)
	cmd.MarkFlagRequired("feature-branch") //nolint:errcheck

	cmd.Flags().BoolVar(
		&o.bypassRSL,
		"bypass-RSL",
		false,
		"bypass RSL when identifying current state of feature ref",
	)
}

func (o *options) Run(cmd *cobra.Command, _ []string) error {
	repo, err := gittuf.LoadRepository(".")
	if err != nil {
		return err
	}

	opts := []verifymergeable.Option{}
	if o.bypassRSL {
		opts = append(opts, verifymergeable.WithBypassRSLForFeatureRef())
	}

	needRSLSignature, err := repo.VerifyMergeable(cmd.Context(), o.baseBranch, o.featureBranch, opts...)
	if err != nil {
		return err
	}

	// A nil error means the merge is possible. The boolean says whether the
	// merge must also be performed by an authorized user who signs the merge's
	// RSL entry, which the user needs to know before merging.
	if needRSLSignature {
		fmt.Fprintf(cmd.OutOrStdout(), "%s is mergeable into %s, but the merge must be performed by an authorized user who has not already approved it\n", o.featureBranch, o.baseBranch)
	} else {
		fmt.Fprintf(cmd.OutOrStdout(), "%s is mergeable into %s, and the merge can be performed by any user\n", o.featureBranch, o.baseBranch)
	}

	return nil
}

func New() *cobra.Command {
	o := &options{}
	cmd := &cobra.Command{
		Use:               "verify-mergeable",
		Short:             "Tools for verifying mergeability using gittuf policies",
		Long:              "The 'verify-mergeable' command evaluates whether a feature branch can be merged into a base branch under the repository's gittuf policies. It is used to check, before performing a merge, that the proposed merge would satisfy policy such as required approval thresholds.",
		Args:              cobra.ExactArgs(0),
		RunE:              o.Run,
		DisableAutoGenTag: true,
	}
	o.AddFlags(cmd)

	return cmd
}
