// Copyright The gittuf Authors
// SPDX-License-Identifier: Apache-2.0

package addhooks

import (
	"errors"
	"fmt"

	"github.com/gittuf/gittuf/experimental/gittuf"
	"github.com/spf13/cobra"
)

type options struct {
	force bool
}

func (o *options) AddFlags(cmd *cobra.Command) {
	cmd.Flags().BoolVarP(
		&o.force,
		"force",
		"f",
		false,
		"overwrite hooks, if they already exist",
	)
}

func (o *options) Run(cmd *cobra.Command, _ []string) error {
	repo, err := gittuf.LoadRepository(".")
	if err != nil {
		return err
	}

	err = repo.UpdateGitHook(gittuf.HookPrePush, prePushScript, o.force)
	if hookErr, ok := errors.AsType[*gittuf.ErrHookExists](err); ok {
		if _, writeErr := fmt.Fprintf(
			cmd.ErrOrStderr(),
			"'%s' already exists. Use --force flag or merge existing hook and the following script manually:\n\n%s\n",
			string(hookErr.HookType),
			prePushScript,
		); writeErr != nil {
			return errors.Join(err, writeErr)
		}
	}
	return err
}

func New() *cobra.Command {
	o := &options{}
	cmd := &cobra.Command{
		Use:               "add-hooks",
		Short:             "Add git hooks that automatically create and sync RSL",
		Long:              "The 'add-hooks' command installs Git hooks that automatically create and sync the RSL when certain Git actions occur, such as a push. It is used to keep the RSL up to date without running gittuf commands manually.",
		RunE:              o.Run,
		DisableAutoGenTag: true,
	}
	o.AddFlags(cmd)

	return cmd
}
