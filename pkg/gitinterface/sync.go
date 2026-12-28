// Copyright The gittuf Authors
// SPDX-License-Identifier: Apache-2.0

package gitinterface

import (
	"fmt"
	"path"
	"strings"

	"github.com/jonboulle/clockwork"
)

const DefaultRemoteName = "origin"

type FetchOptions struct {
	Depth int
}

type FetchOption func(*FetchOptions)

// WithFetchDepth limits a fetch to the specified number of commits from the
// tip of each fetched ref, like `git fetch --depth`. A depth of 0 applies no
// limit.
func WithFetchDepth(depth int) FetchOption {
	return func(o *FetchOptions) {
		o.Depth = depth
	}
}

// PushRefSpec pushes the specified refspecs to the remote.
func (r *Repository) PushRefSpec(remoteName string, refSpecs []string) error {
	args := []string{"push", remoteName}
	args = append(args, refSpecs...)

	_, err := r.executor(args...).executeString()
	if err != nil {
		return fmt.Errorf("unable to push: %w", err)
	}

	return nil
}

// Push pushes each of the specified refs to the ref of the same name on the
// remote.
func (r *Repository) Push(remoteName string, refs []string) error {
	refSpecs := make([]string, 0, len(refs))
	for _, ref := range refs {
		refSpec, err := r.RefSpec(ref, "", true)
		if err != nil {
			return err
		}
		refSpecs = append(refSpecs, refSpec)
	}

	return r.PushRefSpec(remoteName, refSpecs)
}

// FetchRefSpec fetches the specified refspecs from the remote.
func (r *Repository) FetchRefSpec(remoteName string, refSpecs []string, opts ...FetchOption) error {
	options := &FetchOptions{}
	for _, fn := range opts {
		fn(options)
	}

	args := []string{"fetch"}

	if options.Depth != 0 {
		args = append(args, "--depth", fmt.Sprintf("%d", options.Depth))
	}

	args = append(args, remoteName)
	args = append(args, refSpecs...)

	_, err := r.executor(args...).executeString()
	if err != nil {
		return fmt.Errorf("unable to fetch: %w", err)
	}

	return nil
}

// Fetch fetches each of the specified refs from the remote and writes them to
// the local ref of the same name. If the remote's configured fetch refspec
// also maps a ref to a remote-tracking ref (for example, `main` to
// `refs/remotes/origin/main`), Git updates that remote-tracking ref as well.
// When fastForwardOnly is false, the local refs are force updated to match the
// remote. Tags, if they exist, are not overwritten and an error is returned
// instead.
func (r *Repository) Fetch(remoteName string, refs []string, fastForwardOnly bool, opts ...FetchOption) error {
	refSpecs := make([]string, 0, len(refs))
	for _, ref := range refs {
		refSpec, err := r.RefSpec(ref, "", fastForwardOnly)
		if err != nil {
			return err
		}
		refSpecs = append(refSpecs, refSpec)
	}

	return r.FetchRefSpec(remoteName, refSpecs, opts...)
}

// FetchObject fetches the object with the specified Git ID from the remote,
// along with any objects reachable from it that are missing locally.
func (r *Repository) FetchObject(remoteName string, objectID Hash) error {
	args := []string{"fetch", remoteName, objectID.String()}
	_, err := r.executor(args...).executeString()
	if err != nil {
		return fmt.Errorf("unable to fetch object: %w", err)
	}

	return nil
}

// CloneAndFetchRepository clones the repository at remoteURL into dir and then
// fetches the specified refs from it, writing them to local refs of the same
// name (see Fetch). If initialBranch is set, it is passed to
// `git clone --branch`. If bare is true, a bare clone is created.
func CloneAndFetchRepository(remoteURL, dir, initialBranch string, refs []string, bare bool) (*Repository, error) {
	if dir == "" {
		return nil, fmt.Errorf("target directory must be specified")
	}

	repo := &Repository{clock: clockwork.NewRealClock()}

	args := []string{"clone", remoteURL}
	if initialBranch != "" {
		initialBranch = strings.TrimPrefix(initialBranch, BranchRefPrefix)
		args = append(args, "--branch", initialBranch)
	}
	args = append(args, dir)

	if bare {
		args = append(args, "--bare")
		repo.gitDirPath = dir
	} else {
		repo.gitDirPath = path.Join(dir, ".git")
	}

	_, stdErr, err := repo.executor(args...).execute()
	if err != nil {
		return nil, fmt.Errorf("unable to clone repository: %s", stdErr)
	}

	if err := repo.ensureNoCompatObjectFormat(); err != nil {
		return nil, err
	}

	objectFormat, err := repo.readObjectFormat()
	if err != nil {
		return nil, err
	}
	repo.objectFormat = objectFormat

	return repo, repo.Fetch(DefaultRemoteName, refs, true)
}

// CreateRemote adds a remote with the specified name and URL to the
// repository's configuration.
func (r *Repository) CreateRemote(remoteName, remoteURL string) error {
	_, err := r.executor("remote", "add", remoteName, remoteURL).executeString()
	if err != nil {
		return fmt.Errorf("unable to add remote: %w", err)
	}

	return nil
}
