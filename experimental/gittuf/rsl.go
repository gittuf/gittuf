// Copyright The gittuf Authors
// SPDX-License-Identifier: Apache-2.0

package gittuf

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"

	rslopts "github.com/gittuf/gittuf/experimental/gittuf/options/rsl"
	"github.com/gittuf/gittuf/internal/common/set"
	"github.com/gittuf/gittuf/internal/dev"
	"github.com/gittuf/gittuf/internal/policy"
	policyopts "github.com/gittuf/gittuf/internal/policy/options/policy"
	"github.com/gittuf/gittuf/internal/propagation"
	"github.com/gittuf/gittuf/internal/tuf"
	tufv01 "github.com/gittuf/gittuf/internal/tuf/v01"
	"github.com/gittuf/gittuf/pkg/githash"
	"github.com/gittuf/gittuf/pkg/gitinterface"
	"github.com/gittuf/gittuf/pkg/gitstore"
	"github.com/gittuf/gittuf/pkg/rsl"
)

const gittufTransportPrefix = "gittuf::"

var (
	ErrCommitNotInRef              = errors.New("specified commit is not in ref")
	ErrPushingRSL                  = errors.New("unable to push RSL")
	ErrPullingRSL                  = errors.New("unable to pull RSL")
	ErrDivergedRefs                = errors.New("references in local repository have diverged from upstream")
	ErrRemoteNotSpecified          = errors.New("remote not specified")
	ErrCannotUseRemoteAndLocalOnly = errors.New("cannot indicate local-only and push to specified remote")
	ErrControllerNotEnabled        = errors.New("repository is not enabled as a controller")
)

// RecordRSLEntryForReference is the interface for the user to add an RSL entry
// for the specified Git reference.
func (r *Repository) RecordRSLEntryForReference(ctx context.Context, refName string, signCommit bool, opts ...rslopts.RecordOption) error {
	options := &rslopts.RecordOptions{}
	for _, fn := range opts {
		fn(options)
	}

	if signCommit && options.SigningKeyBytes == nil {
		slog.Debug("Checking if Git signing is configured...")
		err := r.r.CanSign()
		if err != nil {
			return err
		}
	}

	if options.RemoteName == "" && !options.LocalOnly {
		return ErrRemoteNotSpecified
	} else if options.RemoteName != "" && options.LocalOnly {
		return ErrCannotUseRemoteAndLocalOnly
	}

	if !options.LocalOnly {
		_, err := r.Sync(ctx, options.RemoteName, false, signCommit)
		if err != nil {
			return err
		}
	}

	slog.Debug("Identifying absolute reference path...")
	refName, err := r.r.AbsoluteReference(refName)
	if err != nil {
		return err
	}

	// Track localRefName to check the expected tip as we may override refName
	localRefName := refName

	if options.RefNameOverride != "" {
		// dst differs from src
		// Eg: git push <remote> <src>:<dst>
		slog.Debug("Name of reference overridden to match remote reference name, identifying absolute reference path...")
		refNameOverride, err := r.r.AbsoluteReference(options.RefNameOverride)
		if err != nil {
			return err
		}

		refName = refNameOverride
	}

	// The tip of the ref is always from the localRefName
	slog.Debug("Loading current state of reference", "refName", localRefName)
	refTip, err := r.r.GetReference(localRefName)
	if err != nil {
		return err
	}

	if !options.SkipCheckForDuplicate {
		slog.Debug("Checking if latest entry for reference has same target...")
		isDuplicate, err := r.isDuplicateEntry(refName, refTip)
		if err != nil {
			return err
		}
		if isDuplicate {
			slog.Debug("The latest entry has the same target, skipping creation of new entry...")
			return nil
		}
	} else {
		slog.Debug("Not checking if latest entry for reference has same target")
	}

	// TODO: once policy verification is in place, the signing key used by
	// signCommit must be verified for the refName in the delegation tree.

	slog.Debug("Creating RSL reference entry...")
	entry := rsl.NewReferenceEntry(refName, refTip, rsl.WithCustomFields(rsl.CustomFields(options.CustomFields)))
	if signCommit && options.SigningKeyBytes != nil {
		if err := entry.CommitUsingSpecificKey(r.r, options.SigningKeyBytes); err != nil {
			return err
		}
	} else if err := entry.Commit(r.r, signCommit); err != nil {
		return err
	}

	if options.LocalOnly {
		return nil
	}

	_, err = r.Sync(ctx, options.RemoteName, false, signCommit)
	return err
}

// RecordRSLEntryForReferenceAtTarget is a special version of
// RecordRSLEntryForReference used for evaluation. It is only invoked when
// gittuf is explicitly set in developer mode.
func (r *Repository) RecordRSLEntryForReferenceAtTarget(refName, targetID string, signingKeyBytes []byte, opts ...rslopts.RecordOption) error {
	// Double check that gittuf is in developer mode
	if !dev.InDevMode() {
		return dev.ErrNotInDevMode
	}

	options := &rslopts.RecordOptions{}
	for _, fn := range opts {
		fn(options)
	}

	slog.Debug("Identifying absolute reference path...")
	refName, err := r.r.AbsoluteReference(refName)
	if err != nil {
		return err
	}

	targetIDHash, err := gitinterface.NewHash(targetID)
	if err != nil {
		return err
	}

	if options.RefNameOverride != "" {
		// dst differs from src
		// Eg: git push <remote> <src>:<dst>
		slog.Debug("Name of reference overridden to match remote reference name, identifying absolute reference path...")
		refName, err = r.r.AbsoluteReference(options.RefNameOverride)
		if err != nil {
			return err
		}
	}

	// TODO: once policy verification is in place, the signing key used by
	// signCommit must be verified for the refName in the delegation tree.

	slog.Debug("Creating RSL reference entry...")
	return rsl.NewReferenceEntry(refName, targetIDHash, rsl.WithCustomFields(rsl.CustomFields(options.CustomFields))).CommitUsingSpecificKey(r.r, signingKeyBytes)
}

func (r *Repository) SkipAllInvalidReferenceEntriesForRef(targetRef string, signCommit bool) error {
	if signCommit {
		if err := r.r.CanSign(); err != nil {
			return err
		}
	}

	slog.Debug("Identifying absolute reference path...")
	targetRef, err := r.r.AbsoluteReference(targetRef)
	if err != nil {
		return err
	}

	return rsl.SkipAllInvalidReferenceEntriesForRef(r.r, targetRef, signCommit)
}

// RecordRSLAnnotation is the interface for the user to add an RSL annotation
// for one or more prior RSL entries.
func (r *Repository) RecordRSLAnnotation(ctx context.Context, rslEntryIDs []string, skip bool, message string, signCommit bool, opts ...rslopts.AnnotateOption) error {
	if len(rslEntryIDs) == 0 {
		return fmt.Errorf("%w: annotation must refer to at least one entry", rsl.ErrInvalidRSLEntry)
	}

	options := &rslopts.AnnotateOptions{}
	for _, fn := range opts {
		fn(options)
	}

	if signCommit && options.SigningKeyBytes == nil {
		slog.Debug("Checking if Git signing is configured...")
		err := r.r.CanSign()
		if err != nil {
			return err
		}
	}

	if options.RemoteName == "" && !options.LocalOnly {
		return ErrRemoteNotSpecified
	} else if options.RemoteName != "" && options.LocalOnly {
		return ErrCannotUseRemoteAndLocalOnly
	}

	if !options.LocalOnly {
		_, err := r.Sync(ctx, options.RemoteName, false, signCommit)
		if err != nil {
			return err
		}
	}

	rslEntryHashes := []githash.Hash{}
	for _, id := range rslEntryIDs {
		hash, err := gitinterface.NewHash(id)
		if err != nil {
			return err
		}
		rslEntryHashes = append(rslEntryHashes, hash)
	}

	// TODO: once policy verification is in place, the signing key used by
	// signCommit must be verified for the refNames of the rslEntryIDs.

	slog.Debug("Creating RSL annotation entry...")
	annotation := rsl.NewAnnotationEntry(rslEntryHashes, skip, message, rsl.WithCustomFields(rsl.CustomFields(options.CustomFields)))
	if signCommit && options.SigningKeyBytes != nil {
		if err := annotation.CommitUsingSpecificKey(r.r, options.SigningKeyBytes); err != nil {
			return err
		}
	} else if err := annotation.Commit(r.r, signCommit); err != nil {
		return err
	}

	if options.LocalOnly {
		return nil
	}

	_, err := r.Sync(ctx, options.RemoteName, false, signCommit)
	return err
}

// ReconcileLocalRSLWithRemote checks the local RSL against the specified remote
// and reconciles the local RSL if needed. If the local RSL doesn't exist or is
// strictly behind the remote RSL, then the local RSL is updated to match the
// remote RSL. If the local RSL is ahead of the remote RSL, nothing is updated.
// Finally, if the local and remote RSLs have diverged, then the local only RSL
// entries are reapplied over the latest entries in the remote if the local only
// RSL entries and remote only entries are for different Git references.
func (r *Repository) ReconcileLocalRSLWithRemote(ctx context.Context, remoteName string, sign bool) error {
	if sign {
		slog.Debug("Checking if Git signing is configured...")
		err := r.r.CanSign()
		if err != nil {
			return err
		}
	}

	remoteURL, err := r.r.GetRemoteURL(remoteName)
	if err != nil {
		return err
	}
	if strings.HasPrefix(remoteURL, gittufTransportPrefix) {
		slog.Debug("Creating new remote to avoid using gittuf transport...")
		remoteName = fmt.Sprintf("check-remote-%s", remoteName)
		if err := r.r.AddRemote(remoteName, strings.TrimPrefix(remoteURL, gittufTransportPrefix)); err != nil {
			return err
		}
		defer r.r.RemoveRemote(remoteName) //nolint:errcheck
	}

	// Fetch status of RSL on the remote
	trackerRef := rsl.RemoteTrackerRef(remoteName)
	rslRemoteRefSpec := []string{fmt.Sprintf("%s:%s", rsl.Ref, trackerRef)}

	slog.Debug("Updating remote RSL tracker", "refSpecs", rslRemoteRefSpec)
	if err := r.r.FetchRefSpec(remoteName, rslRemoteRefSpec); err != nil {
		return err
	}

	remoteRefState, err := r.r.GetReference(trackerRef)
	if err != nil {
		return err
	}
	slog.Debug("Remote RSL is at", "commitID", remoteRefState.String())

	// Load status of the local RSL for comparison
	localRefState, err := r.r.GetReference(rsl.Ref)
	if err != nil {
		return err
	}
	slog.Debug("Local RSL is at", "commitID", localRefState.String())

	// Check if local is nil and exit appropriately
	if localRefState.IsZero() {
		// Local RSL has not been populated but remote is not zero
		// Fetch updates to the local RSL
		slog.Debug("Local RSL has not been initialized but remote RSL exists, fetching remote RSL...")
		if err := r.r.Fetch(remoteName, []string{rsl.Ref}, true); err != nil {
			return err
		}

		slog.Debug("Updated local RSL!")
		return nil
	}

	// Check if equal and exit early if true
	if remoteRefState.Equal(localRefState) {
		slog.Debug("Local and remote RSLs have same state, nothing to do")
		return nil
	}

	// Next, check if remote is ahead of local
	knows, err := r.r.KnowsCommit(remoteRefState, localRefState)
	if err != nil {
		return err
	}
	if knows {
		slog.Debug("Remote RSL is ahead of local RSL, fetching remote RSL...")
		if err := r.r.Fetch(remoteName, []string{rsl.Ref}, true); err != nil {
			return err
		}

		slog.Debug("Updated local RSL!")
		return nil
	}

	// If not ancestor, local may be ahead or they may have diverged
	// If remote is ancestor, only local is ahead, no updates
	// If remote is not ancestor, the two have diverged, local needs to pull updates
	knows, err = r.r.KnowsCommit(localRefState, remoteRefState)
	if err != nil {
		return err
	}
	if knows {
		// We don't push to the remote RSL, that's handled alongside
		// other pushes (eg. via the transport) or explicitly
		slog.Debug("Local RSL is ahead of remote RSL, nothing to do")
		return nil
	}

	// This is the tricky one
	// First, we find a common ancestor for the two
	// Second, we identify all the entries in the local that is not in the
	// remote
	// Third, we set local to the remote's tip
	// Fourth, we apply all the entries that we identified over the new tip
	slog.Debug("Local and remote RSLs have diverged, identifying common ancestor to reconcile local RSL...")
	commonAncestor, err := r.r.GetCommonAncestor(localRefState, remoteRefState)
	if err != nil {
		return err
	}
	slog.Debug("Found common ancestor RSL entry", "entryID", commonAncestor.String())

	localOnlyEntries, err := getRSLEntriesUntil(r.r, localRefState, commonAncestor)
	if err != nil {
		return err
	}
	remoteOnlyEntries, err := getRSLEntriesUntil(r.r, remoteRefState, commonAncestor)
	if err != nil {
		return err
	}

	localUpdatedRefs := set.NewSet[string]()
	for _, entry := range localOnlyEntries {
		slog.Debug("Identified local only RSL entry that must be reapplied", "entryID", entry.GetID().String())
		if entry, isRefEntry := entry.(*rsl.ReferenceEntry); isRefEntry {
			localUpdatedRefs.Add(entry.RefName)
		}
	}

	remoteUpdatedRefs := set.NewSet[string]()
	for _, entry := range remoteOnlyEntries {
		slog.Debug("Identified remote only RSL entry", "entryID", entry.GetID().String())
		if entry, isRefEntry := entry.(*rsl.ReferenceEntry); isRefEntry {
			remoteUpdatedRefs.Add(entry.RefName)
		}
	}

	// Check if remote has entries for refs that are also updated locally
	// We don't want to do conflict resolution right now
	intersection := localUpdatedRefs.Intersection(remoteUpdatedRefs)
	if intersection.Len() != 0 {
		return fmt.Errorf("unable to reconcile local RSL with remote; both RSLs contain changes to the same refs [%s]", strings.Join(intersection.Contents(), ", "))
	}

	// Set local RSL to match the remote state
	if err := r.r.SetReference(rsl.Ref, remoteRefState); err != nil {
		return fmt.Errorf("unable to update local RSL: %w", err)
	}

	// Apply local only entries on top of the new local RSL
	// localOnlyEntries is in reverse order
	//
	// Reapplying an entry changes its parent and/or its RSL number, so it is
	// committed with a new ID. Annotation entries refer to the entries they
	// annotate by ID, so as we replay entries here, we track how each
	// original entry's ID maps to the new ID it is assigned, and rewrite an
	// annotation's referenced IDs using that mapping. Otherwise, an annotation
	// on a reapplied entry (a skip or just a message) would silently stop
	// applying to it, as it would still refer to the original entry's now
	// unreachable ID.
	oldToNewEntryID := map[string]githash.Hash{}
	for i := len(localOnlyEntries) - 1; i >= 0; i-- {
		originalEntryID := localOnlyEntries[i].GetID()
		slog.Debug("Reapplying RSL entry", "entryID", originalEntryID.String())

		// We create a new object so as to apply anything the
		// entry may contain that is inferred at commit time
		// For example, an incrementing number inferred from the
		// parent entry
		// WithCustomFields copies the fields into the new entry, so the
		// original entry's map can be passed directly without cloning it first.
		switch entry := localOnlyEntries[i].(type) {
		case *rsl.ReferenceEntry:
			if err := rsl.NewReferenceEntry(entry.RefName, entry.TargetID, rsl.WithCustomFields(entry.CustomFields)).Commit(r.r, sign); err != nil {
				return fmt.Errorf("unable to reapply reference entry '%s': %w", originalEntryID.String(), err)
			}
		case *rsl.AnnotationEntry:
			rslEntryIDs := make([]githash.Hash, 0, len(entry.RSLEntryIDs))
			for _, id := range entry.RSLEntryIDs {
				if newID, ok := oldToNewEntryID[id.String()]; ok {
					// The annotated entry was itself reapplied earlier in
					// this loop and was assigned a new ID; the annotation
					// must follow it rather than the stale ID.
					id = newID
				}
				rslEntryIDs = append(rslEntryIDs, id)
			}

			if err := rsl.NewAnnotationEntry(rslEntryIDs, entry.Skip, entry.Message, rsl.WithCustomFields(entry.CustomFields)).Commit(r.r, sign); err != nil {
				return fmt.Errorf("unable to reapply annotation entry '%s': %w", originalEntryID.String(), err)
			}
		}

		currentTip, err := r.r.GetReference(rsl.Ref)
		if err != nil {
			return fmt.Errorf("unable to get current tip of the RSL: %w", err)
		}
		oldToNewEntryID[originalEntryID.String()] = currentTip

		if slog.Default().Enabled(ctx, slog.LevelDebug) {
			slog.Debug("Reapplied RSL entry has new ID", "originalEntryID", originalEntryID.String(), "newEntryID", currentTip.String())
		}
	}

	slog.Debug("Updated local RSL!")
	return nil
}

// Sync is responsible for synchronizing references between the local copy of
// the repository and the specified remote.
func (r *Repository) Sync(ctx context.Context, remoteName string, overwriteLocalRefs, signCommit bool) ([]string, error) {
	if divergedRefs, err := r.sync(remoteName, overwriteLocalRefs); err != nil {
		return divergedRefs, err
	}

	// A controller that is not enabled was already skipped, and the user was
	// warned. So this error should not stop the sync.
	if err := r.PropagateChangesFromUpstreamRepositories(ctx, signCommit); err != nil {
		if !errors.Is(err, ErrControllerNotEnabled) {
			return nil, err
		}
	}

	return r.sync(remoteName, overwriteLocalRefs)
}

func (r *Repository) sync(remoteName string, overwriteLocalRefs bool) ([]string, error) {
	remoteURL, err := r.r.GetRemoteURL(remoteName)
	if err != nil {
		return nil, err
	}
	if strings.HasPrefix(remoteURL, gittufTransportPrefix) {
		slog.Debug("Creating new remote to avoid using gittuf transport...")
		remoteName = fmt.Sprintf("check-remote-%s", remoteName)
		if err := r.r.AddRemote(remoteName, strings.TrimPrefix(remoteURL, gittufTransportPrefix)); err != nil {
			return nil, err
		}
		defer r.r.RemoveRemote(remoteName) //nolint:errcheck
	}

	// Fetch status of RSL on the remote
	trackerRef := rsl.RemoteTrackerRef(remoteName)
	rslRemoteRefSpec := []string{fmt.Sprintf("%s:%s", rsl.Ref, trackerRef)}

	slog.Debug("Updating remote RSL tracker", "refSpecs", rslRemoteRefSpec)
	if err := r.r.FetchRefSpec(remoteName, rslRemoteRefSpec); err != nil {
		return nil, err
	}
	defer r.r.DeleteReference(trackerRef) //nolint:errcheck

	remoteRefState, err := r.r.GetReference(trackerRef)
	if err != nil {
		return nil, err
	}
	slog.Debug("Remote RSL is at", "commitID", remoteRefState.String())

	// Load status of the local RSL for comparison
	localRefState, err := r.r.GetReference(rsl.Ref)
	if err != nil {
		return nil, err
	}
	slog.Debug("Local RSL is at", "commitID", localRefState.String())

	// Check if equal and exit early if true
	if remoteRefState.Equal(localRefState) {
		slog.Debug("Local and remote RSLs have same state, nothing to do")
		// non error exit
		return nil, nil
	}

	// local RSL is ahead of remote RSL
	slog.Debug("Checking if local RSL is ahead of remote RSL...")
	localAheadOfRemote, err := r.r.KnowsCommit(localRefState, remoteRefState)
	if err != nil {
		return nil, err
	}
	if localAheadOfRemote {
		slog.Debug("Local RSL is ahead of remote RSL, pushing all locally modified references...")
		localOnlyEntries, err := getRSLEntriesUntil(r.r, localRefState, remoteRefState)
		if err != nil {
			slog.Debug("Unable to identify new entries in local RSL, aborting...")
			return nil, err
		}

		localUpdatedRefTips := getLatestRefTipsFromRSLEntries(localOnlyEntries)
		pushRefs := []string{rsl.Ref}
		for refName := range localUpdatedRefTips {
			pushRefs = append(pushRefs, refName)
		}

		if err := r.r.Push(remoteName, pushRefs); err != nil {
			return nil, err
		}

		slog.Debug("Pushed local changes to remote successfully!")
		return nil, nil
	}

	// remote RSL is ahead of local RSL -> check if any local ref changes
	// conflict and display message to user
	slog.Debug("Checking if remote RSL is ahead of local RSL...")
	remoteAheadOfLocal, err := r.r.KnowsCommit(remoteRefState, localRefState)
	if err != nil {
		return nil, err
	}
	if remoteAheadOfLocal {
		slog.Debug("Remote RSL is ahead of local RSL")
		// Track the latest tips in the remote RSL using the entries that are new
		// compared to the local RSL
		remoteOnlyEntries, err := getRSLEntriesUntil(r.r, remoteRefState, localRefState)
		if err != nil {
			slog.Debug("Unable to identify new entries in remote RSL, aborting...")
			return nil, err
		}

		remoteUpdatedRefTips := getLatestRefTipsFromRSLEntries(remoteOnlyEntries)

		referenceUpdateDirectives := map[string]githash.Hash{
			rsl.Ref: remoteRefState,
		}
		divergedRefs := []string{}
		for refName, remoteTip := range remoteUpdatedRefTips {
			// Find local tip for same ref
			slog.Debug("Inspecting state of reference locally", "refName", refName)
			localTip, err := r.r.GetReference(refName)
			if err != nil {
				if !errors.Is(err, gitinterface.ErrReferenceNotFound) {
					return nil, err
				}

				slog.Debug("Reference does not exist locally", "refName", refName)
				continue
			}

			// Fetch remote objects for each ref
			if !r.r.HasObject(remoteTip) {
				if err := r.r.FetchObject(remoteName, remoteTip); err != nil {
					slog.Debug("Unable to fetch object, aborting", "objectID", remoteTip.String())
					return nil, err
				}
			}

			// Now we actually have remoteTip in the object store
			objType, err := r.r.GetObjectType(remoteTip)
			if err != nil {
				return nil, fmt.Errorf("unable to inspect object '%s': %w", remoteTip.String(), err)
			}
			switch objType {
			case gitinterface.CommitObjectType:
				// if remoteTip is ahead of localTip, we're good
				// otherwise, mark that ref as candidate for overwriting locally
				remoteAheadOfLocal, err := r.r.KnowsCommit(remoteTip, localTip)
				if err != nil {
					return nil, err
				}
				if remoteAheadOfLocal {
					referenceUpdateDirectives[refName] = remoteTip
				} else {
					divergedRefs = append(divergedRefs, refName)
				}
			default:
				// If tags (or other ref->obj mappings) are not equal, mark that
				// ref as candidate for overwriting locally
				if !remoteTip.Equal(localTip) {
					divergedRefs = append(divergedRefs, refName)
				}
			}
		}

		if len(divergedRefs) != 0 {
			if !overwriteLocalRefs {
				slog.Debug("Local references have diverged from upstream repository", "divergedRefs", divergedRefs)
				return divergedRefs, ErrDivergedRefs
			}

			for _, refName := range divergedRefs {
				remoteTip := remoteUpdatedRefTips[refName]
				referenceUpdateDirectives[refName] = remoteTip
			}
		}

		for refName, tip := range referenceUpdateDirectives {
			if err := r.r.SetReference(refName, tip); err != nil {
				return nil, err
			}
		}

		// non error exit
		// TODO: restore worktree if checked out HEAD is in divergedRefs
		return nil, nil
	}

	// The RSL itself has diverged
	// We can't fix this if overwriteLocalRefs is not true
	slog.Debug("Local and remote RSLs have diverged...")
	if !overwriteLocalRefs {
		slog.Debug("Cannot reconcile local and remote RSLs as overwriting local changes is disallowed, aborting...")
		return []string{rsl.Ref}, ErrDivergedRefs
	}

	commonAncestor, err := r.r.GetCommonAncestor(localRefState, remoteRefState)
	if err != nil {
		return nil, err
	}
	slog.Debug("Found common ancestor RSL entry", "entryID", commonAncestor.String())

	remoteOnlyEntries, err := getRSLEntriesUntil(r.r, remoteRefState, commonAncestor)
	if err != nil {
		return nil, err
	}

	remoteUpdatedRefTips := getLatestRefTipsFromRSLEntries(remoteOnlyEntries)

	referenceUpdateDirectives := map[string]githash.Hash{
		rsl.Ref: remoteRefState,
	}
	divergedRefs := []string{}
	for refName, remoteTip := range remoteUpdatedRefTips {
		// Find local tip for same ref
		slog.Debug("Inspecting state of reference locally", "refName", refName)
		localTip, err := r.r.GetReference(refName)
		if err != nil {
			if !errors.Is(err, gitinterface.ErrReferenceNotFound) {
				return nil, err
			}

			slog.Debug("Reference does not exist locally", "refName", refName)
			continue
		}

		// Fetch remote objects for each ref
		if !r.r.HasObject(remoteTip) {
			if err := r.r.FetchObject(remoteName, remoteTip); err != nil {
				slog.Debug("Unable to fetch object, aborting", "objectID", remoteTip.String())
				return nil, err
			}
		}

		// Now we actually have remoteTip in the object store
		objType, err := r.r.GetObjectType(remoteTip)
		if err != nil {
			return nil, fmt.Errorf("unable to inspect object '%s': %w", remoteTip.String(), err)
		}
		switch objType {
		case gitinterface.CommitObjectType:
			// if remoteTip is ahead of localTip, we're good
			// otherwise, mark that ref as candidate for overwriting locally
			remoteAheadOfLocal, err := r.r.KnowsCommit(remoteTip, localTip)
			if err != nil {
				return nil, err
			}
			if remoteAheadOfLocal {
				referenceUpdateDirectives[refName] = remoteTip
			} else {
				divergedRefs = append(divergedRefs, refName)
			}
		default:
			// If tags (or other ref->obj mappings) are not equal, mark that
			// ref as candidate for overwriting locally
			if !remoteTip.Equal(localTip) {
				divergedRefs = append(divergedRefs, refName)
			}
		}
	}

	for _, refName := range divergedRefs {
		remoteTip := remoteUpdatedRefTips[refName]
		referenceUpdateDirectives[refName] = remoteTip
	}

	for refName, expectedTip := range referenceUpdateDirectives {
		if err := r.r.SetReference(refName, expectedTip); err != nil {
			return nil, fmt.Errorf("unable to update local reference '%s'", refName)
		}
	}

	// non error exit
	slog.Debug("Updated local RSL!")
	return nil, nil
}

func getRSLEntriesUntil(repo gitstore.Storer, start, until githash.Hash) ([]rsl.Entry, error) {
	entries := []rsl.Entry{}

	iterator, err := rsl.GetEntry(repo, start)
	if err != nil {
		return nil, fmt.Errorf("unable to load entry '%s': %w", start.String(), err)
	}

	for {
		entries = append(entries, iterator)

		parent, err := rsl.GetParentForEntry(repo, iterator)
		if err != nil {
			return nil, fmt.Errorf("unable to load parent of entry '%s': %w", iterator.GetID().String(), err)
		}

		if parent.GetID().Equal(until) {
			break
		}

		iterator = parent
	}

	return entries, nil
}

func getLatestRefTipsFromRSLEntries(entries []rsl.Entry) map[string]githash.Hash {
	refTips := map[string]githash.Hash{}
	annotationsMap := map[string][]*rsl.AnnotationEntry{}
	for _, entry := range entries {
		switch entry := entry.(type) {
		case *rsl.ReferenceEntry:
			if _, has := refTips[entry.GetRefName()]; has {
				continue
			}

			annotations, has := annotationsMap[entry.GetID().String()]
			if has && entry.SkippedBy(annotations) {
				continue
			}

			refTips[entry.GetRefName()] = entry.GetTargetID()
		case *rsl.PropagationEntry:
			if _, has := refTips[entry.GetRefName()]; has {
				continue
			}

			refTips[entry.GetRefName()] = entry.GetTargetID()
		case *rsl.AnnotationEntry:
			for _, referencedEntryID := range entry.RSLEntryIDs {
				if _, has := annotationsMap[referencedEntryID.String()]; !has {
					annotationsMap[referencedEntryID.String()] = []*rsl.AnnotationEntry{}
				}
				annotationsMap[referencedEntryID.String()] = append(annotationsMap[referencedEntryID.String()], entry)
			}
		}
	}

	return refTips
}

// PushRSL pushes the local RSL to the specified remote. As this push defaults
// to fast-forward only, divergent RSL states are detected.
func (r *Repository) PushRSL(remoteName string) error {
	slog.Debug("Pushing RSL reference to remote", "remoteName", remoteName)
	if err := r.r.Push(remoteName, []string{rsl.Ref}); err != nil {
		return errors.Join(ErrPushingRSL, err)
	}

	return nil
}

// PullRSL pulls RSL contents from the specified remote to the local RSL. The
// fetch is marked as fast forward only to detect RSL divergence.
func (r *Repository) PullRSL(remoteName string) error {
	slog.Debug("Pulling RSL reference from remote", "remoteName", remoteName)
	if err := r.r.Fetch(remoteName, []string{rsl.Ref}, true); err != nil {
		return errors.Join(ErrPullingRSL, err)
	}

	return nil
}

// isDuplicateEntry checks if the latest unskipped entry for the ref has the
// same target ID. Note that it's legal for the RSL to have target A, then B,
// then A again, this is not considered a duplicate entry
func (r *Repository) isDuplicateEntry(refName string, targetID githash.Hash) (bool, error) {
	latestUnskippedEntry, _, err := rsl.GetLatestReferenceUpdaterEntry(r.r, rsl.ForReference(refName), rsl.IsUnskipped())
	if err != nil {
		if errors.Is(err, rsl.ErrRSLEntryNotFound) {
			return false, nil
		}
		return false, err
	}

	return latestUnskippedEntry.GetTargetID().Equal(targetID), nil
}

// controllerPropagation is a controller's local clone and the directive used to
// propagate its metadata.
type controllerPropagation struct {
	repository *gitinterface.Repository
	directive  tuf.PropagationDirective
}

// PropagateChangesFromUpstreamRepositories invokes gittuf's propagation
// workflow. It inspects the latest policy metadata to find the applicable
// propagation directives, and executes the workflow on each one.
func (r *Repository) PropagateChangesFromUpstreamRepositories(ctx context.Context, sign bool) error {
	if !dev.InDevMode() {
		slog.Debug("Propagation is only supported in developer mode, skipping check...")
		return nil
	}

	slog.Debug("Checking if upstream changes must be propagated...")
	state, err := policy.LoadCurrentState(ctx, r.r, policy.PolicyRef)
	if err != nil {
		if errors.Is(err, rsl.ErrRSLEntryNotFound) {
			return nil
		}

		return err
	}

	rootMetadata, err := state.GetRootMetadata(false)
	if err != nil {
		return err
	}
	directives := rootMetadata.GetPropagationDirectives()

	upstreamRepositoryDirectivesMapping := map[string][]tuf.PropagationDirective{}
	for _, directive := range directives {
		// Group directives for the same repository together
		if _, has := upstreamRepositoryDirectivesMapping[directive.GetUpstreamRepository()]; !has {
			upstreamRepositoryDirectivesMapping[directive.GetUpstreamRepository()] = []tuf.PropagationDirective{}
		}

		upstreamRepositoryDirectivesMapping[directive.GetUpstreamRepository()] = append(upstreamRepositoryDirectivesMapping[directive.GetUpstreamRepository()], directive)
	}

	controllerRepositories := rootMetadata.GetControllerRepositories()
	seenControllerRepositoryLocations := set.NewSet[string]()
	rejectedControllers := []string{}
	controllerPropagations := []controllerPropagation{}
	for len(controllerRepositories) != 0 {
		controllerRepository := controllerRepositories[0]
		controllerRepositories = controllerRepositories[1:]

		if seenControllerRepositoryLocations.Has(controllerRepository.GetLocation()) {
			continue
		}

		seenControllerRepositoryLocations.Add(controllerRepository.GetLocation())

		// DFS to resolve transitive propagations
		upstreamRepositoryLocation, err := os.MkdirTemp("", "gittuf-controller-resolve")
		if err != nil {
			return err
		}
		defer os.RemoveAll(upstreamRepositoryLocation) //nolint:errcheck

		fetchReferences := set.NewSetFromItems(rsl.Ref, policy.PolicyRef)

		upstreamRepository, err := gitinterface.CloneAndFetchRepository(controllerRepository.GetLocation(), upstreamRepositoryLocation, "", fetchReferences.Contents(), true)
		if err != nil {
			return fmt.Errorf("unable to fetch controller repository '%s': %w", controllerRepository.GetLocation(), err)
		}

		// Get the controller's latest policy entry that is not skipped. This is the
		// policy that will be copied, so check its controller flag, not an older one
		upstreamPolicyEntry, _, err := rsl.GetLatestReferenceUpdaterEntry(upstreamRepository, rsl.ForReference(policy.PolicyRef), rsl.IsUnskipped())
		if err != nil {
			return err
		}

		upstreamState, err := policy.LoadState(ctx, upstreamRepository, upstreamPolicyEntry, policyopts.WithInitialRootPrincipals(controllerRepository.GetInitialRootPrincipals()))
		if err != nil {
			return err
		}

		upstreamRootMetadata, err := upstreamState.GetRootMetadata(false)
		if err != nil {
			return err
		}

		// Calculate base64 encoding of the URL: this is the subdirectory where
		// the contents are sent
		encodedLocation := base64.URLEncoding.EncodeToString([]byte(controllerRepository.GetLocation()))
		controllerDirectory := fmt.Sprintf("%s-%s", controllerRepository.GetName(), encodedLocation)

		if !upstreamRootMetadata.IsController() {
			if _, hasCopy := state.ControllerMetadata[controllerDirectory]; hasCopy {
				slog.Warn("Repository is not enabled as a controller, its previously propagated rules remain enforced but will not be updated", "name", controllerRepository.GetName(), "location", controllerRepository.GetLocation())
			} else {
				slog.Warn("Repository is not enabled as a controller, its rules have not been propagated", "name", controllerRepository.GetName(), "location", controllerRepository.GetLocation())
				rejectedControllers = append(rejectedControllers, controllerRepository.GetName())
			}

			// This repository is not a controller, so don't copy its rules or
			// follow its own controllers. Rules copied earlier are kept, so that
			// disabling a controller doesn't silently remove rules.
			continue
		}

		// FIXME: this assumes tufv01.PropagationDirective
		directive := tufv01.NewPropagationDirective(
			// directive name
			fmt.Sprintf("%s-%s", tuf.GittufControllerPrefix, controllerDirectory),
			// upstream location
			controllerRepository.GetLocation(),
			// upstream ref
			policy.PolicyRef,
			// upstream path
			"metadata",
			// downstream ref
			policy.PolicyRef,
			// downstream path
			fmt.Sprintf("%s/%s", tuf.GittufControllerPrefix, controllerDirectory),
		)
		controllerPropagations = append(controllerPropagations, controllerPropagation{repository: upstreamRepository, directive: directive})

		upstreamControllerRepositories := upstreamRootMetadata.GetControllerRepositories()
		upstreamControllerRepositories = append(upstreamControllerRepositories, controllerRepositories...)
		controllerRepositories = upstreamControllerRepositories
	}

	for _, controller := range controllerPropagations {
		slog.Debug("Propagating controller metadata", "repositoryLocation", controller.directive.GetUpstreamRepository())
		// Reuse the clone whose controller status was checked above
		if err := propagation.PropagateChangesFromUpstreamRepository(r.r, controller.repository, []tuf.PropagationDirective{controller.directive}, sign); err != nil {
			return err
		}
	}

	for upstreamRepositoryURL, directives := range upstreamRepositoryDirectivesMapping {
		slog.Debug("Propagating changes from upstream repository", "repositoryLocation", upstreamRepositoryURL)
		upstreamRepositoryLocation, err := os.MkdirTemp("", "gittuf-propagate-upstream")
		if err != nil {
			return err
		}
		defer os.RemoveAll(upstreamRepositoryLocation) //nolint:errcheck

		fetchReferences := set.NewSetFromItems(rsl.Ref)
		for _, directive := range directives {
			fetchReferences.Add(directive.GetUpstreamReference())
		}

		upstreamRepository, err := gitinterface.CloneAndFetchRepository(upstreamRepositoryURL, upstreamRepositoryLocation, "", fetchReferences.Contents(), true)
		if err != nil {
			// TODO: we see this error when required upstream ref isn't found, handle gracefully?
			return fmt.Errorf("unable to fetch upstream repository '%s': %w", upstreamRepositoryURL, err)
		}

		if err := propagation.PropagateChangesFromUpstreamRepository(r.r, upstreamRepository, directives, sign); err != nil {
			// TODO: atomic? abort?
			return err
		}
	}

	if len(rejectedControllers) != 0 {
		return fmt.Errorf("%w: %s", ErrControllerNotEnabled, strings.Join(rejectedControllers, ", "))
	}

	return nil
}
