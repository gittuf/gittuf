// Copyright The gittuf Authors
// SPDX-License-Identifier: Apache-2.0

// Package gogitstore provides experimental in-process Git reads.
package gogitstore

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/gittuf/gittuf/pkg/githash"
	"github.com/gittuf/gittuf/pkg/gitinterface"
	"github.com/gittuf/gittuf/pkg/gitstore"
	gogit "github.com/go-git/go-git/v6"
	"github.com/go-git/go-git/v6/plumbing"
	"github.com/go-git/go-git/v6/plumbing/filemode"
	"github.com/go-git/go-git/v6/plumbing/object"
	"github.com/go-git/go-git/v6/storage/memory"
)

// ErrInvalidHash is returned when a hash is not a valid go-git object ID.
var ErrInvalidHash = errors.New("hash is not a valid Git object ID")

// Git resolves the empty tree even when it is absent from the object database.
const (
	emptyTreeSHA1   = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
	emptyTreeSHA256 = "6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321"
)

var _ gitstore.Storer = (*Storer)(nil)

// Storer caches a go-git handle and delegates other operations to Git.
type Storer struct {
	*gitinterface.Repository

	mu      sync.Mutex
	gogit   *gogit.Repository
	enabled bool

	trace *Trace
}

// New wraps repo. With enableGoGit false every method delegates, leaving
// behaviour identical to gitinterface.
func New(repo *gitinterface.Repository, enableGoGit bool) *Storer {
	return &Storer{Repository: repo, enabled: enableGoGit}
}

// NewWithTrace is New with tracing attached.
func NewWithTrace(repo *gitinterface.Repository, enableGoGit bool, trace *Trace) *Storer {
	return &Storer{Repository: repo, enabled: enableGoGit, trace: trace}
}

// record logs one call. Callers defer it, so start is evaluated on entry.
func (s *Storer) record(method string, start time.Time, delegated bool) {
	if s.trace == nil {
		return
	}
	s.trace.record(method, start, delegated)
}

// beginRead opens the cached handle and returns a function recording the call.
// Callers defer it immediately, so the trace covers opening the handle and
// still counts a call whose open failed.
func (s *Storer) beginRead(method string) (*gogit.Repository, func(), error) {
	start := time.Now()

	repo, err := s.fast()
	delegated := err == nil && repo == nil

	return repo, func() { s.record(method, start, delegated) }, err
}

// fast returns the cached go-git handle, opening it if needed. A nil handle
// and nil error mean the backend is off and the caller should delegate.
func (s *Storer) fast() (*gogit.Repository, error) {
	if !s.enabled {
		return nil, nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.gogit != nil {
		return s.gogit, nil
	}

	repo, err := s.GetGoGitRepository()
	if err != nil {
		return nil, err
	}
	s.gogit = repo

	slog.Debug("Opened in-process go-git repository handle")

	return repo, nil
}

// invalidate drops the cached handle. go-git looks objects up in a packfile
// index it caches on open, so it would miss a packfile written afterwards.
func (s *Storer) invalidate() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gogit = nil
}

func (s *Storer) ReadBlob(blobID githash.Hash) ([]byte, error) {
	repo, done, err := s.beginRead("ReadBlob")
	defer done()
	if err != nil {
		return nil, err
	}

	if repo == nil {
		return s.Repository.ReadBlob(blobID)
	}

	id, err := toGoGit(blobID)
	if err != nil {
		return nil, err
	}

	// BlobObject already fails on a non-blob, so no separate type check.
	blob, err := repo.BlobObject(id)
	if err != nil {
		return nil, fmt.Errorf("unable to read blob '%s': %w", blobID.String(), err)
	}

	reader, err := blob.Reader()
	if err != nil {
		return nil, fmt.Errorf("unable to read blob '%s': %w", blobID.String(), err)
	}
	defer reader.Close() //nolint:errcheck

	return io.ReadAll(reader)
}

// GetCommitInfo returns the commit's tree ID, parent IDs, and message. It
// returns an error if the requested ID is not a commit. ParentIDs is nil for a
// commit with no parents or at a shallow boundary, matching the gitinterface
// implementation.
func (s *Storer) GetCommitInfo(commitID githash.Hash) (gitstore.CommitInfo, error) {
	repo, done, err := s.beginRead("GetCommitInfo")
	defer done()
	if err != nil {
		return gitstore.CommitInfo{}, err
	}

	if repo == nil {
		return s.Repository.GetCommitInfo(commitID)
	}

	commit, err := s.commit(repo, commitID)
	if err != nil {
		return gitstore.CommitInfo{}, fmt.Errorf("unable to read commit '%s': %w", commitID.String(), err)
	}

	treeID, err := fromGoGit(commit.TreeHash)
	if err != nil {
		return gitstore.CommitInfo{}, fmt.Errorf("invalid tree ID '%s' for commit '%s': %w", commit.TreeHash.String(), commitID.String(), err)
	}

	info := gitstore.CommitInfo{
		TreeID:  treeID,
		Message: strings.TrimSpace(commit.Message),
	}

	shallow, err := repo.Storer.Shallow()
	if err != nil {
		return gitstore.CommitInfo{}, err
	}
	for _, boundary := range shallow {
		if boundary == commit.Hash {
			return info, nil
		}
	}

	for _, parentHash := range commit.ParentHashes {
		parentID, err := fromGoGit(parentHash)
		if err != nil {
			return gitstore.CommitInfo{}, fmt.Errorf("invalid parent commit ID '%s': %w", parentHash.String(), err)
		}
		info.ParentIDs = append(info.ParentIDs, parentID)
	}

	return info, nil
}

// GetEntriesInTree returns nil for an empty tree, as gitinterface does.
func (s *Storer) GetEntriesInTree(treeID githash.Hash) ([]gitstore.TreeEntry, error) {
	repo, done, err := s.beginRead("GetEntriesInTree")
	defer done()
	if err != nil {
		return nil, err
	}

	if repo == nil {
		return s.Repository.GetEntriesInTree(treeID)
	}

	tree, err := s.tree(repo, treeID)
	if err != nil {
		return nil, fmt.Errorf("unable to enumerate items in tree '%s': %w", treeID.String(), err)
	}

	if len(tree.Entries) == 0 {
		return nil, nil
	}

	entries := make([]gitstore.TreeEntry, 0, len(tree.Entries))
	for _, entry := range tree.Entries {
		id, err := fromGoGit(entry.Hash)
		if err != nil {
			return nil, fmt.Errorf("invalid Git ID '%s' for path '%s': %w", entry.Hash.String(), entry.Name, err)
		}

		// ls-tree only reports trees as "tree". Everything else, including
		// submodule gitlinks, counts as a blob.
		kind := gitstore.KindBlob
		if entry.Mode == filemode.Dir {
			kind = gitstore.KindSubtree
		}

		entries = append(entries, gitstore.TreeEntry{Path: entry.Name, ID: id, Kind: kind})
	}

	return entries, nil
}

// GetAllFilesInTree returns nil for an empty tree, as gitinterface does.
func (s *Storer) GetAllFilesInTree(treeID githash.Hash) (map[string]githash.Hash, error) {
	repo, done, err := s.beginRead("GetAllFilesInTree")
	defer done()
	if err != nil {
		return nil, err
	}

	if repo == nil {
		return s.Repository.GetAllFilesInTree(treeID)
	}

	files := map[string]githash.Hash{}
	if err := s.collectFiles(repo, treeID, "", files); err != nil {
		return nil, fmt.Errorf("unable to enumerate all files in tree: %w", err)
	}

	if len(files) == 0 {
		return nil, nil
	}

	return files, nil
}

// collectFiles records every non-tree entry. Submodule gitlinks are leaves,
// matching ls-tree -r.
func (s *Storer) collectFiles(repo *gogit.Repository, treeID githash.Hash, prefix string, files map[string]githash.Hash) error {
	tree, err := s.tree(repo, treeID)
	if err != nil {
		return err
	}

	for _, entry := range tree.Entries {
		path := entry.Name
		if prefix != "" {
			path = prefix + "/" + entry.Name
		}

		id, err := fromGoGit(entry.Hash)
		if err != nil {
			return fmt.Errorf("invalid Git ID '%s' for path '%s': %w", entry.Hash.String(), path, err)
		}

		if entry.Mode == filemode.Dir {
			if err := s.collectFiles(repo, id, path, files); err != nil {
				return err
			}
			continue
		}

		files[path] = id
	}

	return nil
}

// GetPathIDInTree resolves a slash separated path. An intermediate path
// returns that subtree's ID.
func (s *Storer) GetPathIDInTree(treeID githash.Hash, treePath string) (githash.Hash, error) {
	repo, done, err := s.beginRead("GetPathIDInTree")
	defer done()
	if err != nil {
		return nil, err
	}

	if repo == nil {
		return s.Repository.GetPathIDInTree(treeID, treePath)
	}

	components := strings.Split(strings.TrimSuffix(treePath, "/"), "/")

	currentTreeID := treeID
	for len(components) != 0 {
		entries, err := s.GetEntriesInTree(currentTreeID)
		if err != nil {
			return nil, err
		}

		entryID, has := findEntryID(entries, components[0])
		if !has {
			return nil, fmt.Errorf("%w: %s", gitinterface.ErrTreeDoesNotHavePath, treePath)
		}

		currentTreeID = entryID
		components = components[1:]
	}

	return currentTreeID, nil
}

func findEntryID(entries []gitstore.TreeEntry, name string) (githash.Hash, bool) {
	for _, entry := range entries {
		if entry.Path == name {
			return entry.ID, true
		}
	}
	return nil, false
}

// GetReference delegates anything that is not a full reference name.
// gitinterface uses rev-parse, which also accepts revision expressions such as
// short branch names and object IDs.
func (s *Storer) GetReference(refName string) (githash.Hash, error) {
	start := time.Now()

	// Decide delegation before opening a handle, so a revision expression does
	// not pay the open cost.
	if !isFullReferenceName(refName) {
		defer s.record("GetReference", start, true)
		return s.Repository.GetReference(refName)
	}

	repo, err := s.fast()
	delegated := err == nil && repo == nil
	defer s.record("GetReference", start, delegated)

	if err != nil {
		return nil, err
	}

	if repo == nil {
		return s.Repository.GetReference(refName)
	}

	reference, err := repo.Reference(plumbing.ReferenceName(refName), true)
	if err != nil {
		if errors.Is(err, plumbing.ErrReferenceNotFound) {
			return s.ZeroHash(), gitstore.ErrReferenceNotFound
		}
		return s.ZeroHash(), fmt.Errorf("unable to read reference '%s': %w", refName, err)
	}

	return fromGoGit(reference.Hash())
}

func isFullReferenceName(refName string) bool {
	return refName == "HEAD" || (strings.HasPrefix(refName, "refs/") && plumbing.ReferenceName(refName).Validate() == nil)
}

// GetTagTarget peels chained tags down to the first object that is not a tag,
// matching gitinterface's use of rev-parse <id>^{}.
func (s *Storer) GetTagTarget(tagID githash.Hash) (githash.Hash, error) {
	repo, done, err := s.beginRead("GetTagTarget")
	defer done()
	if err != nil {
		return nil, err
	}

	if repo == nil {
		return s.Repository.GetTagTarget(tagID)
	}

	id, err := toGoGit(tagID)
	if err != nil {
		return s.ZeroHash(), err
	}

	// Check the stored type before decoding, so a tag that fails to decode is
	// an error rather than its own target. Like Git, reject a tag whose type
	// header does not match the object it points to.
	//
	// A tag cannot contain its own hash, so a cycle exists only when objects
	// are stored under IDs that do not match their contents. Git rejects such
	// objects with a hash mismatch, so verify each fetched object's hash to
	// match the git CLI store. There is no depth limit beyond that:
	// rev-parse <id>^{} peels arbitrarily long chains.
	claimedType := plumbing.AnyObject
	for {
		target, err := fromGoGit(id)
		if err != nil {
			return s.ZeroHash(), err
		}

		// Git resolves the empty tree even when it is not stored.
		var obj plumbing.EncodedObject
		objType := plumbing.TreeObject
		if !s.isEmptyTree(target) {
			obj, err = repo.Storer.EncodedObject(plumbing.AnyObject, id)
			if err != nil {
				return s.ZeroHash(), fmt.Errorf("unable to resolve tag's target ID: %w", err)
			}
			if err := verifyObject(id, obj); err != nil {
				return s.ZeroHash(), fmt.Errorf("unable to resolve tag's target ID: %w", err)
			}
			objType = obj.Type()
		}

		if claimedType != plumbing.AnyObject && objType != claimedType {
			return s.ZeroHash(), fmt.Errorf("unable to resolve tag's target ID: object '%s' is a %s, not a %s", target.String(), objType, claimedType)
		}

		if objType != plumbing.TagObject {
			return target, nil
		}

		tag, err := object.DecodeTag(repo.Storer, obj)
		if err != nil {
			return s.ZeroHash(), fmt.Errorf("unable to resolve tag's target ID: %w", err)
		}
		id = tag.Target
		claimedType = tag.TargetType
	}
}

func verifyObject(id plumbing.Hash, obj plumbing.EncodedObject) error {
	reader, err := obj.Reader()
	if err != nil {
		return err
	}
	defer reader.Close() //nolint:errcheck

	hasher := plumbing.NewHasher(id.Format(), obj.Type(), obj.Size())
	if _, err := io.Copy(hasher, reader); err != nil {
		return err
	}

	if got := hasher.Sum(); got.String() != id.String() {
		return fmt.Errorf("hash mismatch for object '%s'", id.String())
	}
	return nil
}

// GetObjectSignature is already go-git in gitinterface. Overriding it reuses
// the cached handle and drops the two cat-file calls used to find the type.
func (s *Storer) GetObjectSignature(objectID githash.Hash) ([]byte, []byte, error) {
	repo, done, err := s.beginRead("GetObjectSignature")
	defer done()
	if err != nil {
		return nil, nil, err
	}

	if repo == nil {
		return s.Repository.GetObjectSignature(objectID)
	}

	id, err := toGoGit(objectID)
	if err != nil {
		return nil, nil, err
	}

	obj, err := repo.Object(plumbing.AnyObject, id)
	if err != nil {
		return nil, nil, fmt.Errorf("unable to load object '%s': %w", objectID.String(), err)
	}

	switch obj := obj.(type) {
	case *object.Commit:
		payload, err := encodeWithoutSignature(obj)
		if err != nil {
			return nil, nil, fmt.Errorf("unable to encode commit contents: %w", err)
		}

		// SHA-256 commits sign under gpgsig-sha256, which go-git keeps apart
		// from the SHA-1 gpgsig header.
		signature := obj.Signature
		if objectID.IsSHA256() {
			signature = obj.SignatureSHA256
		}

		return payload, []byte(signature), nil

	case *object.Tag:
		payload, err := encodeWithoutSignature(obj)
		if err != nil {
			return nil, nil, fmt.Errorf("unable to encode tag contents: %w", err)
		}

		// Tag signatures are appended to the payload in both object formats.
		return payload, []byte(obj.Signature), nil
	}

	return nil, nil, gitinterface.ErrNotCommitOrTag
}

// signatureless is implemented by go-git commits and tags, which can re-encode
// themselves as the bytes their signature covered.
type signatureless interface {
	EncodeWithoutSignature(o plumbing.EncodedObject) error
}

func encodeWithoutSignature(obj signatureless) ([]byte, error) {
	encoded := memory.NewStorage().NewEncodedObject()
	if err := obj.EncodeWithoutSignature(encoded); err != nil {
		return nil, err
	}

	reader, err := encoded.Reader()
	if err != nil {
		return nil, err
	}
	defer reader.Close() //nolint:errcheck

	return io.ReadAll(reader)
}

func (s *Storer) commit(repo *gogit.Repository, commitID githash.Hash) (*object.Commit, error) {
	id, err := toGoGit(commitID)
	if err != nil {
		return nil, err
	}
	return repo.CommitObject(id)
}

func (s *Storer) tree(repo *gogit.Repository, treeID githash.Hash) (*object.Tree, error) {
	if s.isEmptyTree(treeID) {
		return &object.Tree{}, nil
	}

	id, err := toGoGit(treeID)
	if err != nil {
		return nil, err
	}
	return repo.TreeObject(id)
}

// isEmptyTree reports whether treeID is the repository's empty-tree ID. The
// other format's ID does not count: the binary backend rejects it, so
// accepting it here would let malformed input succeed.
func (s *Storer) isEmptyTree(treeID githash.Hash) bool {
	emptyTree := emptyTreeSHA1
	if s.GetObjectFormat() == gitinterface.ObjectFormatSHA256 {
		emptyTree = emptyTreeSHA256
	}

	return treeID.String() == emptyTree
}

func toGoGit(h githash.Hash) (plumbing.Hash, error) {
	id, ok := plumbing.FromHex(h.String())
	if !ok {
		return plumbing.ZeroHash, fmt.Errorf("%w: %s", ErrInvalidHash, h.String())
	}
	return id, nil
}

func fromGoGit(id plumbing.Hash) (githash.Hash, error) {
	return githash.NewHash(id.String())
}
