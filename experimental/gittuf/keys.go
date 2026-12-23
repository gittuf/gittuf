// Copyright The gittuf Authors
// SPDX-License-Identifier: Apache-2.0

package gittuf

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/gittuf/gittuf/internal/signerverifier/gpg"
	"github.com/gittuf/gittuf/internal/signerverifier/sigstore"
	sigstoresigneropts "github.com/gittuf/gittuf/internal/signerverifier/sigstore/options/signer"
	"github.com/gittuf/gittuf/internal/signerverifier/ssh"
	sslibdsse "github.com/gittuf/gittuf/internal/third_party/go-securesystemslib/dsse"
	"github.com/gittuf/gittuf/internal/tuf"
	tufv01 "github.com/gittuf/gittuf/internal/tuf/v01"
	"github.com/gittuf/gittuf/pkg/gitstore"
	"github.com/secure-systems-lab/go-securesystemslib/signerverifier"
)

const (
	GPGKeyPrefix = "gpg:"
	FulcioPrefix = "fulcio:"
)

type signingMethod int

const (
	signingMethodGPG signingMethod = iota
	signingMethodSSH
	signingMethodX509
)

var (
	ErrUnsupportedSigningMethod = errors.New("unsupported signing method specified in Git configuration")
	ErrSigningKeyNotSpecified   = errors.New("signing key not specified in Git configuration")
	ErrUnsupportedX509Method    = errors.New("unsupported X509 certificate specified in Git configuration")
)

// LoadPublicKey returns a signerverifier.SSLibKey object for a PGP / Sigstore
// Fulcio / SSH (on-disk) key for use in gittuf metadata. GPG keys are loaded
// using the gpg.program set in the repository's Git config, if any.
func LoadPublicKey(repo *Repository, keyRef string) (tuf.Principal, error) {
	var (
		keyObj *signerverifier.SSLibKey
		err    error
	)

	switch {
	case strings.HasPrefix(keyRef, GPGKeyPrefix):
		fingerprint := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(keyRef, GPGKeyPrefix)))

		opts, err := getGPGOptions(repo.r)
		if err != nil {
			return nil, err
		}

		keyObj, err = gpg.LoadPublicKeyFromKeyID(fingerprint, opts...)
		if err != nil {
			return nil, err
		}
	case strings.HasPrefix(keyRef, FulcioPrefix):
		keyID := strings.TrimPrefix(keyRef, FulcioPrefix)
		ks := strings.Split(keyID, "::")
		if len(ks) != 2 {
			return nil, fmt.Errorf("incorrect format for fulcio identity")
		}

		keyObj = &signerverifier.SSLibKey{
			KeyID:   keyID,
			KeyType: sigstore.KeyType,
			Scheme:  sigstore.KeyScheme,
			KeyVal: signerverifier.KeyVal{
				Identity: ks[0],
				Issuer:   ks[1],
			},
		}
	default:
		keyObj, err = ssh.NewKeyFromFile(keyRef)
		if err != nil {
			return nil, err
		}
	}

	return tufv01.NewKeyFromSSLibKey(keyObj), nil
}

// LoadPublicKeyFromGitConfig loads a public key as with LoadPublicKey above,
// but from the key specified in the Git configuration of the target repository.
func LoadPublicKeyFromGitConfig(repo *Repository) (tuf.Principal, error) {
	format, _, err := repo.r.LookupConfig(gitstore.ConfigGPGFormat)
	if err != nil {
		return nil, err
	}

	// Attempt to determine what type of key is specified by the user's Git
	// config
	var keyType signingMethod
	switch format {
	case "gpg", "":
		// GPG is assumed if "gpg" is specified, or if nothing is specified
		keyType = signingMethodGPG
	case "ssh":
		keyType = signingMethodSSH
	case "x509":
		keyType = signingMethodX509
	default:
		// If some other format specified, return error
		return nil, ErrUnsupportedSigningMethod
	}

	// Get the path to the signing key, required if using an SSH or GPG key
	signingKey, _, err := repo.r.LookupConfig(gitstore.ConfigUserSigningKey)
	if err != nil {
		return nil, err
	}
	if signingKey == "" && (keyType == signingMethodSSH || keyType == signingMethodGPG) {
		return nil, ErrSigningKeyNotSpecified
	}

	switch keyType {
	case signingMethodGPG:
		// GPG
		// Load a GPG signer from the specified key
		return LoadPublicKey(repo, fmt.Sprintf("%s:%s", "gpg", signingKey))
	case signingMethodSSH:
		// SSH
		// Load an SSH signer from the specified key
		keyPath, err := expandUserPath(signingKey)
		if err != nil {
			return nil, err
		}
		return LoadPublicKey(repo, keyPath)
	case signingMethodX509:
		// X.509
		// We only support sigstore X.509, so check that gitsign is specified
		x509Program, _, err := repo.r.LookupConfig(gitstore.ConfigGPGX509Program)
		if err != nil {
			return nil, err
		}
		if x509Program == "gitsign" {
			// gitsign
			return LoadPublicKey(repo, fmt.Sprintf("%s:%s", "fulcio", signingKey))
		}
		return nil, ErrUnsupportedX509Method
	default:
		return nil, ErrSigningKeyNotSpecified
	}
}

// LoadSigner loads a metadata signer for the specified key bytes. The signer
// must be for a GPG key (in which case the `key` is the GPG key ID), an SSH key
// (in which case the `key` is a path to the private key) or for signing with
// Sigstore (where `key` has a prefix `fulcio:`). If no key ID is specified,
// this function calls LoadSignerFromGitConfig.
func LoadSigner(repo *Repository, key string) (sslibdsse.SignerVerifier, error) {
	if key == "" {
		return LoadSignerFromGitConfig(repo)
	}

	switch {
	case strings.HasPrefix(key, GPGKeyPrefix):
		keyID := strings.TrimPrefix(key, GPGKeyPrefix)

		opts, err := getGPGOptions(repo.GetStorer())
		if err != nil {
			return nil, err
		}

		return gpg.NewSignerFromKeyID(keyID, opts...)
	case strings.HasPrefix(key, FulcioPrefix):
		opts, err := getSigstoreOptions(repo.GetStorer())
		if err != nil {
			return nil, err
		}

		return sigstore.NewSigner(opts...), nil
	default:
		// The shell doesn't expand ~ in a flag like --signing-key=~/key
		keyPath, err := expandUserPath(key)
		if err != nil {
			return nil, err
		}
		return ssh.NewSignerFromFile(keyPath)
	}
}

// LoadSignerFromGitConfig loads a metadata signer for the signing key specified
// in the Git configuration of the target repository.
func LoadSignerFromGitConfig(repo *Repository) (sslibdsse.SignerVerifier, error) {
	gitRepo := repo.r

	format, _, err := gitRepo.LookupConfig(gitstore.ConfigGPGFormat)
	if err != nil {
		return nil, err
	}

	// Attempt to determine what type of key is specified by the user's Git
	// config
	var keyType signingMethod
	switch format {
	case "gpg", "":
		// GPG is assumed if "gpg" is specified, or if nothing is specified
		keyType = signingMethodGPG
	case "ssh":
		keyType = signingMethodSSH
	case "x509":
		keyType = signingMethodX509
	default:
		// If some other format specified, return error
		return nil, ErrUnsupportedSigningMethod
	}

	// Get the path to the signing key, required if using an SSH or GPG key
	signingKey, _, err := gitRepo.LookupConfig(gitstore.ConfigUserSigningKey)
	if err != nil {
		return nil, err
	}
	if signingKey == "" && (keyType == signingMethodSSH || keyType == signingMethodGPG) {
		return nil, ErrSigningKeyNotSpecified
	}

	switch keyType {
	case signingMethodGPG:
		// GPG
		// Load a GPG signer from the specified key
		opts, err := getGPGOptions(gitRepo)
		if err != nil {
			return nil, err
		}
		return gpg.NewSignerFromKeyID(signingKey, opts...)
	case signingMethodSSH:
		// SSH
		// Load an SSH signer from the specified key
		keyPath, err := expandUserPath(signingKey)
		if err != nil {
			return nil, err
		}
		return ssh.NewSignerFromFile(keyPath)
	case signingMethodX509:
		// X.509
		// We only support sigstore X.509, so check that gitsign is specified
		x509Program, _, err := gitRepo.LookupConfig(gitstore.ConfigGPGX509Program)
		if err != nil {
			return nil, err
		}
		if x509Program == "gitsign" {
			// gitsign
			opts, err := getSigstoreOptions(gitRepo)
			if err != nil {
				return nil, err
			}
			return sigstore.NewSigner(opts...), nil
		}
		return nil, ErrUnsupportedX509Method
	default:
		return nil, ErrSigningKeyNotSpecified
	}
}

// expandUserPath replaces a leading "~" in the path with the current user's
// home directory. Git does this for the SSH key path in user.signingKey, so a
// value like "~/.ssh/id_ed25519.pub" must work here too. The "~user/" form is
// not supported and such a path is returned unchanged.
func expandUserPath(path string) (string, error) {
	if path != "~" && !strings.HasPrefix(path, "~/") {
		return path, nil
	}

	// Git uses HOME on every platform, including Windows, so check it first.
	// os.UserHomeDir reads USERPROFILE on Windows instead.
	homeDir := os.Getenv("HOME")
	if homeDir == "" {
		var err error
		homeDir, err = os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("unable to expand '~' in signing key path: %w", err)
		}
	}

	return filepath.Join(homeDir, path[1:]), nil
}

func getGPGOptions(storer gitstore.Storer) ([]gpg.SignerOption, error) {
	opts := []gpg.SignerOption{}
	// Parse relevant gpg.<name> config values
	value, ok, err := storer.LookupConfig(gitstore.ConfigGPGProgram)
	if err != nil {
		return nil, err
	}
	if ok {
		opts = append(opts, gpg.WithGPGProgram(value))
	}
	return opts, nil
}

func getSigstoreOptions(storer gitstore.Storer) ([]sigstoresigneropts.Option, error) {
	opts := []sigstoresigneropts.Option{}

	// Parse relevant gitsign.<> config values
	value, ok, err := storer.LookupConfig(gitstore.ConfigGitsignIssuer)
	if err != nil {
		return nil, err
	}
	if ok {
		opts = append(opts, sigstoresigneropts.WithIssuerURL(value))
	}

	value, ok, err = storer.LookupConfig(gitstore.ConfigGitsignClientID)
	if err != nil {
		return nil, err
	}
	if ok {
		opts = append(opts, sigstoresigneropts.WithClientID(value))
	}

	value, ok, err = storer.LookupConfig(gitstore.ConfigGitsignFulcio)
	if err != nil {
		return nil, err
	}
	if ok {
		opts = append(opts, sigstoresigneropts.WithFulcioURL(value))
	}

	value, ok, err = storer.LookupConfig(gitstore.ConfigGitsignRekor)
	if err != nil {
		return nil, err
	}
	if ok {
		opts = append(opts, sigstoresigneropts.WithRekorURL(value))
	}

	value, ok, err = storer.LookupConfig(gitstore.ConfigGitsignRedirectURL)
	if err != nil {
		return nil, err
	}
	if ok {
		opts = append(opts, sigstoresigneropts.WithRedirectURL(value))
	}

	return opts, nil
}
