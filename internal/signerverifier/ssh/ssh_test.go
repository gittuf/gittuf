// Copyright The gittuf Authors
// SPDX-License-Identifier: Apache-2.0

package ssh

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/gittuf/gittuf/internal/common"
	artifacts "github.com/gittuf/gittuf/internal/testartifacts"
	"github.com/secure-systems-lab/go-securesystemslib/signerverifier"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Basic smoke test for ssh package for all supported keys
func TestSSH(t *testing.T) {
	keyidRSA := "SHA256:ESJezAOo+BsiEpddzRXS6+wtF16FID4NCd+3gj96rFo"
	keyidECDSA := "SHA256:oNYBImx035m3rl1Sn/+j5DPrlS9+zXn7k3mjNrC5eto"
	keyidEd25519 := "SHA256:cewFulOIcROWnolPTGEQXG4q7xvLIn3kNTCMqdfoP4E"
	keyidMLDSA := "SHA256:k123AQBRQjh8aTf1UdeGIeUmYZnlQx4s9x85WB01QCE"

	tests := []struct {
		keyName  string
		keyBytes []byte
		keyID    string
	}{
		{"rsa", artifacts.SSHRSAPrivate, keyidRSA},
		{"rsa.pub", artifacts.SSHRSAPublicSSH, keyidRSA},
		{"rsa_enc", artifacts.SSHRSAPrivateEnc, keyidRSA},
		{"rsa_enc.pub", artifacts.SSHRSAPublicSSH, keyidRSA},
		{"ecdsa", artifacts.SSHECDSAPrivate, keyidECDSA},
		{"ecdsa.pub", artifacts.SSHECDSAPublicSSH, keyidECDSA},
		{"ecdsa_enc", artifacts.SSHECDSAPrivateEnc, keyidECDSA},
		{"ecdsa_enc.pub", artifacts.SSHECDSAPublicSSH, keyidECDSA},
		{"ed25519", artifacts.SSHED25519Private, keyidEd25519},
		{"ed25519.pub", artifacts.SSHED25519PublicSSH, keyidEd25519},
		{"ed25519_enc", artifacts.SSHED25519PrivateEnc, keyidEd25519},
		{"ed25519_enc.pub", artifacts.SSHED25519PublicSSH, keyidEd25519},
		{"mldsa", artifacts.SSHMLDSAPrivate, keyidMLDSA},
		{"mldsa.pub", artifacts.SSHMLDSAPublicSSH, keyidMLDSA},
	}
	// Setup tests
	tmpDir := t.TempDir()
	// Write script to mock password prompt

	scriptPath := filepath.Join(tmpDir, "askpass.sh")
	script := artifacts.AskpassScript
	if runtime.GOOS == "windows" {
		scriptPath = filepath.Join(tmpDir, "askpass.cmd")
		script = []byte("@echo off\r\necho hunter2\r\n")
	}
	if err := os.WriteFile(scriptPath, script, 0o500); err != nil { //nolint:gosec
		t.Fatal(err)
	}

	// Write test key pairs to temp dir with permissions required by ssh-keygen
	for _, test := range tests {
		keyPath := filepath.Join(tmpDir, test.keyName)
		if err := os.WriteFile(keyPath, test.keyBytes, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	data := []byte("DATA")
	notData := []byte("NOT DATA")

	// Run tests
	for _, test := range tests {
		t.Run(test.keyName, func(t *testing.T) {
			if strings.Contains(test.keyName, "_enc") {
				t.Setenv("SSH_ASKPASS", scriptPath)
				t.Setenv("SSH_ASKPASS_REQUIRE", "force")
			}

			if strings.Contains(test.keyName, "mldsa") {
				common.CheckPQCSupport(t)
			}

			keyPath := filepath.Join(tmpDir, test.keyName)

			key, err := NewKeyFromFile(keyPath)
			if err != nil {
				t.Fatalf("%s: %v", test.keyName, err)
			}
			assert.Equal(t,
				key.KeyID,
				test.keyID,
			)

			verifier, err := NewVerifierFromKey(key)
			if err != nil {
				t.Fatalf("%s: %v", test.keyName, err)
			}

			signer, err := NewSignerFromFile(keyPath)
			if err != nil {
				t.Fatalf("%s: %v", test.keyName, err)
			}

			sig, err := signer.Sign(context.Background(), data)
			if err != nil {
				t.Fatalf("%s: %v", test.keyName, err)
			}

			err = verifier.Verify(context.Background(), data, sig)
			if err != nil {
				t.Fatalf("%s: %v", test.keyName, err)
			}

			err = verifier.Verify(context.Background(), notData, sig)
			if err == nil {
				t.Fatalf("%s: %v", test.keyName, err)
			}
		})
	}
}

func TestSignReportsSSHKeygenStderr(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file mode bits do not control key access on windows")
	}

	keyPath := filepath.Join(t.TempDir(), "ed25519")
	if err := os.WriteFile(keyPath, artifacts.SSHED25519Private, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keyPath, 0o644); err != nil { //nolint:gosec
		t.Fatal(err)
	}

	signer := &Signer{Path: keyPath}
	_, err := signer.Sign(context.Background(), []byte("DATA"))
	assert.Regexp(t, "(?i)permissions", err.Error())
}

func TestVerifyMalformedSignature(t *testing.T) {
	sslibKey := &signerverifier.SSLibKey{
		KeyID:   "SHA256:cewFulOIcROWnolPTGEQXG4q7xvLIn3kNTCMqdfoP4E",
		KeyType: "ssh",
		Scheme:  "ssh-ed25519",
		KeyVal:  signerverifier.KeyVal{Public: "AAAAC3NzaC1lZDI1NTE5AAAAIPu3Q15xYZOCg7kzYoApSgy/fPumLVHgSQO+bjSwdGQg"},
	}

	verifier, err := NewVerifierFromKey(sslibKey)
	if err != nil {
		t.Fatalf("%v", err)
	}

	err = verifier.Verify(context.Background(), []byte("DATA"), []byte("not-an-ssh-signature"))

	assert.ErrorContains(t, err, "failed to parse ssh signature")
}

// Test parseSSH2Key helper function (rsa only)
func TestParseSSH2Key(t *testing.T) {
	data := `---- BEGIN SSH2 PUBLIC KEY ----
Comment: "3072-bit RSA, converted by me@me.me from OpenSSH"
AAAAB3NzaC1yc2EAAAADAQABAAABgQDEI4rdCY/zA3oOMet1JYJ+VugUapNfj7hcAZem1C
Rusd5FTiWVmNh4yywgA+1JWDsBnyLfbOZBiz4fiQQ++bRF/mDXQx2Qr2xgCS27tNyyv8tf
ERGuglAu69T7aLsfPGn4WCaVX3+OuALZVaQl/F5MzoDkiaZkCsBrVZkfL3393Zlhseb/bY
87f7UOwArq3WMMK9Qp0cO8/8rsZnzu3nFClYSILKUx7Vrf7uSaUtl39Dh/QMX1m6Ax0Mh4
3gMnk+Fbrhai+BWo3Y58A5+LBUL3jqDkmXzFvhYJgGKISU5nfKCHDDqlug+l5wJmGus1G8
jZ5uY7s2ZHS5yumPQNoCIZztmLm0DgQqNN4J+Yub5+L6yCgA1Q6mKq/631/DyHvF8e5Gln
COb1zE7zaJacJ42tNdVq7Z3x+Hik9PRfgBPt1oF41SFSCp0YRPLxLMFdTjNgV3HZXVNlq6
6IhyoDZ2hjd5XmMmq7h1a8IybBsItJ8Ikk4X12vIzCSqOlylZS4+U=
---- END SSH2 PUBLIC KEY ----`

	key, err := parseSSH2Key(data)
	if err != nil {
		t.Fatalf("%v", err)
	}
	assert.Equal(t, key.Type(), "ssh-rsa")
	t.Run("invalid begin marker", func(t *testing.T) {
		data := `---- INVALID BEGIN MARKER ----
AAAAB3NzaC1yc2EAAAADAQAB
---- END SSH2 PUBLIC KEY ----`

		_, err := parseSSH2Key(data)

		assert.ErrorContains(t, err, "expected '---- BEGIN SSH2 PUBLIC KEY ----'")
	})
	t.Run("invalid end marker", func(t *testing.T) {
		data := `---- BEGIN SSH2 PUBLIC KEY ----
AAAAB3NzaC1yc2EAAAADAQAB
---- INVALID END MARKER ----`

		_, err := parseSSH2Key(data)

		assert.ErrorContains(t, err, "expected '---- END SSH2 PUBLIC KEY ----'")
	})
}

func TestNewVerifierFromKey(t *testing.T) {
	sslibKey := &signerverifier.SSLibKey{
		KeyID:   "SHA256:cewFulOIcROWnolPTGEQXG4q7xvLIn3kNTCMqdfoP4E",
		KeyType: "ssh",
		Scheme:  "ssh-ed25519",
		KeyVal:  signerverifier.KeyVal{Public: "AAAAC3NzaC1lZDI1NTE5AAAAIPu3Q15xYZOCg7kzYoApSgy/fPumLVHgSQO+bjSwdGQg"},
	}

	verifier, err := NewVerifierFromKey(sslibKey)
	if err != nil {
		t.Fatalf("%v", err)
	}

	keyid, _ := verifier.KeyID()
	assert.Equal(t, sslibKey.KeyID, keyid)

	t.Run("wrong key type", func(t *testing.T) {
		sslibKey := &signerverifier.SSLibKey{
			KeyID:   "test-key",
			KeyType: "gpg",
			Scheme:  "ssh-ed25519",
			KeyVal:  signerverifier.KeyVal{Public: "AAAAC3NzaC1lZDI1NTE5AAAAIPu3Q15xYZOCg7kzYoApSgy/fPumLVHgSQO+bjSwdGQg"},
		}

		_, err := NewVerifierFromKey(sslibKey)

		assert.ErrorContains(t, err, "wrong keyType")
	})

	t.Run("malformed public key material", func(t *testing.T) {
		sslibKey := &signerverifier.SSLibKey{
			KeyID:   "test-key",
			KeyType: "ssh",
			Scheme:  "ssh-ed25519",
			KeyVal:  signerverifier.KeyVal{Public: "not-valid-base64!!"},
		}

		_, err := NewVerifierFromKey(sslibKey)

		assert.ErrorContains(t, err, "failed to parse ssh public key material")
	})
}

func TestSignerPassesStdinToSSHKeygen(t *testing.T) {
	tmpDir := t.TempDir()
	keyPath := filepath.Join(tmpDir, "key")
	err := os.WriteFile(keyPath, artifacts.SSHED25519Private, 0o600)
	require.Nil(t, err)

	signer, err := NewSignerFromFile(keyPath)
	require.Nil(t, err)

	sshKeygenPath, err := exec.LookPath("ssh-keygen")
	require.Nil(t, err)

	recordPath := filepath.Join(tmpDir, "record")
	scriptName := "ssh-keygen"
	script := "#!/bin/sh\ncat > '" + recordPath + "'\nexec '" + sshKeygenPath + "' \"$@\"\n"
	if runtime.GOOS == "windows" {
		scriptName = "ssh-keygen.cmd"
		script = "@echo off\r\nfindstr \"^\" > \"" + recordPath + "\"\r\n\"" + sshKeygenPath + "\" %*\r\n"
	}

	err = os.WriteFile(filepath.Join(tmpDir, scriptName), []byte(script), 0o700) //nolint:gosec
	require.Nil(t, err)
	t.Setenv("PATH", tmpDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	stdinPath := filepath.Join(tmpDir, "stdin")
	err = os.WriteFile(stdinPath, []byte("marker\n"), 0o600)
	require.Nil(t, err)

	stdin, err := os.Open(stdinPath)
	require.Nil(t, err)

	originalStdin := os.Stdin
	os.Stdin = stdin
	t.Cleanup(func() {
		os.Stdin = originalStdin
		stdin.Close() //nolint:errcheck
	})

	t.Run("sign and verify", func(t *testing.T) {
		data := []byte("DATA")

		signature, err := signer.Sign(context.Background(), data)
		require.Nil(t, err)

		err = signer.Verify(context.Background(), data, signature)
		assert.Nil(t, err)

		recorded, err := os.ReadFile(recordPath)
		assert.Nil(t, err)
		assert.Equal(t, "marker", strings.TrimSpace(string(recorded)))
	})
}
