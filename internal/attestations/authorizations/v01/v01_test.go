// Copyright The gittuf Authors
// SPDX-License-Identifier: Apache-2.0

package v01

import (
	"testing"

	"github.com/gittuf/gittuf/internal/attestations/authorizations"
	"github.com/gittuf/gittuf/internal/signerverifier/dsse"
	sslibdsse "github.com/gittuf/gittuf/internal/third_party/go-securesystemslib/dsse"
	"github.com/gittuf/gittuf/pkg/gitinterface"
	ita "github.com/in-toto/attestation/go/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetters(t *testing.T) {
	testRef := "refs/heads/main"
	testID := gitinterface.ZeroHash.String()

	authorization := ReferenceAuthorization{
		TargetRef:      testRef,
		FromRevisionID: testID,
		TargetTreeID:   testID,
	}

	assert.Equal(t, testRef, authorization.GetRef())
	assert.Equal(t, testID, authorization.GetFromID())
	assert.Equal(t, testID, authorization.GetTargetID())
}

func TestNewReferenceAuthorization(t *testing.T) {
	testRef := "refs/heads/main"
	testID := gitinterface.ZeroHash.String()

	authorization, err := NewReferenceAuthorization(testRef, testID, testID)
	assert.Nil(t, err)

	// Check value of statement type
	assert.Equal(t, ita.StatementTypeUri, authorization.Type)

	// Check subject contents
	assert.Equal(t, 1, len(authorization.Subject))
	assert.Contains(t, authorization.Subject[0].Digest, digestGitTreeKey)
	assert.Equal(t, authorization.Subject[0].Digest[digestGitTreeKey], testID)

	// Check predicate type
	assert.Equal(t, PredicateType, authorization.PredicateType)

	// Check predicate
	predicate := authorization.Predicate.AsMap()
	assert.Equal(t, predicate[targetRefKey], testRef)
	assert.Equal(t, predicate[targetTreeIDKey], testID)
	assert.Equal(t, predicate[fromRevisionIDKey], testID)
}

func TestValidate(t *testing.T) {
	testRef := "refs/heads/main"
	testAnotherRef := "refs/heads/feature"
	testID := gitinterface.ZeroHash.String()
	testAnotherID := "another-id"
	mainZeroZero := createTestEnvelope(t, testRef, testID, testID)
	featureZeroZero := createTestEnvelope(t, testAnotherRef, testID, testID)

	err := Validate(mainZeroZero, testRef, testID, testID)
	assert.Nil(t, err)

	err = Validate(featureZeroZero, testAnotherRef, testID, testID)
	assert.Nil(t, err)

	err = Validate(mainZeroZero, testAnotherRef, testID, testID)
	assert.ErrorIs(t, err, authorizations.ErrInvalidAuthorization)

	t.Run("mismatched subject target tree ID", func(t *testing.T) {
		authorization := createTestEnvelope(t, testRef, testID, testID, func(statement *ita.Statement) {
			statement.Subject[0].Digest[digestGitTreeKey] = testAnotherID
		})

		err := Validate(authorization, testRef, testID, testID)
		assert.ErrorIs(t, err, authorizations.ErrInvalidAuthorization)
	})

	t.Run("mismatched predicate target tree ID", func(t *testing.T) {
		authorization := createTestEnvelope(t, testRef, testID, testAnotherID, func(statement *ita.Statement) {
			statement.Subject[0].Digest[digestGitTreeKey] = testID
		})

		err := Validate(authorization, testRef, testID, testID)
		assert.ErrorIs(t, err, authorizations.ErrInvalidAuthorization)
	})

	t.Run("mismatched predicate from revision ID", func(t *testing.T) {
		authorization := createTestEnvelope(t, testRef, testAnotherID, testID)

		err := Validate(authorization, testRef, testID, testID)
		assert.ErrorIs(t, err, authorizations.ErrInvalidAuthorization)
	})

	t.Run("miscellaneous error checking", func(t *testing.T) {
		// Test invalid base64
		garbageEnv := &sslibdsse.Envelope{
			PayloadType: "invalid",
			Payload:     "invalid",
			Signatures:  nil,
		}
		err = Validate(garbageEnv, "", "", "")
		assert.ErrorContains(t, err, "unable to base64 decode payload (is payload in the right format?)")

		// Test invalid JSON data
		garbageEnv, err = dsse.CreateEnvelope("invalid")
		require.Nil(t, err)

		err = Validate(garbageEnv, "", "", "")
		assert.ErrorContains(t, err, "json: cannot unmarshal string into Go value of type v1.Statement")
	})
}

func createTestEnvelope(t *testing.T, refName, fromID, toID string, mutations ...func(*ita.Statement)) *sslibdsse.Envelope {
	t.Helper()

	authorization, err := NewReferenceAuthorization(refName, fromID, toID)
	if err != nil {
		t.Fatal(err)
	}
	for _, mutate := range mutations {
		mutate(authorization)
	}
	env, err := dsse.CreateEnvelope(authorization)
	if err != nil {
		t.Fatal(err)
	}

	return env
}
