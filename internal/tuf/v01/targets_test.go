// Copyright The gittuf Authors
// SPDX-License-Identifier: Apache-2.0

package v01

import (
	"fmt"
	"testing"
	"time"

	"github.com/gittuf/gittuf/internal/common/set"
	"github.com/gittuf/gittuf/internal/signerverifier/ssh"
	"github.com/gittuf/gittuf/internal/tuf"
	"github.com/stretchr/testify/assert"
)

func TestTargetsMetadataAndDelegations(t *testing.T) {
	targetsMetadata := NewTargetsMetadata()

	t.Run("test SetExpires", func(t *testing.T) {
		d := time.Date(1995, time.October, 26, 9, 0, 0, 0, time.UTC)
		targetsMetadata.SetExpires(d.Format(time.RFC3339))
		assert.Equal(t, "1995-10-26T09:00:00Z", targetsMetadata.Expires)
	})

	t.Run("test GetSchemaVersion", func(t *testing.T) {
		version := targetsMetadata.GetSchemaVersion()
		assert.Equal(t, "http://gittuf.dev/policy/rule-file/v0.1", version)
	})

	t.Run("test GetVersion and IncrementVersion", func(t *testing.T) {
		version := targetsMetadata.GetVersion()
		assert.Equal(t, uint64(1), version)

		targetsMetadata.IncrementVersion()

		version = targetsMetadata.GetVersion()
		assert.Equal(t, uint64(2), version)
	})

	t.Run("test Validate", func(t *testing.T) {
		err := targetsMetadata.Validate()
		assert.Nil(t, err)

		targetsMetadata.Targets = map[string]any{"test": true}
		err = targetsMetadata.Validate()
		assert.ErrorIs(t, err, ErrTargetsNotEmpty)
		targetsMetadata.Targets = nil
	})

	key := NewKeyFromSSLibKey(ssh.NewKeyFromBytes(t, rootPubKeyBytes))

	t.Run("test addKey", func(t *testing.T) {
		delegations := &Delegations{}

		assert.Nil(t, delegations.Keys)
		err := delegations.addKey(key)
		assert.Nil(t, err)
		assert.Equal(t, key, delegations.Keys[key.KeyID])

		err = delegations.addKey(nil)
		assert.ErrorIs(t, err, tuf.ErrInvalidPrincipalType)
	})

	t.Run("test removeKey", func(t *testing.T) {
		delegations := &Delegations{}

		err := delegations.addKey(key)
		assert.Nil(t, err)
		assert.Equal(t, key, delegations.Keys[key.KeyID])

		err = delegations.removeKey(key.KeyID)
		assert.Nil(t, err)
		assert.Empty(t, delegations.Keys)
	})
}

func TestDelegation(t *testing.T) {
	t.Run("matches", func(t *testing.T) {
		tests := map[string]struct {
			patterns []string
			target   string
			expected bool
		}{
			"full path, matches": {
				patterns: []string{"foo"},
				target:   "foo",
				expected: true,
			},
			"artifact in directory, matches": {
				patterns: []string{"foo/*"},
				target:   "foo/bar",
				expected: true,
			},
			"artifact in directory, does not match": {
				patterns: []string{"foo/*.txt"},
				target:   "foo/bar.tgz",
				expected: false,
			},
			"artifact in directory, one pattern matches": {
				patterns: []string{"foo/*.txt", "foo/*.tgz"},
				target:   "foo/bar.tgz",
				expected: true,
			},
			"artifact in subdirectory, matches": {
				patterns: []string{"foo/*"},
				target:   "foo/bar/foobar",
				expected: true,
			},
			"artifact in subdirectory with specified extension, matches": {
				patterns: []string{"foo/*.tgz"},
				target:   "foo/bar/foobar.tgz",
				expected: true,
			},
			"pattern with single character selector, matches": {
				patterns: []string{"foo/?.tgz"},
				target:   "foo/a.tgz",
				expected: true,
			},
			"pattern with character sequence, matches": {
				patterns: []string{"foo/[abc].tgz"},
				target:   "foo/a.tgz",
				expected: true,
			},
			"pattern with character sequence, does not match": {
				patterns: []string{"foo/[abc].tgz"},
				target:   "foo/x.tgz",
				expected: false,
			},
			"pattern with negative character sequence, matches": {
				patterns: []string{"foo/[!abc].tgz"},
				target:   "foo/x.tgz",
				expected: true,
			},
			"pattern with negative character sequence, does not match": {
				patterns: []string{"foo/[!abc].tgz"},
				target:   "foo/a.tgz",
				expected: false,
			},
			"artifact in arbitrary directory, matches": {
				patterns: []string{"*/*.txt"},
				target:   "foo/bar/foobar.txt",
				expected: true,
			},
			"artifact with specific name in arbitrary directory, matches": {
				patterns: []string{"*/foobar.txt"},
				target:   "foo/bar/foobar.txt",
				expected: true,
			},
			"artifact with arbitrary subdirectories, matches": {
				patterns: []string{"foo/*/foobar.txt"},
				target:   "foo/bar/baz/foobar.txt",
				expected: true,
			},
			"artifact in arbitrary directory, does not match": {
				patterns: []string{"*.txt"},
				target:   "foo/bar/foobar.txtfile",
				expected: false,
			},
			"arbitrary directory, does not match": {
				patterns: []string{"*_test"},
				target:   "foo/bar_test/foobar",
				expected: false,
			},
			"no patterns": {
				patterns: nil,
				target:   "foo",
				expected: false,
			},
			"pattern with multiple consecutive wildcards, matches": {
				patterns: []string{"foo/*/*/*.txt"},
				target:   "foo/bar/baz/qux.txt",
				expected: true,
			},
			"pattern with multiple non-consecutive wildcards, matches": {
				patterns: []string{"foo/*/baz/*.txt"},
				target:   "foo/bar/baz/qux.txt",
				expected: true,
			},
			"pattern with gittuf git prefix, matches": {
				patterns: []string{"git:refs/heads/*"},
				target:   "git:refs/heads/main",
				expected: true,
			},
			"pattern with gittuf file prefix for all recursive contents, matches": {
				patterns: []string{"file:src/signatures/*"},
				target:   "file:src/signatures/rsa/rsa.go",
				expected: true,
			},
		}

		for name, test := range tests {
			delegation := Delegation{Paths: test.patterns}
			got := delegation.Matches(test.target)
			assert.Equal(t, test.expected, got, fmt.Sprintf("unexpected result in test '%s'", name))
		}
	})

	t.Run("threshold", func(t *testing.T) {
		delegation := &Delegation{}

		threshold := delegation.GetThreshold()
		assert.Equal(t, 0, threshold)

		delegation.Threshold = 1
		threshold = delegation.GetThreshold()
		assert.Equal(t, 1, threshold)
	})

	t.Run("terminating", func(t *testing.T) {
		delegation := &Delegation{}

		isTerminating := delegation.IsLastTrustedInRuleFile()
		assert.False(t, isTerminating)

		delegation.Terminating = true
		isTerminating = delegation.IsLastTrustedInRuleFile()
		assert.True(t, isTerminating)
	})

	t.Run("protected namespaces", func(t *testing.T) {
		delegation := &Delegation{
			Paths: []string{"1", "2"},
		}

		protected := delegation.GetProtectedNamespaces()
		assert.Equal(t, []string{"1", "2"}, protected)
	})

	t.Run("principal IDs", func(t *testing.T) {
		keyIDs := set.NewSetFromItems("1", "2")
		delegation := &Delegation{
			Role: Role{KeyIDs: keyIDs},
		}

		principalIDs := delegation.GetPrincipalIDs()
		assert.Equal(t, keyIDs, principalIDs)
	})
}

func TestAddRuleAndGetRules(t *testing.T) {
	targetsMetadata := initialTestTargetsMetadata(t)

	key1 := NewKeyFromSSLibKey(ssh.NewKeyFromBytes(t, targets1PubKeyBytes))
	key2 := NewKeyFromSSLibKey(ssh.NewKeyFromBytes(t, targets2PubKeyBytes))

	if err := targetsMetadata.AddPrincipal(key1); err != nil {
		t.Fatal(err)
	}
	if err := targetsMetadata.AddPrincipal(key2); err != nil {
		t.Fatal(err)
	}

	err := targetsMetadata.AddRule("invalid-threshold-rule", []string{key1.KeyID, key2.KeyID}, []string{"test/"}, 0)
	assert.ErrorIs(t, err, tuf.ErrInvalidThreshold)

	err = targetsMetadata.AddRule("test-rule", []string{key1.KeyID, key2.KeyID}, []string{"test/"}, 1)
	assert.Nil(t, err)
	assert.Contains(t, targetsMetadata.Delegations.Keys, key1.KeyID)
	assert.Equal(t, key1, targetsMetadata.Delegations.Keys[key1.KeyID])
	assert.Contains(t, targetsMetadata.Delegations.Keys, key2.KeyID)
	assert.Equal(t, key2, targetsMetadata.Delegations.Keys[key2.KeyID])
	assert.Contains(t, targetsMetadata.Delegations.Roles, AllowRule())

	rule := &Delegation{
		Name:        "test-rule",
		Paths:       []string{"test/"},
		Terminating: false,
		Role:        Role{KeyIDs: set.NewSetFromItems(key1.KeyID, key2.KeyID), Threshold: 1},
	}
	assert.Equal(t, rule, targetsMetadata.Delegations.Roles[0])

	rules := targetsMetadata.GetRules()
	assert.Equal(t, 2, len(rules))
	assert.Equal(t, []tuf.Rule{rule, AllowRule()}, rules)

	t.Run("error cases", func(t *testing.T) {
		targetsMetadata := initialTestTargetsMetadata(t)

		err := targetsMetadata.AddRule(tuf.AllowRuleName, nil, nil, 1)
		assert.ErrorIs(t, err, tuf.ErrCannotManipulateRulesWithGittufPrefix)

		err = targetsMetadata.AddRule("test-rule", []string{"missing-principal"}, nil, 1)
		assert.ErrorIs(t, err, tuf.ErrPrincipalNotFound)

		if err := targetsMetadata.AddPrincipal(key1); err != nil {
			t.Fatal(err)
		}

		err = targetsMetadata.AddRule("test-rule", []string{key1.KeyID}, nil, 2)
		assert.ErrorIs(t, err, tuf.ErrCannotMeetThreshold)

		// Test duplicated principal IDs are counted once for threshold
		err = targetsMetadata.AddRule("test-rule", []string{key1.KeyID, key1.KeyID}, nil, 2)
		assert.ErrorIs(t, err, tuf.ErrCannotMeetThreshold)
	})

	t.Run("nil delegations", func(t *testing.T) {
		targetsMetadata := &TargetsMetadata{}

		assert.Nil(t, targetsMetadata.GetRules())
	})

	t.Run("nil delegations returns principal not found", func(t *testing.T) {
		targetsMetadata := &TargetsMetadata{}

		err := targetsMetadata.AddRule("rule", []string{key1.KeyID}, []string{"test/"}, 1)
		assert.ErrorIs(t, err, tuf.ErrPrincipalNotFound)
	})

	t.Run("nil or empty roles slice", func(t *testing.T) {
		for _, roles := range [][]*Delegation{nil, {}} {
			targetsMetadata := &TargetsMetadata{
				Delegations: &Delegations{
					Keys:  map[string]*Key{key1.KeyID: key1},
					Roles: roles,
				},
			}

			err := targetsMetadata.AddRule("first-rule", []string{key1.KeyID}, []string{"first/"}, 1)
			assert.Nil(t, err)

			rules := targetsMetadata.GetRules()
			assert.Len(t, rules, 2)
			assert.Equal(t, "first-rule", rules[0].ID())
			assert.Equal(t, tuf.AllowRuleName, rules[1].ID())
		}
	})

	t.Run("roles without trailing allow rule preserves existing rules", func(t *testing.T) {
		existing := &Delegation{
			Name:  "existing-rule",
			Paths: []string{"existing/"},
			Role:  Role{KeyIDs: set.NewSetFromItems(key1.KeyID), Threshold: 1},
		}
		targetsMetadata := &TargetsMetadata{
			Delegations: &Delegations{
				Keys:  map[string]*Key{key1.KeyID: key1},
				Roles: []*Delegation{existing},
			},
		}

		err := targetsMetadata.AddRule("second-rule", []string{key1.KeyID}, []string{"second/"}, 1)
		assert.Nil(t, err)

		rules := targetsMetadata.GetRules()
		assert.Len(t, rules, 3)
		assert.Equal(t, "existing-rule", rules[0].ID())
		assert.Equal(t, "second-rule", rules[1].ID())
		assert.Equal(t, tuf.AllowRuleName, rules[2].ID())
	})
}

func TestUpdateDelegation(t *testing.T) {
	targetsMetadata := initialTestTargetsMetadata(t)

	key1 := NewKeyFromSSLibKey(ssh.NewKeyFromBytes(t, targets1PubKeyBytes))
	key2 := NewKeyFromSSLibKey(ssh.NewKeyFromBytes(t, targets2PubKeyBytes))

	if err := targetsMetadata.AddPrincipal(key1); err != nil {
		t.Fatal(err)
	}
	err := targetsMetadata.AddRule("test-rule", []string{key1.KeyID}, []string{"test/"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	assert.Contains(t, targetsMetadata.Delegations.Keys, key1.KeyID)
	assert.Equal(t, key1, targetsMetadata.Delegations.Keys[key1.KeyID])
	assert.Contains(t, targetsMetadata.Delegations.Roles, AllowRule())
	assert.Equal(t, &Delegation{
		Name:        "test-rule",
		Paths:       []string{"test/"},
		Terminating: false,
		Role:        Role{KeyIDs: set.NewSetFromItems(key1.KeyID), Threshold: 1},
	}, targetsMetadata.Delegations.Roles[0])

	if err := targetsMetadata.AddPrincipal(key2); err != nil {
		t.Fatal(err)
	}
	err = targetsMetadata.UpdateRule("test-rule", []string{key1.KeyID, key2.KeyID}, []string{"test/"}, 0)
	assert.ErrorIs(t, err, tuf.ErrInvalidThreshold)

	err = targetsMetadata.UpdateRule("test-rule", []string{key1.KeyID, key2.KeyID}, []string{"test/"}, 1)
	assert.Nil(t, err)
	assert.Contains(t, targetsMetadata.Delegations.Keys, key1.KeyID)
	assert.Equal(t, key1, targetsMetadata.Delegations.Keys[key1.KeyID])
	assert.Contains(t, targetsMetadata.Delegations.Keys, key2.KeyID)
	assert.Equal(t, key2, targetsMetadata.Delegations.Keys[key2.KeyID])
	assert.Contains(t, targetsMetadata.Delegations.Roles, AllowRule())
	assert.Equal(t, &Delegation{
		Name:        "test-rule",
		Paths:       []string{"test/"},
		Terminating: false,
		Role:        Role{KeyIDs: set.NewSetFromItems(key1.KeyID, key2.KeyID), Threshold: 1},
	}, targetsMetadata.Delegations.Roles[0])

	t.Run("error cases", func(t *testing.T) {
		targetsMetadata := initialTestTargetsMetadata(t)

		err := targetsMetadata.UpdateRule(tuf.AllowRuleName, nil, nil, 1)
		assert.ErrorIs(t, err, tuf.ErrCannotManipulateRulesWithGittufPrefix)

		err = targetsMetadata.UpdateRule("test-rule", []string{"missing-principal"}, nil, 1)
		assert.ErrorIs(t, err, tuf.ErrPrincipalNotFound)

		if err := targetsMetadata.AddPrincipal(key1); err != nil {
			t.Fatal(err)
		}

		err = targetsMetadata.UpdateRule("test-rule", []string{key1.KeyID}, nil, 2)
		assert.ErrorIs(t, err, tuf.ErrCannotMeetThreshold)

		// Test duplicated principal IDs are counted once for threshold
		err = targetsMetadata.UpdateRule("test-rule", []string{key1.KeyID, key1.KeyID}, nil, 2)
		assert.ErrorIs(t, err, tuf.ErrCannotMeetThreshold)

		err = targetsMetadata.UpdateRule("non-existent-rule", []string{key1.KeyID}, []string{"test/"}, 1)
		assert.ErrorIs(t, err, tuf.ErrRuleNotFound)
	})

	t.Run("preserves rules before updated rule", func(t *testing.T) {
		targetsMetadata := initialTestTargetsMetadata(t)
		if err := targetsMetadata.AddPrincipal(key1); err != nil {
			t.Fatal(err)
		}
		if err := targetsMetadata.AddRule("first-rule", []string{key1.KeyID}, []string{"first/"}, 1); err != nil {
			t.Fatal(err)
		}
		if err := targetsMetadata.AddRule("second-rule", []string{key1.KeyID}, []string{"second/"}, 1); err != nil {
			t.Fatal(err)
		}

		err := targetsMetadata.UpdateRule("second-rule", []string{key1.KeyID}, []string{"updated/"}, 1)
		assert.Nil(t, err)

		rules := targetsMetadata.GetRules()
		assert.Equal(t, "first-rule", rules[0].ID())
		assert.Equal(t, "second-rule", rules[1].ID())
		assert.Equal(t, []string{"updated/"}, rules[1].GetProtectedNamespaces())
	})
}

func TestReorderRules(t *testing.T) {
	targetsMetadata := initialTestTargetsMetadata(t)

	key1 := NewKeyFromSSLibKey(ssh.NewKeyFromBytes(t, targets1PubKeyBytes))
	key2 := NewKeyFromSSLibKey(ssh.NewKeyFromBytes(t, targets2PubKeyBytes))

	if err := targetsMetadata.AddPrincipal(key1); err != nil {
		t.Fatal(err)
	}
	if err := targetsMetadata.AddPrincipal(key2); err != nil {
		t.Fatal(err)
	}

	err := targetsMetadata.AddRule("rule-1", []string{key1.KeyID}, []string{"path1/"}, 1)
	if err != nil {
		t.Fatal(err)
	}

	err = targetsMetadata.AddRule("rule-2", []string{key2.KeyID}, []string{"path2/"}, 1)
	if err != nil {
		t.Fatal(err)
	}

	err = targetsMetadata.AddRule("rule-3", []string{key1.KeyID, key2.KeyID}, []string{"path3/"}, 1)
	if err != nil {
		t.Fatal(err)
	}

	tests := map[string]struct {
		ruleNames     []string
		expected      []string
		expectedError error
	}{
		"reverse order (valid input)": {
			ruleNames:     []string{"rule-3", "rule-2", "rule-1"},
			expected:      []string{"rule-3", "rule-2", "rule-1", tuf.AllowRuleName},
			expectedError: nil,
		},
		"rule not specified in new order": {
			ruleNames:     []string{"rule-3", "rule-2"},
			expectedError: tuf.ErrMissingRules,
		},
		"rule repeated in the new order": {
			ruleNames:     []string{"rule-3", "rule-2", "rule-1", "rule-3"},
			expectedError: tuf.ErrDuplicatedRuleName,
		},
		"unknown rule in the new order": {
			ruleNames:     []string{"rule-3", "rule-2", "rule-1", "rule-4"},
			expectedError: tuf.ErrRuleNotFound,
		},
		"unknown rule in the new order (with correct length)": {
			ruleNames:     []string{"rule-3", "rule-2", "rule-4"},
			expectedError: tuf.ErrRuleNotFound,
		},
		"allow rule appears in the new order": {
			ruleNames:     []string{"rule-2", "rule-3", "rule-1", tuf.AllowRuleName},
			expectedError: tuf.ErrCannotManipulateRulesWithGittufPrefix,
		},
	}

	for name, test := range tests {
		err = targetsMetadata.ReorderRules(test.ruleNames)
		if test.expectedError != nil {
			assert.ErrorIs(t, err, test.expectedError, fmt.Sprintf("unexpected error in test '%s'", name))
		} else {
			assert.Nil(t, err, fmt.Sprintf("unexpected error in test '%s'", name))
			assert.Equal(t, len(test.expected), len(targetsMetadata.Delegations.Roles),
				fmt.Sprintf("expected %d rules in test '%s', but got %d rules",
					len(test.expected), name, len(targetsMetadata.Delegations.Roles)))
			for i, ruleName := range test.expected {
				assert.Equal(t, ruleName, targetsMetadata.Delegations.Roles[i].Name,
					fmt.Sprintf("expected rule '%s' at index %d in test '%s', but got '%s'",
						ruleName, i, name, targetsMetadata.Delegations.Roles[i].Name))
			}
		}
	}
}

func TestRemoveRule(t *testing.T) {
	targetsMetadata := initialTestTargetsMetadata(t)

	key := NewKeyFromSSLibKey(ssh.NewKeyFromBytes(t, targets1PubKeyBytes))
	if err := targetsMetadata.AddPrincipal(key); err != nil {
		t.Fatal(err)
	}

	err := targetsMetadata.AddRule("test-rule", []string{key.KeyID}, []string{"test/"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, 2, len(targetsMetadata.Delegations.Roles))

	err = targetsMetadata.RemoveRule("test-rule")
	assert.Nil(t, err)
	assert.Equal(t, 1, len(targetsMetadata.Delegations.Roles))
	assert.Contains(t, targetsMetadata.Delegations.Roles, AllowRule())
	assert.Contains(t, targetsMetadata.Delegations.Keys, key.KeyID)

	err = targetsMetadata.RemoveRule(tuf.AllowRuleName)
	assert.ErrorIs(t, err, tuf.ErrCannotManipulateRulesWithGittufPrefix)

	err = targetsMetadata.RemoveRule("non-existent-rule")
	assert.ErrorIs(t, err, tuf.ErrRuleNotFound)
}

func TestRemovePrincipal(t *testing.T) {
	targetsMetadata := initialTestTargetsMetadata(t)

	key := NewKeyFromSSLibKey(ssh.NewKeyFromBytes(t, targets1PubKeyBytes))

	err := targetsMetadata.RemovePrincipal(key.KeyID)
	assert.ErrorIs(t, err, tuf.ErrPrincipalNotFound)

	err = targetsMetadata.AddPrincipal(key)
	assert.Nil(t, err)
	assert.Contains(t, targetsMetadata.Delegations.Keys, key.KeyID)

	key2 := NewKeyFromSSLibKey(ssh.NewKeyFromBytes(t, targets2PubKeyBytes))
	err = targetsMetadata.RemovePrincipal(key2.KeyID)
	assert.ErrorIs(t, err, tuf.ErrPrincipalNotFound)

	err = targetsMetadata.AddRule("test-rule", []string{key.KeyID}, []string{"test/"}, 1)
	assert.Nil(t, err)

	err = targetsMetadata.RemovePrincipal(key.KeyID)
	assert.ErrorIs(t, err, tuf.ErrPrincipalStillInUse)

	err = targetsMetadata.RemoveRule("test-rule")
	assert.Nil(t, err)

	err = targetsMetadata.RemovePrincipal(key.KeyID)
	assert.Nil(t, err)
	assert.NotContains(t, targetsMetadata.Delegations.Keys, key.KeyID)
}

func TestUpdatePrincipal(t *testing.T) {
	targetsMetadata := initialTestTargetsMetadata(t)

	key1 := NewKeyFromSSLibKey(ssh.NewKeyFromBytes(t, targets1PubKeyBytes))

	// Test updating non-existent principal
	err := targetsMetadata.UpdatePrincipal(key1)
	assert.ErrorIs(t, err, tuf.ErrInvalidOperationForMetadataVersion)
}

func TestGetPrincipals(t *testing.T) {
	targetsMetadata := initialTestTargetsMetadata(t)
	key1 := NewKeyFromSSLibKey(ssh.NewKeyFromBytes(t, targets1PubKeyBytes))
	if err := targetsMetadata.AddPrincipal(key1); err != nil {
		t.Fatal(err)
	}

	principals := targetsMetadata.GetPrincipals()
	assert.Equal(t, map[string]tuf.Principal{key1.KeyID: key1}, principals)

	key2 := NewKeyFromSSLibKey(ssh.NewKeyFromBytes(t, targets2PubKeyBytes))
	if err := targetsMetadata.AddPrincipal(key2); err != nil {
		t.Fatal(err)
	}

	principals = targetsMetadata.GetPrincipals()
	assert.Equal(t, map[string]tuf.Principal{key1.KeyID: key1, key2.KeyID: key2}, principals)
}

func TestAllowRule(t *testing.T) {
	allowRule := AllowRule()
	assert.Equal(t, tuf.AllowRuleName, allowRule.Name)
	assert.Equal(t, []string{"*"}, allowRule.Paths)
	assert.True(t, allowRule.Terminating)
	assert.Empty(t, allowRule.KeyIDs)
	assert.Equal(t, 1, allowRule.Threshold)
}
