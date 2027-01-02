// Copyright The gittuf Authors
// SPDX-License-Identifier: Apache-2.0

package github

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestWithGitHubTokenSource(t *testing.T) {
	options := &Options{}

	tokenSource := &TokenSourceEnvironment{}
	option := WithGitHubTokenSource(tokenSource)
	option(options)

	assert.Equal(t, tokenSource, options.GitHubTokenSource)
}

func TestDefaultOptions(t *testing.T) {
	assert.Equal(t, DefaultGitHubBaseURL, DefaultOptions.GitHubBaseURL)
	assert.Equal(t, &TokenSourceEnvironment{}, DefaultOptions.GitHubTokenSource)
}

func TestWithGitHubBaseURL(t *testing.T) {
	tests := []struct {
		name     string
		baseURL  string
		expected string
	}{
		{
			name:     "no trailing slash",
			baseURL:  "https://github.com",
			expected: "https://github.com",
		},
		{
			name:     "trailing slash is trimmed",
			baseURL:  "https://github.com/",
			expected: "https://github.com",
		},
		{
			name:     "enterprise trailing slash is trimmed",
			baseURL:  "https://github.example.com/",
			expected: "https://github.example.com",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			options := &Options{}

			option := WithGitHubBaseURL(test.baseURL)
			option(options)

			assert.Equal(t, test.expected, options.GitHubBaseURL)
		})
	}
}

func TestWithRSLEntry(t *testing.T) {
	options := &Options{}

	option := WithRSLEntry()
	option(options)

	assert.True(t, options.CreateRSLEntry)
}

func TestWithUseGitHubAPI(t *testing.T) {
	options := &Options{}

	option := WithUseGitHubAPI()
	option(options)

	assert.True(t, options.UseGitHubAPI)
}

func TestTokenSourceEnvironment(t *testing.T) {
	t.Run("with valid GITHUB_TOKEN env var", func(t *testing.T) {
		t.Setenv("GITHUB_TOKEN", "test-token")
		source := &TokenSourceEnvironment{}
		token, err := source.Token(context.Background())
		assert.NoError(t, err)
		assert.Equal(t, "test-token", token)
	})
	t.Run("with empty GITHUB_TOKEN env var", func(t *testing.T) {
		t.Setenv("GITHUB_TOKEN", "")
		source := &TokenSourceEnvironment{}
		token, err := source.Token(context.Background())
		assert.NoError(t, err)
		assert.Equal(t, "", token)
	})
}
