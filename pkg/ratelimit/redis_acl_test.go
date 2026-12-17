// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package ratelimit

import (
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	v1beta1 "github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1"
)

// TestNewRedisLimiterACLUsername checks that the limiter authenticates as the
// ACL user from THV_SESSION_REDIS_USERNAME (fork), as session storage does.
// Without it the client authenticates as "default" and an ACL-only Redis
// rejects it (PAIINFRA-617).
func TestNewRedisLimiterACLUsername(t *testing.T) {
	for _, tc := range []struct {
		name      string
		username  string
		wantError string
	}{
		{name: "ACL user from env", username: "toolhive-sessions"},
		{name: "unset username authenticates as default", username: "", wantError: "WRONGPASS"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mr := miniredis.RunT(t)
			mr.RequireUserAuth("toolhive-sessions", "sessions-password")
			t.Setenv(redisUsernameEnvVar, tc.username)
			t.Setenv(redisPasswordEnvVar, "sessions-password")

			limiter, closer, err := NewRedisLimiter(MiddlewareParams{
				Namespace: "default", ServerName: "acl-server", RedisAddr: mr.Addr(),
				Config: &v1beta1.RateLimitConfig{Shared: &v1beta1.RateLimitBucket{
					MaxTokens: 1, RefillPeriod: metav1.Duration{Duration: time.Minute},
				}},
			})
			if tc.wantError != "" {
				require.ErrorContains(t, err, tc.wantError)
				assert.Nil(t, limiter)
				assert.Nil(t, closer)
				return
			}
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, closer.Close()) })
			decision, err := limiter.Allow(t.Context(), "tool", "user")
			require.NoError(t, err)
			assert.True(t, decision.Allowed)
		})
	}
}
