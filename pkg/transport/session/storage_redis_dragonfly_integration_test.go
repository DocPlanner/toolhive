// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package session

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/stacklok/toolhive-core/redisconn"
)

// DocPlanner fork: proxy and vMCP sessions are stored in Dragonfly. Since
// v0.51.0 the owner-checked operations run Lua scripts (EVAL with cjson) that
// declare their single key. This test runs them against a Dragonfly container,
// with an owner binding that contains a NUL byte, as real bindings do.

const testDragonflyImage = "ghcr.io/dragonflydb/dragonfly:v1.38.1"

func TestIntegration_DragonflySessionOwnership(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        testDragonflyImage,
			ExposedPorts: []string{"6379/tcp"},
			WaitingFor:   wait.ForListeningPort("6379/tcp").WithStartupTimeout(time.Minute),
		},
		Started: true,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = container.Terminate(context.Background()) })
	host, err := container.Host(ctx)
	require.NoError(t, err)
	port, err := container.MappedPort(ctx, "6379/tcp")
	require.NoError(t, err)

	storage, err := NewRedisStorage(ctx, redisconn.Config{Addr: host + ":" + port.Port()},
		"thv:dragonfly-test:", time.Hour)
	require.NoError(t, err)
	t.Cleanup(func() { _ = storage.Close() })

	const owner = "issuer\x00subject"
	sess := NewProxySession("owned-session")
	sess.SetMetadata(MetadataKeyIdentityBinding, owner)
	require.NoError(t, storage.Create(ctx, sess))

	loaded, err := storage.LoadIfOwner(ctx, "owned-session", owner)
	require.NoError(t, err)
	assert.Equal(t, "owned-session", loaded.ID())

	_, err = storage.LoadIfOwner(ctx, "owned-session", "issuer\x00other")
	require.ErrorIs(t, err, ErrSessionNotFound)

	sess.SetMetadata("extra", "value")
	stored, err := storage.StoreIfOwner(ctx, sess, owner)
	require.NoError(t, err)
	assert.True(t, stored)
	stored, err = storage.StoreIfOwner(ctx, sess, "issuer\x00other")
	require.NoError(t, err)
	assert.False(t, stored)

	deleted, err := storage.DeleteIfOwner(ctx, "owned-session", "issuer\x00other")
	require.NoError(t, err)
	assert.False(t, deleted)
	deleted, err = storage.DeleteIfOwner(ctx, "owned-session", owner)
	require.NoError(t, err)
	assert.True(t, deleted)
	_, err = storage.Load(ctx, "owned-session")
	require.ErrorIs(t, err, ErrSessionNotFound)
}
