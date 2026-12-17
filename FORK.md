# DocPlanner fork of ToolHive

`dp-stable` is DocPlanner's release branch: upstream `stacklok/toolhive` tags merged in, plus the
fork patches we carry. Upstream releases are brought in with a merge commit
(`Merge upstream vX.Y.Z into dp-stable`), never a rebase.

Merge base: upstream **v0.71.0** (`3e1b3c26c`), merged in the "Merge upstream v0.71.0 into dp-stable"
commit of PAIINFRA-253. That PR first merges **v0.51.4** (`61aaf42df`) in a commit of its own: it is the
fallback image if v0.52+ fails on staging, and it runs on the v0.71.0 CRDs (they are additive).
v0.50.0 to v0.51.3 and v0.52.0 to v0.70.1 were not merged one by one.

Goal: carry as few patches as possible. Each row below says what the patch does, why DocPlanner
needs it, and when it can go. Check the "Drop when" column on every upstream merge.

## Patch inventory

Commits are the fork commits that introduced the behaviour. Where a row says "merge", the behaviour
was re-applied by hand in a merge commit (see [Changes that live only in a merge
commit](#changes-that-live-only-in-a-merge-commit)), so replaying the commits alone loses it.

### Operator

| Change | Why | Commit(s) | Drop when |
|---|---|---|---|
| `GenerationChangedPredicate` on every primary watch; vMCP `MaxConcurrentReconciles=3` | Status-only updates started full reconciles, and one slow vMCP blocked the others | `2c68591f2` | Upstream filters status-only events |
| Follow-ups the predicate needs: MCPRegistry keeps reconciling after adding its finalizer, MCPRemoteProxy requeues and watches MCPGroup, EmbeddingServer stays Failed on an invalid PodTemplateSpec, MCPServer reconciles on annotation changes (restart annotation) | The predicate hides these changes | `c7660fbb4`, `1960086e7`, `b3b0da4b1`, `198b61950` | Together with the predicate |
| vMCP Service/Deployment AlreadyExists and Conflict errors requeue (in upstream's `createDeployment`/`updateDeployment` since v0.47.1) | Create/update races marked the vMCP as failed | `0532bd27f`, merge v0.47.1 | Upstream requeues on these errors |
| vMCP drift check also compares nodeSelector, tolerations and affinity | Scheduling changes did not roll the vMCP | `3a8e50139` (the MCPServer StatefulSet cleanup from the same commit was removed in PAIINFRA-243: since upstream #6379 the MCPServer owns a StatefulSet with that name) | Upstream checks scheduling drift |
| Explicit `spec.config.backends` merged with the discovered backends (explicit wins on the same name) | Hubs declare remote backends there; upstream overwrites the list | `8e474c8b2` | Upstream merges static backends |
| MCPServer Service reconciled before the Deployment; `status.URL` follows port changes. Since v0.71.0 the drift check is upstream's `ServicePortsDrifted` (it compares `targetPort` too) with the TLS listener port | A port change left vMCP routing to a stale port | `5df636980`, merge v0.71.0 | Upstream updates the Service before the Deployment and updates the URL |
| RunConfig checksum taken from the ConfigMap writer | A stale cache read meant config changes did not roll the pods | `e88959899` | Upstream stops reading the checksum back |
| Proxyrunner and vMCP pods take nodeSelector, tolerations and affinity from `spec.podTemplateSpec`; operator PodDisruptionBudget. Since v0.47.1 a field set in `resourceOverrides.proxyDeployment` wins and an unset field falls back to the template (`mcpServerProxyScheduling`, used by build and drift check) | Proxies must run on the backend's node pool; HA for the operator | `5b6448a0d`, merge v0.47.1 | Upstream schedules the proxyrunner from the template (or our values move to `resourceOverrides.proxyDeployment`) |
| Proxyrunner deletes a stuck old-revision pod when a StatefulSet rollout stalls (`pods: delete` in the roles and in the chainsaw Role fixtures) | Rollouts hung on a crash-looping old pod | `baa5927f2`, `9c8b62f61`, `84a67305c` | Upstream handles stalled rollouts |
| Operator ClusterRole and RoleBinding names from `operator.rbacName` | The prod and stg operators run in the same cluster | `808a8a693` | Upstream templates the names |
| `sessionStorage.usernameRef`: Redis ACL username for MCPServer, MCPRemoteProxy and vMCP. The env builders also give upstream's global default password (`DefaultRedisConfig`, injected since v0.71.0) when `sessionStorage` is unset | Our Dragonfly uses ACL users, not only a password | `8d09330f5`, merge v0.28.3, merge v0.51.4, merge v0.71.0 | Upstream adds a username field |
| Go validation of the auth-server Redis storage block (`validateAuthServerStorage` in `mcpexternalauthconfig_types.go`): `redis` required for type `redis`, `addr` or `sentinelConfig` (not both), `clusterMode` needs `addr`, `sentinelTls` needs `sentinelConfig` | A wrong storage block gets a clear validation error, not a failure when the auth server starts. An earlier version of this file listed it as dropped in v0.42.1; the code was never removed | `8d09330f5`, merge v0.28.3, merge v0.32.0 | Upstream CEL rules cover the same checks |
| MCPOIDCConfig `allowedClientIds`, optional `oidcConfigRef.audience`, `client_id` fallback in the token validator (`validateAudienceOrClientID`; upstream's new subject restriction still applies after it) | Cognito `client_credentials` tokens have no `aud` | `6d9eee4c1`, `78034a265`, `106deb1b5`, merge v0.71.0 | Upstream validates by client ID |
| `MCPServer.spec.secrets` list key is `name` + `key` | One Secret supplies several keys | `b736c5bbb` | Upstream changes the list key |
| vMCP status setters (`SetPhase`, `SetMessage`, `SetCondition`, `SetURL`, `SetObservedGeneration`) skip a value equal to the current status. This part of `8071da52d` stayed when the rest was dropped in the v0.49.0 merge | Avoided status writes that changed nothing | `8071da52d` | Now: upstream's `MutateAndPatchStatus` skips an empty patch. Remove in its own PR |

### Auth, auth server, authz, audit

| Change | Why | Commit(s) | Drop when |
|---|---|---|---|
| 401 with `WWW-Authenticate` when `authz.primaryUpstreamProvider` has no token (empty provider names ignored) | Clients log in again on 401, not on 403. Upstream #6846 (v0.56) answers 401 only when the session has no upstream access token at all, not when the required provider is missing and another one is present | `44b70f6a5`, `f387a57f2`, merge v0.71.0 | Upstream returns 401 for a missing required provider |
| `upstreamInject` with `providerName: caller` forwards the already-validated caller bearer token to the backend. Since v0.71.0 it refuses an identity admitted after its token expired (#7339); other providers go through upstream's `upstreamCredentials` | Lets a backend authenticate the hub caller with the same token, without the embedded auth server | `c333920ac`, merge v0.71.0 | Upstream supports forwarding the caller token |
| DCR and CIMD without `scope` default to `scopesSupported` (RFC 7591) | Clients that register without `scope` got no scopes. Upstream grants `DefaultScopes` ∩ `scopesSupported` since v0.47 (#6186) | `16c2fba5e`, `7019ea20c`, merge v0.47.1 | `baselineClientScopes` set to `scopesSupported` in our values gives the same result |
| Upstream-token writes (`StoreUpstreamTokens` and, since v0.49.0, `CompareAndSwapUpstreamTokens`) use WATCH/MULTI instead of Lua, through one helper (`writeUpstreamTokens`). The CAS compares the stored refresh token inside the watched transaction. `redis_dragonfly_integration_test.go` runs them against a Dragonfly container | Upstream's scripts build the user-set keys at run time (`ARGV[4]..userID`); Dragonfly rejects keys a script did not declare | `907d7040d`, merge v0.28.3, merge v0.49.0 | Upstream stops using Lua there, or we leave Dragonfly (the Dragonfly test's first case fails when Dragonfly accepts undeclared keys) |
| `DeleteUpstreamTokensForProvider` uses WATCH/MULTI instead of upstream's `deleteUpstreamTokensForProviderScript` (#7303, v0.69). It watches the row, the session index and the row's user set, type-checks both sets before any change (WRONGTYPE leaves everything as it was), and retries when a watched key changes. The Dragonfly test also runs every other auth server script once, to catch a new undeclared key | The script builds the user-set key as `ARGV[1]..userID`, which Dragonfly rejects | "Run the per-provider upstream token delete without Lua on Dragonfly" (PAIINFRA-253) | Together with the row above |
| Audit user name falls back to the `username` claim | Cognito access tokens have no `name` or `email` | `a40493885` | Upstream reads `username` |
| Client JSON-RPC responses (replies to elicitation, sampling, roots) pass through authz and the validating webhook. A body that upstream's strict `DecodeMessage` admitted as a reply (no `method`, exactly one of `result`/`error`, no duplicate or aliased members) is marked in the context (`mcp.IsAdmittedClientResponse`); `GetParsedMCPRequest` stays nil, as upstream's consumers expect. Only the authz middleware reads the marker. `RepublishParsedMCPRequest` still accepts requests only | Upstream answers them with 400, so server-to-client requests never complete | `f22ee7fa6`, v0.42.1 follow-up, merge v0.51.4, "Keep upstream's parsed-request contract for client replies" | Upstream parses responses |

### Proxy runner and transport

| Change | Why | Commit(s) | Drop when |
|---|---|---|---|
| `TOOLHIVE_PROXY_SESSION_TTL` sets the proxy session TTL | No CRD field exists; we set 24 h (docplanner-helm `mcpservers.yaml`) to match vMCP sessions | `3a0b285c6`, `d104dfc9f` | Upstream adds a TTL field |
| Proxy Redis session store built by `newTransportSessionStorage` (ACL username; since v0.71.0 also upstream's session TLS settings) | See `usernameRef` above | `8d09330f5`, merge v0.71.0 | With `usernameRef` |
| Rate limiter Redis client (`ratelimit.NewRedisLimiter`, used by the proxy runner and the vMCP) authenticates with the ACL username from `THV_SESSION_REDIS_USERNAME` | See `usernameRef` above. Without it the limiter logs in as `default`, and on 2026-11-17 seven staging vMCP pods crash-looped with `WRONGPASS` when base chart 0.29.0 turned rate limiting on. For the ACL, see "Rate limiting on Dragonfly" in [Notes](#notes) | "Authenticate rate limiter as the Redis ACL user" (PAIINFRA-617) | With `usernameRef` |
| Proxy tuning env from `spec.env` mirrored into the runner process; on Kubernetes the proxy keeps running after repeated backend health failures (`pkg/runner/proxy_env.go`; since v0.71.0 it returns upstream's `failureCounted` outcome) | The env reached only the backend container, so the proxy kept a 2 h TTL and backends idle for 2 h answered 404 | `48c702ff2`, merge v0.51.4, merge v0.71.0 | Upstream exposes these settings |
| The Host header stays the configured target host when `backend_url` pins a pod IP, both in `RoundTrip`'s session routing (moved there from `Rewrite` in v0.51) and in the re-initialize replay; any other Host is rewritten to the URL host, as upstream does | Backends with strict host validation rejected the pod IP | `ce851b471`, v0.42.1 follow-up, merge v0.51.4 | Upstream keeps the target Host |
| HTTP 400 "no valid session ID" or "expired session ID" counts as a lost session (re-initialize and replay on upstream's owner-bound recovery); only the first 4 KiB of the body are read | TypeScript SDK servers and mcp-for-argocd answer 400, not 404 | `8abac892e`, `16ffb4874`, merge v0.42.1, merge v0.51.4 | Upstream treats these as session loss |
| Streamable proxy answers a timeout or failure with a JSON-RPC error, not HTTP 504/500 | vMCP got a transport error instead of a call error | `cce5872bd` | Upstream returns JSON-RPC errors |

### Virtual MCP server

| Change | Why | Commit(s) | Drop when |
|---|---|---|---|
| Backend init timeout: upstream's `operational.timeouts.backendInit` (v0.50) wins; when it is unset, `failureHandling.healthCheckTimeout`, else `timeouts.default` (`serve_timeouts.go`, used by upstream's `sessionFactoryOptions`) | The configured timeouts were not wired to backend initialization | `5feb1b1c9`, merge v0.23.1, merge v0.51.4 | Every rendered vMCP sets `backendInit` (PAIINFRA-257); then drop the fallback |
| Session TTL from the config file, the `--session-ttl` flag winning | Session lifetime must match the 24 h of the proxies | `d104dfc9f` | Upstream wires `sessionTTL` |
| Session Redis ACL username wired on the Serve path (since v0.71.0 in upstream's `sessionRedisConfig`, which the optimizer store also uses) | See `usernameRef` above | `bafe4d46a`, merge v0.71.0 | With the row above |
| Health probes between vMCPs neither create sessions nor list capabilities; the probe header never sets the `healthcontext` marker; a probe may only initialize (`initialize` or the 2026-07-28 `server/discover`), ping and list (else 403). The header constants live in `health/context` so `pkg/vmcp/client` does not import `pkg/vmcp/health` | A hub probing peer vMCPs opened a session with backend connections per probe; the header must not switch outgoing auth to service credentials | `46dd7a465`, `37d40cf78`, `43623c120`, `b135a6d9b` | Upstream has a lightweight peer probe |
| Health checks of Kubernetes-managed MCPServer backends use the reconciled workload status; others keep the MCP probe (`backendChanged` also restarts the check on a workload status change, next to upstream's AuthConfig check) | Each periodic check opened a full MCP session to every backend | `5d7663669`, merge v0.47.1 | Upstream reads workload status |
| Backend call errors wrapped with their class (`wrapBackendError`) on call, read and prompt | A backend timeout reached the client as a generic error, so the timeout chain could not be told apart | `cce5872bd` | Upstream classifies backend errors on every path |
| `Terminate` of a session whose storage record is already gone also removes the cached copy (`sm.sessions.Remove`). This part of `036974570` stayed when the rest was dropped in the v0.71.0 merge | The backend connections of an expired session close at once, not at upstream's next sweep (#6932) | `036974570` | Upstream removes the cached copy on that path |
| Partial capabilities: a query that misses a backend is marked partial and cached at most 5 s (a per-entry TTL in upstream's singleflight caching aggregator since v0.71.0); a `tools/call` for a tool the session lacks tops the store up (own caller, not optimizer, add-only, inside upstream's `openRequests`); `capabilityQueryTimeout` 10 s | Upstream caches a partial view for the full TTL and fills a store once, so calls failed with "tool not found" (PAIINFRA-343) | `d6d76710c`, `e2393c8d7`, `96a25efd3`, merge v0.71.0 | Upstream fixes #5786; replace the timeout with #6411 (v0.45) |

### CI, tests, dependencies

| Change | Why | Commit(s) | Drop when |
|---|---|---|---|
| Jobs on `ubuntu-latest`; golangci-lint (v2.15.0 since v0.71.0) with `only-new-issues`; reusable workflows called as `./.github/workflows/...` (upstream moved to `$/` in v0.51) | The public repo gets no large runners; upstream's lint debt must not block fork PRs | `b387fe750`, merge v0.51.4, merge v0.71.0 | Never (fork CI) |
| Lifecycle e2e with 4 ginkgo processes (`E2E_PROCS`, next to upstream's `!entra-live` filter); optimizer e2e timeout 90 s; managed-backend health assertion skipped | Smaller runners; managed backends are checked from workload status | `22368126a`, `05373f634`, `560253e96`, merge v0.71.0 | With the runner and health rows |
| `golang.org/x/net` v0.64.0 (and `golang.org/x/crypto` v0.60.0), above v0.71.0 | GO-2026-7051 and GO-2026-7052 failed govulncheck | `3261bad53` | Upstream's `go.mod` is at or above these versions (main is at x/net v0.65.0) |
| govulncheck ignores GO-2026-6810, -6811, -6812 and -6813 (go-jose v3, no fixed release) | fosite v0.49.0 needs go-jose v3. `fositejose.IsUnsafeJWS` refuses the unsafe input before fosite parses it, and nothing decrypts a JWE with v3 | `7939e87b5` | Upstream `def048196` (#7597, fosite replaced by Authelia) is merged |

## Notes

**Partial capabilities.** Upstream fills a session's tool store once per pod and caches a partial
aggregation for 30 s (#5786). Since #6216 the core also checks calls against the cached advertised
view, so the 5 s partial TTL matters on both paths. With a 3 s `capabilityQueryTimeout` about a
quarter of the production hub aggregations were partial on 2026-10-15.

**Sessions across pods (v0.42.1).** mcpcompat registers a session (and runs `OnRegisterSession`)
only while it serves `initialize`, before the client gets the session ID. Any other pod rehydrates
the session without the hook, and go-sdk refuses a second `initialize`. So the binding can no longer
be rewritten by a GET or a repeated initialize (`TestCrossPodSessionRebind`), and a call can no
longer arrive before the binding exists. mcpcompat runs before-hooks for tools only, so a pod that
rehydrates a session serves no resources or prompts for it (upstream gap; `TestCrossPodRehydration`
covers tools only). Accepted for PAIINFRA-209: in Datadog APM from 2026-09-16 to 2026-10-16 the hub
backends got no `resources/read`, `resources/templates/list`, `prompts/list` or `prompts/get`; every
`resources/list` was the hubs' own capability discovery.

**Rate limiting on Dragonfly.** The limiter uses the sessions Redis user (`sessionStorage.usernameRef`).
Its Lua script declares every key it uses (`KEYS[i]`), so Dragonfly runs it. go-redis sends `EVALSHA` and
falls back to `EVAL`, and the script calls `TIME`, `HMGET`, `HSET` and `EXPIRE` on keys
`thv:rl:{namespace:name}:*`. The sessions ACL user must allow these commands on `~thv:rl:*`, or each check
fails with `NOPERM` and the limiter lets the request through (fail-open). The ACL lives in platform-apps
(PAIINFRA-617).

## Changes that live only in a merge commit

Some fork behaviour was re-applied by hand while resolving an upstream merge, so it exists in no
standalone commit. Replaying the fork's commits onto a fresh upstream tag (instead of merging) would
silently lose it. Port these explicitly.

### `74e7a003a` — Merge upstream v0.23.1

Upstream moved the vMCP server wiring from `cmd/vmcp/app/commands.go` to `pkg/vmcp/cli`. The fork's
changes to the old file were re-applied in the new package: backend init timeout
(`backendInitTimeoutFromConfig`, `5feb1b1c9`), backend request and write timeouts
(`backendRequestTimeoutsFromConfig`, `serverWriteTimeoutFromConfig`, `3533730ce`) and the session TTL
(`d104dfc9f`), all in `pkg/vmcp/cli/serve_timeouts.go`.

### Merge upstream v0.28.3

Upstream moved the auth-server and session Redis clients onto toolhive-core's `redis` package.
Re-applied: WATCH/MULTI upstream-token writes (`queueUpstreamIndexTTL`, `907d7040d`), the session
Redis ACL username (`buildSessionDataStorage`, `8d09330f5`), Redis credential env injected once after
`resourceOverrides` (`buildSessionRedisCredentialEnvVars`), `TOOLHIVE_PROXY_SESSION_TTL` as the
RunConfig fallback and `--session-ttl` winning over `sessionTTL` (`d104dfc9f`).

### `75ba8d1d5` — Merge upstream v0.39.0

Kept: Service before Deployment with merged labels and annotations (`5df636980`, `e88959899`) and
`mergeStaticBackends` (`8e474c8b2`). `PodTemplateSpecBuilder.SchedulingSpec()` stays for MCPServer and
the vMCP drift check.

### `3f02521c8` — Merge upstream v0.42.1

v0.40.0 replaced `mark3labs/mcp-go` with toolhive-core `mcpcompat` over the official go-sdk (#5729).
mcpcompat has no idle sweep, session-ID-manager resolver, unregister hook, resource hooks or
`SendNotificationToSpecificClient`, so the fork code built on them was dropped or rewritten. The
last two rows (client replies, Host header) are in the follow-up commit "Narrow the client-reply and
Host header patches", on top of the merge:

| Behaviour | How it was re-applied |
|---|---|
| Capability refresh | `serve_refresh.go` triggers upstream's per-session `list_changed` sink (`buildListChangedSink`) stored in `Server.refreshSinks`, instead of clearing stores and notifying through mcp-go |
| Listen-stream guard | One HTTP middleware (`listenStreamGuardMiddleware`) using the stored binding: 403 for another identity, everything else left to the SDK |
| Per-backend timeouts | `requestTimeout(WorkloadID)` in upstream's `newStreamableHTTPClient` and `buildModernHTTPClient` instead of the fixed 30 s |
| No synthesized `structuredContent` | `toolResultFromMCP` takes `hasOutputSchema` |
| Peer probe | `peerProbeMiddleware` placed inside upstream's auth middleware (upstream now wraps auth in audit) |
| Idle close of cached sessions | `FactoryConfig.IdleTTL` kept next to upstream's `BackendHealth` gate |
| Partial-capabilities top-up | The call hook passes the tool name; the owner check reuses `enforceSessionBinding` |
| Client JSON-RPC responses | Narrowed: a reply needs no `method` member and a `result` or `error` (a webhook patch that removes `method` must fail closed, upstream test); one `IsClientResponse` check in authz and the validating webhook |
| Host header | `RoundTrip` keeps only the configured target host and rewrites any other value (upstream's host-injection regression test) |

### `1d26445f1` — Merge upstream v0.47.1

The fork's legacy MCPServer StatefulSet cleanup (`3a8e50139`) was removed in the commit before the
merge (PAIINFRA-243): since v0.45.0 (#6379) the MCPServer owns a StatefulSet with that name.

| Behaviour | How it was re-applied |
|---|---|
| Service before Deployment | Kept before the Deployment; upstream's `ensureWorkloadStatefulSet` runs at the end of the reconcile |
| Proxy scheduling | `mcpServerProxyScheduling` merges `resourceOverrides.proxyDeployment` (wins per field) with `spec.podTemplateSpec`; build and drift check both use it |
| vMCP create/update races | AlreadyExists and Conflict requeue moved into `createDeployment` and `updateDeployment` |
| Embedded auth server issuer | `newOIDCAuthMiddleware` and the token validator take the required upstream provider and the new issuer option |
| DCR/CIMD default scope | `ValidateScopes` keeps the fork default (whole allowed set) with upstream's new 3-value signature; `droppedDefaults` is always nil |
| Health `backendChanged` | Workload type and managed-workload status checks added next to upstream's AuthConfig check |

### Merge upstream v0.49.0

| Behaviour | How it was re-applied |
|---|---|
| Upstream-token CAS without Lua | Upstream's `storeUpstreamTokensScript` and new `casUpstreamTokensScript` (#6548) are not used. `StoreUpstreamTokens` and `CompareAndSwapUpstreamTokens` share `writeUpstreamTokens` (WATCH/MULTI). No new Redis commands, so the `toolhive-auth` ACL needs no change |
| Cache eviction | Upstream's buffer-and-drain `onEvict` (#6549) replaces the fork's `detached` map; `Remove` and `EvictIdle` remove under `mu` and drain afterwards |
| Redis ACL username | `redisconn.Config.Username` set next to upstream's set-but-empty password check (#6551) in `buildSessionDataStorage`; `newTransportSessionStorage` kept for the proxy runner |

### Merge upstream v0.51.4

| Behaviour | How it was re-applied |
|---|---|
| Client JSON-RPC responses | Ported onto upstream's admission rewrite (a6e228c98, GHSA fix: every POST body is validated regardless of `Content-Type`). `parsedMCPMessage` recognises an admitted response (after the v0.71.0 merge it is marked in the context, not published); the raw-body `isClientResponse` check is gone because `DecodeMessage` already rejects method/result mixes, duplicates and aliases. Upstream's `client_response` cases in `TestMiddlewareNonJSONPostCedarDecisions` expect 200 in the fork |
| Transparent proxy | Rebuilt from upstream's owner-bound version (sessions bound to `iss + sub`, v0.51.0). Re-applied: 400 lost-session re-init, logical Host on routing and replay, shallow `/health`, session TTL from env, keep running on Kubernetes |
| Redis credential env | Fork `usernameRef` + `passwordRef` builders kept; upstream's global default Redis password used when `sessionStorage` is unset |
| Auth server Redis | Fork WATCH/MULTI write kept; upstream's `newStoredUpstreamTokens` (with `SessionExpiresAt`) used by it |
| Backend init timeout | Upstream's `sessionFactoryOptions` taken; `backendInitTimeoutFromConfig` prefers `timeouts.backendInit` |
| Peer probe | `ParsingMiddleware` now rejects an unparsable probe body with 400 before the probe check (was 403) |

### Merge upstream v0.71.0

| Behaviour | How it was re-applied |
|---|---|
| Redis credential env | Builders take upstream's injected `DefaultRedisConfig` instead of reading the operator env; `usernameRef` kept next to the new `sessionStorage.tls` |
| Session TLS | `newTransportSessionStorage` (proxy runner) and `sessionRedisConfig` (vMCP) pass upstream's TLS settings and keep the ACL username |
| Token validator | `client_id` fallback moved into `validateAudienceOrClientID`, called from upstream's `validateClaimsExceptExpiry`; `allowedClientIds` set in upstream's `oidcTokenValidatorConfig`; the required-provider check writes into upstream's `failed` map (now `map[string]error`) |
| MCPServer Service | Fork's early Service update passes upstream's `tlsListener`; upstream's port drift check replaces the fork's `targetPort` check |
| Partial capabilities | Per-entry TTL in upstream's rewritten caching aggregator (`store`, `lookup`, `pruneExpired`); `Metadata.Partial` kept next to upstream's `UnavailableLists` |
| Tool top-up | Fork check runs before upstream's `openRequests.begin` |
| Storage validation | `validateAuthServerStorage` call moved into the embedded auth server validation after upstream split it |

## Dropped patches

Patches that no longer change anything relative to upstream, or whose code path upstream removed.
They stay in history; don't re-apply them on a replay.

| Commit | Patch | Why it was dropped |
|---|---|---|
| `a75f5027b` | Preserve OIDC config ref resource URL | Upstream has the same field and fallback since v0.23.1. |
| `66be6ebe9` | Accept `best_effort` partial failure mode | Upstream accepts it since v0.22.0 (#4865). |
| `87be189f6` | Restore embedding config resolution | Upstream's `populateOptimizerEmbeddingService` resolves it. |
| `690846dd8` | `InlineAuthzConfig.primaryUpstreamProvider` on `VirtualMCPServer` | Upstream added it in v0.27.1. Dropped in the v0.28.3 merge. |
| `4cca58224` | Prefer the caller's live identity on backend requests | Upstream #5335 (v0.28.0). Dropped in the v0.28.3 merge. |
| `e492cbfad` | Bind sessions to the `sub` claim | Upstream #5378 binds to `(iss, sub)`. Dropped in the v0.29.3 merge. |
| `ee63a49a8`, `fd01fce88`, `f690bcd97`, `6ab79d0b9` | Session owner URL, forwarding to the owner pod, claim, handover, dial fail-fast | v0.32.0 restores a session on any pod (#5650). Dropped in the v0.32.0 merge. |
| `f7d033ff9`, `704a5c162`, `16ffb4874` (vMCP part), `c40943a83` | Reconnect expired backend sessions; live-session rebuild in the tool handlers | Each backend call uses a new client (#5622). Dropped in the v0.32.0 merge. |
| `c9ab3ccbc`, `560c1d023` (`CreatorIdentity`), `517f94007`, `e755493fe` | Safe publication of refreshed sessions | No session rebuild any more. Dropped in the v0.32.0 merge. |
| `b2dbce4b7` | Refresh on a backend `list_changed` | Upstream #5965/#5971 do it. Dropped in the v0.32.0 merge. |
| `7a6c9a2f3` | Restore with the owner's live identity | Upstream #5650. Dropped in the v0.32.0 merge. |
| `8d09330f5` (alias) | Redis `address` alias of `addr` | All values use `addr` (PAIINFRA-219). Dropped in the v0.32.0 merge. |
| `5b6448a0d` (remote proxy part) | `MCPRemoteProxy.spec.podTemplateSpec` | Upstream #5531 (v0.37.0). Dropped in the v0.39.0 merge. |
| `8e474c8b2` (env sort) | Sorted vMCP env, workload and backend loops | Upstream sorts each env group. Dropped in the v0.39.0 merge. |
| `09c117c56` | Digest-pinned image pulls through the Docker daemon | Upstream #5978 does the same. Dropped in the v0.42.1 merge. |
| `c2cb472a2` (what was left), `f387a57f2` (authz part) | Typed upstream-auth error in Cedar, 401 classification in authz middleware and response filter, list filtering failing on an authorizer error | `44b70f6a5` already answers 401 before authz runs, and upstream #5651 answers 401 on a failed refresh. Upstream now denies with a fixed 403 (#5841, #5850, #6066). Dropped in the v0.42.1 merge. |
| `497da99ae` | Default the sole allowed audience on every grant; require `resource` with several audiences | Upstream defaults the sole audience for `authorization_code`, and fosite carries it into refresh grants. Dropped in the v0.42.1 merge. |
| `9db565784`, `08d687ac6` | Structured token-endpoint error logs with refresh-failure classification | Upstream logs the error; `oauth_debug` could carry request fragments. Dropped in the v0.42.1 merge. |
| `ee875852d`, `afc71f865` | `health/exposure.go`: new sessions connect only to backends eligible for exposure | Upstream #6162 (`BackendHealth`, `health.ShouldAdvertise`); upstream also tries `Unknown` backends. Dropped in the v0.42.1 merge. |
| `ab1b5b667`, `fccda6842`, `854448185` | GET re-registration guard: attach or reject in the registration hook, wait for the creating pod, HTTP checks | mcpcompat never runs the hook outside `initialize`, so a GET cannot re-bind (`TestCrossPodSessionRebind`). The caller check lives on in `listenStreamGuardMiddleware`. Dropped in the v0.42.1 merge. |
| `bafe4d46a`, `7f57d1f6f` (SDK sweep) | `sessionIDManagerResolver`, `WithSessionIdleTTL`, `Shutdown` of the SDK sweeper | mcpcompat has no idle sweep. Dropped in the v0.42.1 merge. |
| `c94881448`, `7d04b4957` | Calls wait for the registration to write the binding | Registration finishes inside `initialize`. Dropped in the v0.42.1 merge. |
| `0d62ea671` (context), `560c1d023` / `0d62ea671` / `f387a57f2` (gauges) | Registration on a detached context; session-cardinality gauges | The hook runs before the initialize response; mcpcompat has no unregister hook to count sessions. Dropped in the v0.42.1 merge. |
| `536c603b4` | Resources filled on a pod that did not register the session | mcpcompat has no resource hooks (upstream gap, see Notes). Dropped in the v0.42.1 merge. |
| `525718fee`, `3d2af3d90`, `085637aa5`, `b387fe750` (swag pin) | e2e image pins, swag pin | Upstream pins them. Dropped in the v0.42.1 merge. |
| `3a8e50139` (cleanup part) | Delete StatefulSet-era objects of a migrated MCPServer | Upstream #6379 (v0.45.0) owns a StatefulSet with the same name; the cleanup would delete every backend. Removed before the v0.47.1 merge (PAIINFRA-243). |
| `3533730ce`, `4cf28e14c`, `703e8e849`, `bafe4d46a` (write timeout) | Per-backend request timeouts, 90 s fallback, configurable server write timeout | Upstream applies `operational.timeouts` per backend (#6411) and lifts the write deadline while an MCP POST waits for a backend. Dropped in the v0.47.1 merge. |
| `c4984e59c` (and `serve_refresh.go`, `refresh_scheduler.go`) | Capability refresh on backend health or registry changes | Upstream #6196 resyncs passthrough sessions when a backend's advertisability or the backend set changes. The add-only resources/prompts resync goes with it (no usage in Datadog APM). Dropped in the v0.47.1 merge. |
| `8071da52d` (env and labels) | vMCP env compared semantically, labels and annotations as a subset | Upstream #6377 (v0.49.0) compares env semantically and labels as a subset. Dropped in the v0.49.0 merge. The status setters of the same commit are still in the code (see Operator). |
| `036974570`, `51de52641` (detach part) | `onEvict` called outside the lock through a `detached` map | Upstream #6549 buffers evictions and drains them outside the lock. Dropped in the v0.49.0 merge. |
| `f90409530` (ignore list) | Extra govulncheck ignores (GO-2026-4514, -4883, -4887, -5617, -5668, -5746) | Upstream's list since the Go 1.27 bump (#6639) is used as is. Dropped in the v0.49.0 merge. |
| `036974570`, `51de52641` (cache and idle sweep) | `ValidatingCache.Remove` and `EvictIdle` with the `lastUsed` record; `FactoryConfig.IdleTTL` sweep | Upstream adds `Remove` (#6807), closes the cached session on Terminate (#6762) and sweeps cached sessions whose storage record is gone (#6932). A session idle on one replica but alive in storage now stays cached until LRU eviction or expiry. Dropped in the v0.71.0 merge, except the `Terminate` removal (see Virtual MCP server). |
| `a22a3fb96` | No synthesized `structuredContent` for tools with an output schema (`ToolResultStructuredContent`, `BackendTarget.OutputSchema`) | Upstream #7309 (v0.69) never synthesizes it; composite workflows build their step output from `Content`. Dropped in the v0.71.0 merge. |
| `fd8d45c58`, `f90409530`, `b3929efa7` (versions) | Module versions above upstream for govulncheck | v0.71.0 is at or above every pinned version; its `go.mod` is used as is. Dropped in the v0.71.0 merge. |
| `5d7663669` (proxy part) | Shallow `/health` on the transparent proxy | Upstream #7001 (v0.56) answers `/health` from the health monitor's last check without pinging the backend. Dropped in the v0.71.0 merge. |
| `ab1b5b667`, `fccda6842`, `854448185` (guard) | `listenStreamGuardMiddleware`: 403 for a GET listen stream of another identity's session | Upstream's session ownership middleware rejects a foreign caller on every route, GET included, with 404. Dropped after the v0.71.0 merge. |
