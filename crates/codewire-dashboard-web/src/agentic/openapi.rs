use serde_json::{Map, Value, json};

/// Build Codewire's self-describing OpenAPI 3.1.0 specification for LLM
/// function calling and API discovery (`/openapi.json`).
pub(crate) fn document(public_origin: &str) -> Value {
    let origin = public_origin.trim_end_matches('/');
    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "Codewire API",
            "version": "1.0.0",
            "summary": "Isolated KVM microVM sandboxes, hosted MCP server, and Connect-RPC control plane for AI coding agents.",
            "description": "Codewire provides fast, hardware-isolated microVM sandboxes for AI coding agents, running locally or in the cloud. Control-plane RPCs use Connect-RPC over HTTPS POST with JSON payloads (`Content-Type: application/json`) and Bearer authentication (`Authorization: Bearer <token>`). Hosted Model Context Protocol (MCP) clients connect to `POST /mcp` using Streamable HTTP (JSON-RPC 2.0).\n\n## Self-Serve Onboarding & Free Tier\n\n- **Free local VMs (no account):** Install `cw` and run `cw create --local` on Linux or Apple Silicon macOS for free.\n- **Cloud free credit (no card up front):** Self-serve sign-up at `/signup` grants `$3` free compute credit with active Pay-as-you-go billing immediately (no credit card required up front, plus `$20` bonus compute credit when adding a card).\n- **Self-serve API keys:** Create scoped organization API keys (`cw_...`) via `POST /codewire.v1.ApiKeyService/CreateApiKey`, `cw api-keys create`, or the dashboard.\n\n## API Versioning & Deprecation Policy\n\n- **Path & header versioning:** Control-plane RPCs are versioned in the URL path by major package version (`/codewire.v1.<Service>/<Method>`), HTTP transport endpoints use `/api/v1/...`, and clients may send the optional `Codewire-API-Version: v1` header (echoed on API responses). Breaking changes ship under a new major version (`/codewire.v2.*`, `/api/v2/*`).\n- **Deprecation & Sunset signaling:** Deprecated endpoints return RFC 9745 `Deprecation` and RFC 8594 `Sunset` HTTP headers together with a `Link: <...>; rel=\"deprecation\"` notice at least 90 days before removal, and are announced at `/updates`.\n\n## Rate Limits\n\nAPI responses include standard IETF `RateLimit-Policy` and `RateLimit` headers (`draft-ietf-httpapi-ratelimit-headers`, RFC 8941 structured fields). When a quota is exceeded, the API returns HTTP `429 Too Many Requests` with `Retry-After` (delta-seconds), `RateLimit`, `RateLimit-Policy`, and a structured JSON error body.",
            "termsOfService": format!("{origin}/terms"),
            "contact": {
                "name": "Codewire Support",
                "url": format!("{origin}/contact"),
                "email": "hello@codewire.sh"
            },
            "license": {
                "name": "AGPL-3.0-only",
                "url": "https://github.com/codewiresh/codewire/blob/main/LICENSE"
            }
        },
        "externalDocs": {
            "description": "Codewire Documentation & Agent Reference (llms.txt)",
            "url": format!("{origin}/docs")
        },
        "servers": [
            {
                "url": origin,
                "description": "Codewire production origin"
            }
        ],
        "security": [
            { "bearerAuth": [] }
        ],
        "tags": [
            { "name": "Sandboxes", "description": "Create, inspect, fork, suspend, resume, start, stop, and delete isolated microVM sandboxes." },
            { "name": "Snapshots", "description": "Capture and list reusable sandbox disk and memory snapshots." },
            { "name": "Ports", "description": "Inspect and publish sandbox preview ports." },
            { "name": "Organizations", "description": "List organizations and manage API keys." },
            { "name": "MCP", "description": "Hosted Streamable HTTP Model Context Protocol endpoint and RFC 9728 OAuth metadata." },
            { "name": "System", "description": "Health and discovery endpoints." }
        ],
        "paths": paths(),
        "components": {
            "securitySchemes": {
                "bearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                    "bearerFormat": "API Key (cw_...) or OAuth 2.1 Access Token",
                    "description": "Authenticate using a Codewire API key (`cw_...`) or OAuth 2.1 Bearer access token."
                }
            },
            "parameters": {
                "ApiVersionHeader": {
                    "name": "Codewire-API-Version",
                    "in": "header",
                    "required": false,
                    "description": "Optional API major version selector. Defaults to `v1` (matching `/codewire.v1.*` and `/api/v1/*`).",
                    "schema": {
                        "type": "string",
                        "enum": ["v1"],
                        "default": "v1"
                    }
                },
                "McpProtocolVersionHeader": {
                    "name": "MCP-Protocol-Version",
                    "in": "header",
                    "required": false,
                    "description": "Streamable HTTP Model Context Protocol version header.",
                    "schema": {
                        "type": "string",
                        "enum": ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"],
                        "default": "2025-11-25"
                    }
                }
            },
            "headers": {
                "CodewireApiVersion": {
                    "description": "Major API version serving this response (e.g. `v1`).",
                    "schema": { "type": "string", "example": "v1" }
                },
                "RateLimitPolicy": {
                    "description": "IETF `RateLimit-Policy` header (`draft-ietf-httpapi-ratelimit-headers`): active quota and window in RFC 8941 structured-field format.",
                    "schema": { "type": "string", "example": "\"default\";q=120;w=60" }
                },
                "RateLimit": {
                    "description": "IETF `RateLimit` header (`draft-ietf-httpapi-ratelimit-headers`): remaining quota units (`r`) and seconds until reset (`t`).",
                    "schema": { "type": "string", "example": "\"default\";r=119;t=60" }
                },
                "RetryAfter": {
                    "description": "RFC 9110 delta-seconds to wait before retrying after HTTP `429 Too Many Requests`.",
                    "schema": { "type": "integer", "minimum": 1, "example": 30 }
                },
                "Deprecation": {
                    "description": "RFC 9745 `Deprecation` header signaling when an endpoint was or will be deprecated (e.g. `@1798761600` or `true`).",
                    "schema": { "type": "string", "example": "@1798761600" }
                },
                "Sunset": {
                    "description": "RFC 8594 `Sunset` HTTP-date signaling when a deprecated endpoint will be removed (at least 90 days after deprecation).",
                    "schema": { "type": "string", "example": "Wed, 01 Apr 2027 00:00:00 GMT" }
                },
                "Link": {
                    "description": "RFC 8288 link header pointing to deprecation notices (`rel=\"deprecation\"`) or successor versions (`rel=\"successor-version\"`).",
                    "schema": { "type": "string", "example": "<https://codewire.sh/updates>; rel=\"deprecation\"" }
                }
            },
            "schemas": schemas()
        }
    })
}

fn post_rpc(
    operation_id: &str,
    tag: &str,
    summary: &str,
    description: &str,
    req_schema: &str,
    ok_schema: &str,
    ok_description: &str,
) -> Value {
    json!({
        "post": {
            "operationId": operation_id,
            "tags": [tag],
            "summary": summary,
            "description": description,
            "parameters": [
                { "$ref": "#/components/parameters/ApiVersionHeader" }
            ],
            "requestBody": {
                "required": true,
                "content": {
                    "application/json": {
                        "schema": { "$ref": req_schema }
                    }
                }
            },
            "responses": error_responses(ok_schema, ok_description)
        }
    })
}

fn paths() -> Value {
    let mut map = Map::new();
    map.insert(
        "/codewire.v1.EnvironmentService/ListEnvironments".into(),
        post_rpc(
            "listEnvironments",
            "Sandboxes",
            "List sandboxes in an organization",
            "Returns all sandboxes visible to the caller in the specified organization, optionally filtered by state or labels.",
            "#/components/schemas/ListEnvironmentsRequest",
            "#/components/schemas/ListEnvironmentsResponse",
            "List of sandboxes in the organization.",
        ),
    );
    map.insert(
        "/codewire.v1.EnvironmentService/CreateEnvironment".into(),
        post_rpc(
            "createEnvironment",
            "Sandboxes",
            "Create a new microVM sandbox",
            "Creates and boots a new isolated microVM sandbox from a repository, snapshot, or preset in the specified organization.",
            "#/components/schemas/CreateEnvironmentRequest",
            "#/components/schemas/EnvironmentResponse",
            "Created sandbox metadata.",
        ),
    );
    map.insert(
        "/codewire.v1.EnvironmentService/GetEnvironment".into(),
        post_rpc(
            "getEnvironment",
            "Sandboxes",
            "Get sandbox details",
            "Returns current status, resources, network policy, and metadata for a single sandbox by ID.",
            "#/components/schemas/EnvironmentIdRequest",
            "#/components/schemas/EnvironmentResponse",
            "Sandbox details.",
        ),
    );
    map.insert(
        "/codewire.v1.EnvironmentService/StartEnvironment".into(),
        post_rpc(
            "startEnvironment",
            "Sandboxes",
            "Start a stopped or hibernated sandbox",
            "Boots a stopped or hibernated sandbox so commands, SSH, and agents can run inside it.",
            "#/components/schemas/EnvironmentIdRequest",
            "#/components/schemas/EnvironmentResponse",
            "Sandbox transitioning to running.",
        ),
    );
    map.insert(
        "/codewire.v1.EnvironmentService/StopEnvironment".into(),
        post_rpc(
            "stopEnvironment",
            "Sandboxes",
            "Stop a running sandbox",
            "Gracefully stops a running sandbox while preserving its workspace volume.",
            "#/components/schemas/EnvironmentIdRequest",
            "#/components/schemas/EnvironmentResponse",
            "Sandbox stopped.",
        ),
    );
    map.insert(
        "/codewire.v1.EnvironmentService/SuspendEnvironment".into(),
        post_rpc(
            "suspendEnvironment",
            "Sandboxes",
            "Suspend a running sandbox in memory",
            "Pauses a running microVM sandbox in milliseconds while preserving live memory, processes, and open files.",
            "#/components/schemas/EnvironmentIdRequest",
            "#/components/schemas/EnvironmentResponse",
            "Sandbox suspended.",
        ),
    );
    map.insert(
        "/codewire.v1.EnvironmentService/ResumeEnvironment".into(),
        post_rpc(
            "resumeEnvironment",
            "Sandboxes",
            "Resume a suspended sandbox",
            "Wakes a suspended microVM sandbox in milliseconds with all in-memory processes intact.",
            "#/components/schemas/EnvironmentIdRequest",
            "#/components/schemas/EnvironmentResponse",
            "Sandbox resumed.",
        ),
    );
    map.insert(
        "/codewire.v1.EnvironmentService/ForkEnvironment".into(),
        post_rpc(
            "forkEnvironment",
            "Sandboxes",
            "Fork a running or suspended sandbox",
            "Clones a running or suspended standard sandbox (live VM memory, processes, and disk) into a new independent sandbox.",
            "#/components/schemas/ForkEnvironmentRequest",
            "#/components/schemas/EnvironmentResponse",
            "Forked sandbox details.",
        ),
    );
    map.insert(
        "/codewire.v1.EnvironmentService/DeleteEnvironment".into(),
        post_rpc(
            "deleteEnvironment",
            "Sandboxes",
            "Delete a sandbox",
            "Permanently deletes a sandbox and releases its compute and workspace volume.",
            "#/components/schemas/EnvironmentIdRequest",
            "#/components/schemas/EmptyResponse",
            "Sandbox deletion accepted.",
        ),
    );
    map.insert(
        "/codewire.v1.SnapshotService/ListSnapshots".into(),
        post_rpc(
            "listSnapshots",
            "Snapshots",
            "List snapshots in an organization",
            "Lists saved sandbox snapshots available for creating new environments.",
            "#/components/schemas/OrganizationIdRequest",
            "#/components/schemas/ListSnapshotsResponse",
            "List of snapshots.",
        ),
    );
    map.insert(
        "/codewire.v1.SnapshotService/CreateSnapshot".into(),
        post_rpc(
            "createSnapshot",
            "Snapshots",
            "Create a snapshot from a sandbox",
            "Captures a named snapshot of an existing sandbox for fast reuse.",
            "#/components/schemas/CreateSnapshotRequest",
            "#/components/schemas/SnapshotResponse",
            "Created snapshot metadata.",
        ),
    );
    map.insert(
        "/codewire.v1.PortService/ListPorts".into(),
        post_rpc(
            "listPorts",
            "Ports",
            "List published preview ports for a sandbox",
            "Returns published HTTP/HTTPS preview ports and URLs for a sandbox.",
            "#/components/schemas/EnvironmentIdRequest",
            "#/components/schemas/ListPortsResponse",
            "Published ports for the sandbox.",
        ),
    );
    map.insert(
        "/codewire.v1.OrganizationService/ListOrganizations".into(),
        post_rpc(
            "listOrganizations",
            "Organizations",
            "List caller organizations",
            "Returns the organizations the authenticated user or API key belongs to.",
            "#/components/schemas/EmptyRequest",
            "#/components/schemas/ListOrganizationsResponse",
            "Caller organizations.",
        ),
    );
    map.insert(
        "/codewire.v1.ApiKeyService/ListApiKeys".into(),
        post_rpc(
            "listApiKeys",
            "Organizations",
            "List organization API keys",
            "Lists metadata (never secret values) for API keys belonging to an organization.",
            "#/components/schemas/OrganizationIdRequest",
            "#/components/schemas/ListApiKeysResponse",
            "Organization API keys.",
        ),
    );
    map.insert(
        "/codewire.v1.ApiKeyService/CreateApiKey".into(),
        post_rpc(
            "createApiKey",
            "Organizations",
            "Create a scoped organization API key",
            "Self-serve creation of an organization-scoped `cw_...` API key with optional expiry and fine-grained permissions. Returns the secret token once.",
            "#/components/schemas/CreateApiKeyRequest",
            "#/components/schemas/CreateApiKeyResponse",
            "Created API key metadata and one-time secret token.",
        ),
    );
    map.insert(
        "/codewire.v1.ApiKeyService/DeleteApiKey".into(),
        post_rpc(
            "deleteApiKey",
            "Organizations",
            "Revoke and delete an organization API key",
            "Immediately revokes an organization API key so subsequent requests using it are rejected.",
            "#/components/schemas/DeleteApiKeyRequest",
            "#/components/schemas/EmptyResponse",
            "API key revoked.",
        ),
    );
    map.insert(
        "/mcp".into(),
        json!({
            "post": {
                "operationId": "mcpJsonRpc",
                "tags": ["MCP"],
                "summary": "Hosted Streamable HTTP MCP JSON-RPC endpoint",
                "description": "Executes Model Context Protocol (MCP) JSON-RPC 2.0 requests (`initialize`, `tools/list`, `tools/call`, `resources/list`, `resources/read`) exposing 19 sandbox lifecycle, exec, file, session, snapshot, port, and log tools. Requires `Authorization: Bearer <token>` (OAuth 2.1 or `cw_` API key).",
                "parameters": [
                    { "$ref": "#/components/parameters/McpProtocolVersionHeader" }
                ],
                "requestBody": {
                    "required": true,
                    "content": {
                        "application/json": {
                            "schema": { "$ref": "#/components/schemas/JsonRpcRequest" }
                        }
                    }
                },
                "responses": error_responses("#/components/schemas/JsonRpcResponse", "JSON-RPC 2.0 response payload.")
            }
        }),
    );
    map.insert(
        "/.well-known/mcp/server-card.json".into(),
        json!({
            "get": {
                "operationId": "getMcpServerCard",
                "tags": ["MCP"],
                "summary": "Public read-only MCP Server Card discovery manifest",
                "description": "Returns public server identity, Streamable HTTP transport details, OAuth 2.1 requirements, and the static catalog of 19 MCP tools without relaxing authentication on `POST /mcp`.",
                "security": [],
                "responses": {
                    "200": {
                        "description": "MCP Server Card document.",
                        "content": {
                            "application/json": {
                                "schema": { "$ref": "#/components/schemas/McpServerCard" }
                            }
                        }
                    }
                }
            }
        }),
    );
    map.insert(
        "/.well-known/oauth-protected-resource/mcp".into(),
        json!({
            "get": {
                "operationId": "getMcpProtectedResourceMetadata",
                "tags": ["MCP"],
                "summary": "RFC 9728 OAuth 2.0 Protected Resource Metadata for MCP",
                "description": "Returns OAuth 2.0 protected resource metadata identifying the MCP resource URI, authorization server, supported scopes, and bearer token methods.",
                "security": [],
                "responses": {
                    "200": {
                        "description": "Protected resource metadata document.",
                        "content": {
                            "application/json": {
                                "schema": { "$ref": "#/components/schemas/OAuthProtectedResourceMetadata" }
                            }
                        }
                    }
                }
            }
        }),
    );
    map.insert(
        "/healthz".into(),
        json!({
            "get": {
                "operationId": "getHealthz",
                "tags": ["System"],
                "summary": "Service liveness check",
                "description": "Returns HTTP 200 when the Codewire web edge is ready to serve requests.",
                "security": [],
                "responses": {
                    "200": {
                        "description": "Service is healthy.",
                        "content": {
                            "text/plain": {
                                "schema": { "type": "string", "example": "ok" }
                            }
                        }
                    }
                }
            }
        }),
    );
    Value::Object(map)
}

fn schemas() -> Value {
    let mut map = Map::new();
    map.insert(
        "ErrorResponse".into(),
        json!({
            "type": "object",
            "required": ["code", "message"],
            "properties": {
                "code": { "type": "string", "description": "Machine-readable error code (e.g. `not_found`, `unauthenticated`, `invalid_argument`)." },
                "message": { "type": "string", "description": "Human-readable explanation of the error." },
                "hint": { "type": "string", "description": "Actionable suggestion or link to documentation." }
            }
        }),
    );
    map.insert(
        "EmptyRequest".into(),
        json!({ "type": "object", "description": "Empty JSON object request body." }),
    );
    map.insert(
        "EmptyResponse".into(),
        json!({ "type": "object", "description": "Empty JSON object response body." }),
    );
    map.insert(
        "OrganizationIdRequest".into(),
        json!({
            "type": "object",
            "required": ["organizationId"],
            "properties": {
                "organizationId": { "type": "string", "description": "Unique identifier of the organization." }
            }
        }),
    );
    map.insert(
        "EnvironmentIdRequest".into(),
        json!({
            "type": "object",
            "required": ["organizationId", "environmentId"],
            "properties": {
                "organizationId": { "type": "string", "description": "Unique identifier of the organization." },
                "environmentId": { "type": "string", "description": "Unique identifier of the sandbox." }
            }
        }),
    );
    map.insert(
        "ListEnvironmentsRequest".into(),
        json!({
            "type": "object",
            "required": ["organizationId"],
            "properties": {
                "organizationId": { "type": "string", "description": "Unique identifier of the organization." },
                "labels": {
                    "type": "object",
                    "additionalProperties": { "type": "string" },
                    "description": "Optional key/value label filter."
                }
            }
        }),
    );
    map.insert(
        "CreateEnvironmentRequest".into(),
        json!({
            "type": "object",
            "required": ["organizationId", "name"],
            "properties": {
                "organizationId": { "type": "string", "description": "Target organization ID." },
                "name": { "type": "string", "description": "Human-readable sandbox name." },
                "repositoryUrl": { "type": "string", "description": "Optional Git repository URL to clone into `/workspace`." },
                "branch": { "type": "string", "description": "Optional Git branch name." },
                "presetId": { "type": "string", "description": "Optional organization preset ID." },
                "snapshotId": { "type": "string", "description": "Optional source snapshot ID." },
                "cpuMillicores": { "type": "integer", "description": "Requested vCPU allocation in millicores (e.g. 2000 for 2 vCPU)." },
                "memoryMib": { "type": "integer", "description": "Requested RAM allocation in MiB (e.g. 8192 for 8 GiB)." }
            }
        }),
    );
    map.insert(
        "ForkEnvironmentRequest".into(),
        json!({
            "type": "object",
            "required": ["organizationId", "sourceEnvironmentId", "name"],
            "properties": {
                "organizationId": { "type": "string", "description": "Organization ID owning the source sandbox." },
                "sourceEnvironmentId": { "type": "string", "description": "ID of the running or suspended sandbox to fork." },
                "name": { "type": "string", "description": "Name for the newly forked sandbox." }
            }
        }),
    );
    map.insert(
        "Environment".into(),
        json!({
            "type": "object",
            "required": ["id", "name", "status"],
            "properties": {
                "id": { "type": "string", "description": "Unique sandbox ID." },
                "organizationId": { "type": "string", "description": "Owning organization ID." },
                "name": { "type": "string", "description": "Sandbox name." },
                "status": { "type": "string", "description": "Lifecycle state (e.g. `running`, `suspended`, `stopped`, `hibernated`)." },
                "region": { "type": "string", "description": "Execution region identifier." },
                "createdAt": { "type": "string", "format": "date-time", "description": "Creation timestamp (RFC 3339)." }
            }
        }),
    );
    map.insert(
        "EnvironmentResponse".into(),
        json!({
            "type": "object",
            "required": ["environment"],
            "properties": {
                "environment": { "$ref": "#/components/schemas/Environment" }
            }
        }),
    );
    map.insert(
        "ListEnvironmentsResponse".into(),
        json!({
            "type": "object",
            "required": ["environments"],
            "properties": {
                "environments": {
                    "type": "array",
                    "items": { "$ref": "#/components/schemas/Environment" },
                    "description": "Matching sandboxes."
                }
            }
        }),
    );
    map.insert(
        "CreateSnapshotRequest".into(),
        json!({
            "type": "object",
            "required": ["organizationId", "environmentId", "name"],
            "properties": {
                "organizationId": { "type": "string", "description": "Owning organization ID." },
                "environmentId": { "type": "string", "description": "Source sandbox ID." },
                "name": { "type": "string", "description": "Snapshot name." }
            }
        }),
    );
    map.insert(
        "Snapshot".into(),
        json!({
            "type": "object",
            "required": ["id", "name", "status"],
            "properties": {
                "id": { "type": "string", "description": "Snapshot ID." },
                "name": { "type": "string", "description": "Snapshot name." },
                "status": { "type": "string", "description": "Snapshot capture status." },
                "createdAt": { "type": "string", "format": "date-time", "description": "Creation timestamp (RFC 3339)." }
            }
        }),
    );
    map.insert(
        "SnapshotResponse".into(),
        json!({
            "type": "object",
            "required": ["snapshot"],
            "properties": {
                "snapshot": { "$ref": "#/components/schemas/Snapshot" }
            }
        }),
    );
    map.insert(
        "ListSnapshotsResponse".into(),
        json!({
            "type": "object",
            "required": ["snapshots"],
            "properties": {
                "snapshots": {
                    "type": "array",
                    "items": { "$ref": "#/components/schemas/Snapshot" }
                }
            }
        }),
    );
    map.insert(
        "PublishedPort".into(),
        json!({
            "type": "object",
            "required": ["port", "url"],
            "properties": {
                "port": { "type": "integer", "description": "TCP port inside the sandbox." },
                "label": { "type": "string", "description": "Optional human-readable port label." },
                "url": { "type": "string", "format": "uri", "description": "HTTPS preview URL." }
            }
        }),
    );
    map.insert(
        "ListPortsResponse".into(),
        json!({
            "type": "object",
            "required": ["ports"],
            "properties": {
                "ports": {
                    "type": "array",
                    "items": { "$ref": "#/components/schemas/PublishedPort" }
                }
            }
        }),
    );
    map.insert(
        "Organization".into(),
        json!({
            "type": "object",
            "required": ["id", "slug", "name"],
            "properties": {
                "id": { "type": "string", "description": "Organization ID." },
                "slug": { "type": "string", "description": "URL-safe organization slug." },
                "name": { "type": "string", "description": "Organization display name." }
            }
        }),
    );
    map.insert(
        "ListOrganizationsResponse".into(),
        json!({
            "type": "object",
            "required": ["organizations"],
            "properties": {
                "organizations": {
                    "type": "array",
                    "items": { "$ref": "#/components/schemas/Organization" }
                }
            }
        }),
    );
    map.insert(
        "ApiKey".into(),
        json!({
            "type": "object",
            "required": ["id", "name"],
            "properties": {
                "id": { "type": "string", "description": "API key ID." },
                "name": { "type": "string", "description": "API key label." },
                "prefix": { "type": "string", "description": "Non-secret key prefix." },
                "createdAt": { "type": "string", "format": "date-time", "description": "Creation timestamp (RFC 3339)." }
            }
        }),
    );
    map.insert(
        "ListApiKeysResponse".into(),
        json!({
            "type": "object",
            "required": ["apiKeys"],
            "properties": {
                "apiKeys": {
                    "type": "array",
                    "items": { "$ref": "#/components/schemas/ApiKey" }
                }
            }
        }),
    );
    map.insert(
        "CreateApiKeyRequest".into(),
        json!({
            "type": "object",
            "required": ["organizationId", "name"],
            "properties": {
                "organizationId": { "type": "string", "description": "Owning organization ID." },
                "name": { "type": "string", "description": "Human-readable API key label." },
                "expiresInDays": { "type": "integer", "description": "Optional key lifetime in days; omit for non-expiring keys." }
            }
        }),
    );
    map.insert(
        "CreateApiKeyResponse".into(),
        json!({
            "type": "object",
            "required": ["apiKey", "token"],
            "properties": {
                "apiKey": { "$ref": "#/components/schemas/ApiKey" },
                "token": { "type": "string", "description": "One-time secret API key (`cw_...`)." }
            }
        }),
    );
    map.insert(
        "DeleteApiKeyRequest".into(),
        json!({
            "type": "object",
            "required": ["organizationId", "apiKeyId"],
            "properties": {
                "organizationId": { "type": "string", "description": "Owning organization ID." },
                "apiKeyId": { "type": "string", "description": "ID of the API key to revoke." }
            }
        }),
    );
    map.insert(
        "McpServerCard".into(),
        json!({
            "type": "object",
            "required": ["serverInfo", "transport", "authentication", "tools"],
            "properties": {
                "serverInfo": { "type": "object", "description": "MCP server name, version, title, and description." },
                "transport": { "type": "object", "description": "Streamable HTTP endpoint URL and supported MCP protocol versions." },
                "authentication": { "type": "object", "description": "OAuth 2.1 and API key authentication requirements." },
                "tools": {
                    "type": "array",
                    "items": { "type": "object" },
                    "description": "Public static catalog of MCP tools exposed by the server."
                },
                "documentation": { "type": "string", "format": "uri", "description": "URL of the MCP server documentation." }
            }
        }),
    );
    map.insert(
        "JsonRpcRequest".into(),
        json!({
            "type": "object",
            "required": ["jsonrpc", "method"],
            "properties": {
                "jsonrpc": { "type": "string", "enum": ["2.0"], "description": "JSON-RPC protocol version." },
                "id": { "description": "Request identifier (string, number, or null)." },
                "method": { "type": "string", "description": "MCP method name (e.g. `initialize`, `tools/list`, `tools/call`)." },
                "params": { "type": "object", "description": "Method parameters." }
            }
        }),
    );
    map.insert(
        "JsonRpcResponse".into(),
        json!({
            "type": "object",
            "required": ["jsonrpc", "id"],
            "properties": {
                "jsonrpc": { "type": "string", "enum": ["2.0"] },
                "id": { "description": "Matching request identifier." },
                "result": { "type": "object", "description": "Successful result payload." },
                "error": {
                    "type": "object",
                    "properties": {
                        "code": { "type": "integer", "description": "JSON-RPC error code." },
                        "message": { "type": "string", "description": "Error description." }
                    }
                }
            }
        }),
    );
    map.insert(
        "OAuthProtectedResourceMetadata".into(),
        json!({
            "type": "object",
            "required": ["resource", "authorization_servers", "scopes_supported", "bearer_methods_supported"],
            "properties": {
                "resource": { "type": "string", "format": "uri", "description": "Canonical MCP resource URL." },
                "authorization_servers": {
                    "type": "array",
                    "items": { "type": "string", "format": "uri" },
                    "description": "OAuth 2.1 authorization server issuer URLs."
                },
                "scopes_supported": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "OAuth scopes accepted by the MCP server."
                },
                "bearer_methods_supported": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Supported bearer token transport methods."
                }
            }
        }),
    );
    Value::Object(map)
}

fn error_responses(ok_schema_ref: &str, ok_description: &str) -> Value {
    json!({
        "200": {
            "description": ok_description,
            "headers": {
                "Codewire-API-Version": { "$ref": "#/components/headers/CodewireApiVersion" },
                "RateLimit-Policy": { "$ref": "#/components/headers/RateLimitPolicy" },
                "RateLimit": { "$ref": "#/components/headers/RateLimit" },
                "Deprecation": { "$ref": "#/components/headers/Deprecation" },
                "Sunset": { "$ref": "#/components/headers/Sunset" },
                "Link": { "$ref": "#/components/headers/Link" }
            },
            "content": {
                "application/json": {
                    "schema": { "$ref": ok_schema_ref }
                }
            }
        },
        "400": {
            "description": "Invalid request parameters or payload.",
            "content": {
                "application/json": {
                    "schema": { "$ref": "#/components/schemas/ErrorResponse" }
                }
            }
        },
        "401": {
            "description": "Missing or invalid Bearer authentication token.",
            "content": {
                "application/json": {
                    "schema": { "$ref": "#/components/schemas/ErrorResponse" }
                }
            }
        },
        "403": {
            "description": "Authenticated caller lacks permission for this resource.",
            "content": {
                "application/json": {
                    "schema": { "$ref": "#/components/schemas/ErrorResponse" }
                }
            }
        },
        "404": {
            "description": "Requested resource was not found.",
            "content": {
                "application/json": {
                    "schema": { "$ref": "#/components/schemas/ErrorResponse" }
                }
            }
        },
        "429": {
            "description": "Rate limit exceeded. Respect `Retry-After` and IETF `RateLimit` / `RateLimit-Policy` headers before retrying.",
            "headers": {
                "RateLimit-Policy": { "$ref": "#/components/headers/RateLimitPolicy" },
                "RateLimit": { "$ref": "#/components/headers/RateLimit" },
                "Retry-After": { "$ref": "#/components/headers/RetryAfter" }
            },
            "content": {
                "application/json": {
                    "schema": { "$ref": "#/components/schemas/ErrorResponse" }
                }
            }
        },
        "500": {
            "description": "Internal server error.",
            "content": {
                "application/json": {
                    "schema": { "$ref": "#/components/schemas/ErrorResponse" }
                }
            }
        }
    })
}
