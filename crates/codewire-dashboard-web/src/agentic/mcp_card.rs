use serde_json::{Value, json};

/// Build the public read-only MCP Server Card (`/.well-known/mcp/server-card.json`)
/// for discovery on `codewire.sh`. Authentication on `POST /mcp` remains strictly
/// required; this document only exposes public server metadata, OAuth 2.1 links,
/// and the static public tool catalog.
pub(super) fn document(public_origin: &str) -> Value {
    let origin = public_origin.trim_end_matches('/');
    json!({
        "serverInfo": {
            "name": "codewire",
            "version": env!("CARGO_PKG_VERSION"),
            "title": "Codewire Hosted MCP Server",
            "description": "Manage isolated Codewire cloud microVM sandboxes, run commands and durable sessions, read/write files, capture snapshots, expose preview ports, and read logs."
        },
        "transport": {
            "type": "streamable-http",
            "endpoint": format!("{origin}/mcp"),
            "supportedProtocolVersions": ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"],
            "defaultProtocolVersion": "2025-11-25"
        },
        "authentication": {
            "required": true,
            "type": "oauth2",
            "bearerMethodsSupported": ["header"],
            "scopesSupported": ["codewire.api"],
            "protectedResourceMetadata": format!("{origin}/.well-known/oauth-protected-resource/mcp"),
            "authorizationServerMetadata": format!("{origin}/.well-known/oauth-authorization-server"),
            "apiKeyFormat": "cw_..."
        },
        "capabilities": {
            "tools": { "listChanged": false },
            "resources": { "subscribe": false, "listChanged": false }
        },
        "tools": [
            { "name": "list_organizations", "description": "List organizations accessible to the caller.", "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true } },
            { "name": "create_sandbox", "description": "Create a new isolated cloud microVM sandbox.", "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": false } },
            { "name": "list_sandboxes", "description": "List cloud sandboxes in an organization.", "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true } },
            { "name": "get_sandbox", "description": "Get status, resources, preview ports, and daemon health for a sandbox.", "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true } },
            { "name": "control_sandbox", "description": "Start, stop, suspend, resume, or hibernate a sandbox.", "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": true } },
            { "name": "delete_sandbox", "description": "Permanently delete a cloud sandbox and its workspace disk.", "annotations": { "readOnlyHint": false, "destructiveHint": true, "idempotentHint": false } },
            { "name": "exec_command", "description": "Run a bounded command inside a running sandbox.", "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": false } },
            { "name": "launch_session", "description": "Start a durable background command or PTY session inside a sandbox.", "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": false } },
            { "name": "list_sessions", "description": "List durable background sessions in a running sandbox.", "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true } },
            { "name": "read_session_output", "description": "Read retained output from a durable background session.", "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true } },
            { "name": "send_session_input", "description": "Send UTF-8 input to a running session's stdin or PTY.", "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": false } },
            { "name": "stop_session", "description": "Stop a durable background session and its child processes.", "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": true } },
            { "name": "read_file", "description": "Read a file inside a sandbox as UTF-8 or base64.", "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true } },
            { "name": "write_file", "description": "Write one file or an atomic batch of files inside a sandbox.", "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": true } },
            { "name": "list_files", "description": "List directory entries inside a sandbox.", "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true } },
            { "name": "create_snapshot", "description": "Capture a reusable disk snapshot of a stopped sandbox.", "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": false } },
            { "name": "list_snapshots", "description": "List saved disk snapshots in an organization.", "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true } },
            { "name": "expose_port", "description": "Idempotently expose a sandbox TCP port and return its HTTPS preview URL.", "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": true } },
            { "name": "get_sandbox_logs", "description": "Read bounded recent lifecycle and setup logs for a sandbox.", "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true } }
        ],
        "resources": [
            {
                "uri": "codewire://organizations",
                "name": "Codewire Organizations",
                "description": "Organizations accessible to the caller's credential.",
                "mimeType": "application/json"
            },
            {
                "uri": "codewire://sandboxes",
                "name": "Codewire Sandboxes",
                "description": "List of Sandboxes in the caller's default organization.",
                "mimeType": "application/json"
            }
        ],
        "documentation": format!("{origin}/docs/reference/mcp")
    })
}
