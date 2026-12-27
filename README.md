# Full-Access Custom GitHub + HTTPS Tunnel MCP Server (v2.2.0)

One unified **OAuth 2.1 Streamable HTTP MCP server** (`POST /mcp`) combining:
- **Full-access GitHub tools** (14 tools, including universal REST + GraphQL pass-through)
- **Public HTTPS tunnel tools** (6 tools: `http_request`, `fetch_json`, `health_check`, `openai_chat`, `ollama_list_models`, `ollama_generate`)

## Environment Variables
- `GITHUB_PAT` — Classic GitHub PAT with the scopes you want enabled
- `MCP_BEARER_TOKEN` — Secret used on the OAuth authorization page (and direct Bearer auth)
- Optional: `DEFAULT_TIMEOUT` (default `60`), `MAX_RESPONSE_CHARS` (default `100000`), `PUBLIC_BASE_URL`

## Security Defaults for Tunnel Tools
- **HTTPS-only:** Non-`https://` URLs are rejected.
- **SSRF protection:** Blocks `localhost` and private/loopback/link-local IPs.

## Available Tools (20)
**GitHub (14):** `github_api_request`, `github_graphql`, `get_authenticated_user`, `list_user_repos`, `create_repository`, `get_repo`, `get_file_contents`, `create_or_update_file`, `delete_file`, `push_files`, `list_branches`, `create_branch`, `create_pull_request`, `list_pull_requests`

**HTTPS Tunnels (6):** `http_request`, `fetch_json`, `health_check`, `openai_chat`, `ollama_list_models`, `ollama_generate`
