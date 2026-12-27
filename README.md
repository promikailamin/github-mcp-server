# Full-Access Custom GitHub MCP Server (PAT-Backed)

A **Streamable HTTP MCP server** (`POST /mcp`) in Python with **no repository allowlist or endpoint restrictions**. Whatever your `GITHUB_PAT` is authorized to do on GitHub—across every repo, organization, workflow, issue, PR, release, secret, webhook, gist, or account setting—this server exposes it via both typed helper tools and universal REST + GraphQL pass-through tools.

## 1. Create a Full-Access GitHub PAT
Go to GitHub → **Settings → Developer settings → Personal access tokens → Tokens (classic)** → **Generate new token (classic)**.
Select the scopes you want full access to, for example:
- `repo` (all public & private repositories)
- `workflow` (create/edit/delete `.github/workflows/*`)
- `write:packages`, `read:packages`, `delete:packages`
- `admin:org`, `admin:repo_hook`, `admin:org_hook`
- `gist`, `notifications`, `user`, `project`, `delete_repo` (only if you want repo deletion allowed)

*(GitHub enforces what the PAT scopes allow; the server adds zero restrictions on top.)*

## 2. Generate a Bearer Token for `/mcp`
This protects your server endpoint from unauthorized callers while keeping `GITHUB_PAT` server-side:
```bash
python3 -c "import secrets; print(secrets.token_urlsafe(32))"
```

## 3. Run Locally or Deploy via Docker
```bash
pip install -r requirements.txt
export GITHUB_PAT="ghp_your_token_here"
export MCP_BEARER_TOKEN="your_generated_bearer_token"
uvicorn server:app --host 0.0.0.0 --port 8000
```
Health check:
```bash
curl http://localhost:8000/health
```
Or deploy the included `Dockerfile` on **Render**, **Railway**, **Fly.io**, or any HTTPS VPS with `GITHUB_PAT` and `MCP_BEARER_TOKEN` set as environment variables. Never commit `.env` or your PAT to a repo.

## 4. Connect as a Custom MCP Server
- **Server URL:** `https://<your-deployed-domain>/mcp`
- **Auth Header:** `Authorization: Bearer <MCP_BEARER_TOKEN>`

## Available Tools
- **`github_api_request`** — Call **any** GitHub REST API v3 endpoint (`GET`/`POST`/`PUT`/`PATCH`/`DELETE`) across the entire account and all repos
- **`github_graphql`** — Execute **any** GitHub GraphQL query or mutation (Projects v2, Discussions, etc.)
- `get_authenticated_user` — Profile of the PAT owner
- `list_user_repos` — List all public, private, and org repos
- `create_repository` — Create a new repo (user or org)
- `get_repo`, `get_file_contents`, `create_or_update_file`, `delete_file`, `push_files`
- `list_branches`, `create_branch`, `create_pull_request`, `list_pull_requests`
