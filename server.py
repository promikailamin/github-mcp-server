import base64
import hmac
import json
import os
from typing import Any
from urllib.parse import quote

import httpx
from fastapi import FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse

GITHUB_API = "https://api.github.com"
PROTOCOL_VERSION = "2025-03-26"

GITHUB_PAT = os.environ.get("GITHUB_PAT", "").strip()
MCP_BEARER_TOKEN = os.environ.get("MCP_BEARER_TOKEN", "").strip()

app = FastAPI(title="Full-Access Custom GitHub MCP Server", version="2.0.0")


def _check_auth(authorization: str | None) -> None:
    if not MCP_BEARER_TOKEN:
        raise HTTPException(
            status_code=500,
            detail="Server misconfigured: MCP_BEARER_TOKEN is not set.",
        )
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing or invalid Authorization header.")
    token = authorization.removeprefix("Bearer ").strip()
    if not hmac.compare_digest(token, MCP_BEARER_TOKEN):
        raise HTTPException(status_code=403, detail="Invalid bearer token.")


def _gh_headers() -> dict[str, str]:
    if not GITHUB_PAT:
        raise RuntimeError("GITHUB_PAT environment variable is not set.")
    return {
        "Authorization": f"Bearer {GITHUB_PAT}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "custom-github-mcp-server/2.0",
    }


async def _gh_request(
    client: httpx.AsyncClient,
    method: str,
    path: str,
    *,
    params: dict[str, Any] | None = None,
    json_body: Any = None,
    extra_headers: dict[str, str] | None = None,
) -> Any:
    url = path if path.startswith("https://api.github.com") else f"{GITHUB_API}/{path.lstrip('/')}"
    headers = _gh_headers()
    if extra_headers:
        headers.update(extra_headers)
    resp = await client.request(
        method.upper(),
        url,
        headers=headers,
        params=params,
        json=json_body,
    )
    if resp.status_code >= 400:
        try:
            detail = resp.json()
        except Exception:
            detail = resp.text
        raise RuntimeError(f"GitHub API {resp.status_code}: {detail}")
    if resp.status_code == 204 or not resp.content:
        return {"status": resp.status_code}
    content_type = resp.headers.get("content-type", "")
    if "application/json" in content_type:
        return resp.json()
    return {"status": resp.status_code, "text": resp.text}


def _enc_path(path: str) -> str:
    return "/".join(quote(seg, safe="") for seg in path.lstrip("/").split("/"))


TOOLS: list[dict[str, Any]] = [
    {
        "name": "github_api_request",
        "description": (
            "Call ANY GitHub REST API v3 endpoint across the entire account and all repositories "
            "(repos, workflows, actions, secrets, webhooks, issues, PRs, releases, gists, orgs, settings, etc.)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "method": {"type": "string", "enum": ["GET", "POST", "PUT", "PATCH", "DELETE"]},
                "path": {
                    "type": "string",
                    "description": "GitHub REST path, e.g. '/user/repos', '/repos/owner/repo/actions/workflows'.",
                },
                "params": {"type": "object", "description": "Optional query parameters."},
                "body": {"type": "object", "description": "Optional JSON request body."},
                "headers": {"type": "object", "description": "Optional extra HTTP headers."},
            },
            "required": ["method", "path"],
        },
    },
    {
        "name": "github_graphql",
        "description": "Execute ANY GitHub GraphQL API query or mutation across the account (Projects v2, Discussions, etc.).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "GraphQL query or mutation string."},
                "variables": {"type": "object", "description": "Optional GraphQL variables."},
            },
            "required": ["query"],
        },
    },
    {
        "name": "get_authenticated_user",
        "description": "Get profile details for the authenticated GitHub user.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "list_user_repos",
        "description": "List all repositories accessible to the authenticated account (public, private, orgs).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "visibility": {"type": "string", "enum": ["all", "public", "private"]},
                "per_page": {"type": "integer", "minimum": 1, "maximum": 100},
                "page": {"type": "integer", "minimum": 1},
            },
        },
    },
    {
        "name": "create_repository",
        "description": "Create a new GitHub repository under the authenticated user or an organization.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "description": {"type": "string"},
                "private": {"type": "boolean"},
                "auto_init": {"type": "boolean"},
                "org": {"type": "string", "description": "Optional organization login."},
            },
            "required": ["name"],
        },
    },
    {
        "name": "get_repo",
        "description": "Get metadata for any accessible GitHub repository.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "owner": {"type": "string"},
                "repo": {"type": "string"},
            },
            "required": ["owner", "repo"],
        },
    },
    {
        "name": "get_file_contents",
        "description": "Get decoded text content (and SHA) of a file or list a directory in any repo.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "owner": {"type": "string"},
                "repo": {"type": "string"},
                "path": {"type": "string", "description": "Path inside the repo (empty for root)."},
                "ref": {"type": "string", "description": "Optional branch, tag, or commit SHA."},
            },
            "required": ["owner", "repo", "path"],
        },
    },
    {
        "name": "create_or_update_file",
        "description": "Create or update a single file (including .github/workflows/*) in any repo.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "owner": {"type": "string"},
                "repo": {"type": "string"},
                "path": {"type": "string"},
                "content": {"type": "string", "description": "UTF-8 file content."},
                "message": {"type": "string", "description": "Commit message."},
                "branch": {"type": "string"},
                "sha": {"type": "string"},
            },
            "required": ["owner", "repo", "path", "content", "message"],
        },
    },
    {
        "name": "delete_file",
        "description": "Delete a file from any repository branch.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "owner": {"type": "string"},
                "repo": {"type": "string"},
                "path": {"type": "string"},
                "message": {"type": "string"},
                "branch": {"type": "string"},
                "sha": {"type": "string"},
            },
            "required": ["owner", "repo", "path", "message"],
        },
    },
    {
        "name": "push_files",
        "description": "Atomically commit multiple files (including .github/workflows/*) to a branch.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "owner": {"type": "string"},
                "repo": {"type": "string"},
                "branch": {"type": "string"},
                "message": {"type": "string"},
                "files": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "path": {"type": "string"},
                            "content": {"type": "string"},
                        },
                        "required": ["path", "content"],
                    },
                },
            },
            "required": ["owner", "repo", "branch", "message", "files"],
        },
    },
    {
        "name": "list_branches",
        "description": "List branches in a repository.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "owner": {"type": "string"},
                "repo": {"type": "string"},
            },
            "required": ["owner", "repo"],
        },
    },
    {
        "name": "create_branch",
        "description": "Create a new branch from an existing branch (defaults to repo default branch).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "owner": {"type": "string"},
                "repo": {"type": "string"},
                "branch": {"type": "string"},
                "from_branch": {"type": "string"},
            },
            "required": ["owner", "repo", "branch"],
        },
    },
    {
        "name": "create_pull_request",
        "description": "Open a pull request.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "owner": {"type": "string"},
                "repo": {"type": "string"},
                "title": {"type": "string"},
                "head": {"type": "string"},
                "base": {"type": "string"},
                "body": {"type": "string"},
                "draft": {"type": "boolean"},
            },
            "required": ["owner", "repo", "title", "head", "base"],
        },
    },
    {
        "name": "list_pull_requests",
        "description": "List pull requests in a repository.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "owner": {"type": "string"},
                "repo": {"type": "string"},
                "state": {"type": "string", "enum": ["open", "closed", "all"]},
            },
            "required": ["owner", "repo"],
        },
    },
]


async def _call_tool(name: str, args: dict[str, Any]) -> Any:
    async with httpx.AsyncClient(timeout=45.0) as client:
        if name == "github_api_request":
            return await _gh_request(
                client,
                args["method"],
                args["path"],
                params=args.get("params"),
                json_body=args.get("body"),
                extra_headers=args.get("headers"),
            )

        if name == "github_graphql":
            payload: dict[str, Any] = {"query": args["query"]}
            if args.get("variables") is not None:
                payload["variables"] = args["variables"]
            return await _gh_request(client, "POST", "/graphql", json_body=payload)

        if name == "get_authenticated_user":
            return await _gh_request(client, "GET", "/user")

        if name == "list_user_repos":
            params = {
                "visibility": args.get("visibility", "all"),
                "per_page": args.get("per_page", 100),
                "page": args.get("page", 1),
                "sort": "updated",
            }
            return await _gh_request(client, "GET", "/user/repos", params=params)

        if name == "create_repository":
            body: dict[str, Any] = {
                "name": args["name"],
                "description": args.get("description", ""),
                "private": bool(args.get("private", False)),
                "auto_init": bool(args.get("auto_init", False)),
            }
            org = args.get("org")
            endpoint = f"/orgs/{org}/repos" if org else "/user/repos"
            return await _gh_request(client, "POST", endpoint, json_body=body)

        owner = args.get("owner", "")
        repo = args.get("repo", "")

        if name == "get_repo":
            return await _gh_request(client, "GET", f"/repos/{owner}/{repo}")

        if name == "get_file_contents":
            path = _enc_path(args.get("path", ""))
            params = {"ref": args["ref"]} if args.get("ref") else None
            data = await _gh_request(client, "GET", f"/repos/{owner}/{repo}/contents/{path}", params=params)
            if isinstance(data, dict) and data.get("encoding") == "base64" and "content" in data:
                decoded = base64.b64decode(data["content"]).decode("utf-8", errors="replace")
                return {
                    "name": data.get("name"),
                    "path": data.get("path"),
                    "sha": data.get("sha"),
                    "size": data.get("size"),
                    "html_url": data.get("html_url"),
                    "content": decoded,
                }
            return data

        if name == "create_or_update_file":
            path = args["path"].lstrip("/")
            enc = _enc_path(path)
            sha = args.get("sha")
            branch = args.get("branch")
            if not sha:
                try:
                    existing = await _gh_request(
                        client,
                        "GET",
                        f"/repos/{owner}/{repo}/contents/{enc}",
                        params={"ref": branch} if branch else None,
                    )
                    if isinstance(existing, dict) and "sha" in existing:
                        sha = existing["sha"]
                except RuntimeError as exc:
                    if "GitHub API 404:" not in str(exc):
                        raise
            body = {
                "message": args["message"],
                "content": base64.b64encode(args["content"].encode("utf-8")).decode("ascii"),
            }
            if branch:
                body["branch"] = branch
            if sha:
                body["sha"] = sha
            return await _gh_request(client, "PUT", f"/repos/{owner}/{repo}/contents/{enc}", json_body=body)

        if name == "delete_file":
            path = args["path"].lstrip("/")
            enc = _enc_path(path)
            sha = args.get("sha")
            branch = args.get("branch")
            if not sha:
                existing = await _gh_request(
                    client,
                    "GET",
                    f"/repos/{owner}/{repo}/contents/{enc}",
                    params={"ref": branch} if branch else None,
                )
                sha = existing["sha"]
            body = {"message": args["message"], "sha": sha}
            if branch:
                body["branch"] = branch
            return await _gh_request(client, "DELETE", f"/repos/{owner}/{repo}/contents/{enc}", json_body=body)

        if name == "push_files":
            branch = args["branch"]
            ref_data = await _gh_request(client, "GET", f"/repos/{owner}/{repo}/git/ref/heads/{quote(branch, safe='')}")
            base_commit_sha = ref_data["object"]["sha"]
            base_commit = await _gh_request(client, "GET", f"/repos/{owner}/{repo}/git/commits/{base_commit_sha}")
            base_tree_sha = base_commit["tree"]["sha"]

            tree_items = []
            for f in args["files"]:
                blob = await _gh_request(
                    client,
                    "POST",
                    f"/repos/{owner}/{repo}/git/blobs",
                    json_body={"content": f["content"], "encoding": "utf-8"},
                )
                tree_items.append(
                    {
                        "path": f["path"].lstrip("/"),
                        "mode": "100644",
                        "type": "blob",
                        "sha": blob["sha"],
                    }
                )

            new_tree = await _gh_request(
                client,
                "POST",
                f"/repos/{owner}/{repo}/git/trees",
                json_body={"base_tree": base_tree_sha, "tree": tree_items},
            )
            new_commit = await _gh_request(
                client,
                "POST",
                f"/repos/{owner}/{repo}/git/commits",
                json_body={
                    "message": args["message"],
                    "tree": new_tree["sha"],
                    "parents": [base_commit_sha],
                },
            )
            updated_ref = await _gh_request(
                client,
                "PATCH",
                f"/repos/{owner}/{repo}/git/refs/heads/{quote(branch, safe='')}",
                json_body={"sha": new_commit["sha"]},
            )
            return {
                "commit_sha": new_commit["sha"],
                "commit_url": new_commit.get("html_url"),
                "ref": updated_ref.get("ref"),
                "files_count": len(tree_items),
            }

        if name == "list_branches":
            return await _gh_request(client, "GET", f"/repos/{owner}/{repo}/branches", params={"per_page": 100})

        if name == "create_branch":
            from_branch = args.get("from_branch")
            if not from_branch:
                repo_data = await _gh_request(client, "GET", f"/repos/{owner}/{repo}")
                from_branch = repo_data["default_branch"]
            ref_data = await _gh_request(
                client, "GET", f"/repos/{owner}/{repo}/git/ref/heads/{quote(from_branch, safe='')}"
            )
            return await _gh_request(
                client,
                "POST",
                f"/repos/{owner}/{repo}/git/refs",
                json_body={
                    "ref": f"refs/heads/{args['branch']}",
                    "sha": ref_data["object"]["sha"],
                },
            )

        if name == "create_pull_request":
            body = {
                "title": args["title"],
                "head": args["head"],
                "base": args["base"],
                "body": args.get("body", ""),
                "draft": bool(args.get("draft", False)),
            }
            return await _gh_request(client, "POST", f"/repos/{owner}/{repo}/pulls", json_body=body)

        if name == "list_pull_requests":
            state = args.get("state", "open")
            return await _gh_request(
                client, "GET", f"/repos/{owner}/{repo}/pulls", params={"state": state, "per_page": 50}
            )

    raise ValueError(f"Unknown tool: {name}")


@app.get("/health")
async def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "version": "2.0.0",
        "github_pat_configured": bool(GITHUB_PAT),
        "auth_configured": bool(MCP_BEARER_TOKEN),
        "repo_restrictions": "none (full PAT access)",
    }


@app.post("/mcp")
async def mcp_endpoint(request: Request, authorization: str | None = Header(default=None)) -> Response:
    _check_auth(authorization)

    try:
        payload = await request.json()
    except Exception:
        return JSONResponse(
            {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}},
            status_code=400,
        )

    req_id = payload.get("id")
    method = payload.get("method", "")
    params = payload.get("params") or {}

    if method == "notifications/initialized":
        return Response(status_code=202)

    if method == "initialize":
        return JSONResponse(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "custom-github-mcp", "version": "2.0.0"},
                },
            }
        )

    if method == "ping":
        return JSONResponse({"jsonrpc": "2.0", "id": req_id, "result": {}})

    if method == "tools/list":
        return JSONResponse({"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}})

    if method == "tools/call":
        tool_name = params.get("name", "")
        tool_args = params.get("arguments") or {}
        try:
            result = await _call_tool(tool_name, tool_args)
            return JSONResponse(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(result, indent=2)}],
                        "isError": False,
                    },
                }
            )
        except Exception as exc:
            return JSONResponse(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": f"Error: {exc}"}],
                        "isError": True,
                    },
                }
            )

    return JSONResponse(
        {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        },
        status_code=404,
    )
