import base64
import hashlib
import hmac
import html
import ipaddress
import json
import os
import secrets
import socket
import time
from typing import Any
from urllib.parse import quote, urlencode, urlparse

import httpx
from fastapi import FastAPI, Header, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

GITHUB_API = "https://api.github.com"
PROTOCOL_VERSION = "2025-03-26"

GITHUB_PAT = os.environ.get("GITHUB_PAT", "").strip()
MCP_BEARER_TOKEN = os.environ.get("MCP_BEARER_TOKEN", "").strip()
OAUTH_CLIENT_ID = os.environ.get("OAUTH_CLIENT_ID", "").strip()
OAUTH_CLIENT_SECRET = os.environ.get("OAUTH_CLIENT_SECRET", "").strip()
PUBLIC_BASE_URL = os.environ.get("PUBLIC_BASE_URL", "").strip().rstrip("/")
DEFAULT_TIMEOUT = float(os.environ.get("DEFAULT_TIMEOUT", "60"))
MAX_RESPONSE_CHARS = int(os.environ.get("MAX_RESPONSE_CHARS", "100000"))

ACCESS_TOKEN_TTL = 60 * 60 * 24 * 30  # 30 days
AUTH_CODE_TTL = 600  # 10 minutes

# In-memory short-lived stores for dynamic client registration and auth codes.
_registered_clients: dict[str, dict[str, Any]] = {}
_auth_codes: dict[str, dict[str, Any]] = {}

app = FastAPI(title="Full-Access Custom GitHub MCP Server", version="2.2.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


def _base_url(request: Request) -> str:
    if PUBLIC_BASE_URL:
        return PUBLIC_BASE_URL
    proto = request.headers.get("x-forwarded-proto") or request.url.scheme
    host = request.headers.get("x-forwarded-host") or request.headers.get("host") or request.url.netloc
    return f"{proto}://{host}".rstrip("/")


def _sign_token(kind: str, client_id: str, ttl: int) -> str:
    if not MCP_BEARER_TOKEN:
        raise RuntimeError("MCP_BEARER_TOKEN is not set.")
    payload = {
        "k": kind,
        "cid": client_id,
        "exp": int(time.time()) + ttl,
        "n": secrets.token_hex(8),
    }
    raw = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8")).rstrip(b"=")
    sig = hmac.new(MCP_BEARER_TOKEN.encode("utf-8"), raw, hashlib.sha256).digest()
    sig_b64 = base64.urlsafe_b64encode(sig).rstrip(b"=")
    return f"ghmcp.{raw.decode('ascii')}.{sig_b64.decode('ascii')}"


def _verify_signed_token(token: str, expected_kind: str = "access") -> dict[str, Any] | None:
    if not MCP_BEARER_TOKEN or not token.startswith("ghmcp."):
        return None
    parts = token.split(".")
    if len(parts) != 3:
        return None
    raw_s, sig_s = parts[1], parts[2]
    expected_sig = base64.urlsafe_b64encode(
        hmac.new(MCP_BEARER_TOKEN.encode("utf-8"), raw_s.encode("ascii"), hashlib.sha256).digest()
    ).rstrip(b"=").decode("ascii")
    if not hmac.compare_digest(sig_s, expected_sig):
        return None
    try:
        padded = raw_s + "=" * ((4 - len(raw_s) % 4) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
    except Exception:
        return None
    if payload.get("k") != expected_kind:
        return None
    if int(payload.get("exp", 0)) < int(time.time()):
        return None
    return payload


def _unauthorized_response(request: Request) -> JSONResponse:
    base = _base_url(request)
    return JSONResponse(
        {"error": "unauthorized", "error_description": "OAuth bearer token required."},
        status_code=401,
        headers={
            "WWW-Authenticate": (
                f'Bearer realm="github-mcp", '
                f'resource_metadata="{base}/.well-known/oauth-protected-resource"'
            )
        },
    )


def _is_authorized(authorization: str | None) -> bool:
    if not MCP_BEARER_TOKEN:
        return False
    if not authorization or not authorization.startswith("Bearer "):
        return False
    token = authorization.removeprefix("Bearer ").strip()
    if hmac.compare_digest(token, MCP_BEARER_TOKEN):
        return True
    return _verify_signed_token(token, "access") is not None


def _gh_headers() -> dict[str, str]:
    if not GITHUB_PAT:
        raise RuntimeError("GITHUB_PAT environment variable is not set.")
    return {
        "Authorization": f"Bearer {GITHUB_PAT}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "custom-github-mcp-server/2.2",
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


def _verify_pkce(verifier: str, challenge: str, method: str) -> bool:
    if method == "S256":
        digest = hashlib.sha256(verifier.encode("ascii")).digest()
        computed = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
        return hmac.compare_digest(computed, challenge)
    if method == "plain":
        return hmac.compare_digest(verifier, challenge)
    return False


def _validate_https_url(url: str) -> str:
    parsed = urlparse(url.strip())
    if parsed.scheme.lower() != "https":
        raise ValueError("Only https:// URLs are allowed.")
    host = parsed.hostname
    if not host:
        raise ValueError("URL must include a valid hostname.")
    if host.lower() in ("localhost", "ip6-localhost"):
        raise ValueError("Localhost targets are blocked.")
    try:
        infos = socket.getaddrinfo(host, parsed.port or 443, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"Could not resolve hostname '{host}': {exc}") from exc
    for info in infos:
        ip_str = info[4][0]
        ip = ipaddress.ip_address(ip_str)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved:
            raise ValueError(f"Target IP '{ip_str}' is not a public address.")
    return url.strip()


def _truncate_text(text: str) -> tuple[str, bool]:
    if len(text) <= MAX_RESPONSE_CHARS:
        return text, False
    return text[:MAX_RESPONSE_CHARS], True


async def _send_tunnel_request(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    params: dict[str, Any] | None = None,
    json_body: Any = None,
    text_body: str | None = None,
    timeout: float | None = None,
    follow_redirects: bool = True,
) -> dict[str, Any]:
    safe_url = _validate_https_url(url)
    req_timeout = min(max(float(timeout or DEFAULT_TIMEOUT), 1.0), 300.0)
    start = time.monotonic()
    async with httpx.AsyncClient(timeout=req_timeout, follow_redirects=follow_redirects) as client:
        kwargs: dict[str, Any] = {
            "headers": headers or {},
            "params": params,
        }
        if json_body is not None:
            kwargs["json"] = json_body
        elif text_body is not None:
            kwargs["content"] = text_body.encode("utf-8")
        resp = await client.request(method.upper(), safe_url, **kwargs)
    elapsed_ms = round((time.monotonic() - start) * 1000, 1)

    content_type = resp.headers.get("content-type", "")
    parsed_json: Any = None
    body_text = ""
    truncated = False
    if "application/json" in content_type.lower():
        try:
            parsed_json = resp.json()
        except Exception:
            body_text, truncated = _truncate_text(resp.text)
    else:
        body_text, truncated = _truncate_text(resp.text)

    result: dict[str, Any] = {
        "url": str(resp.url),
        "status_code": resp.status_code,
        "elapsed_ms": elapsed_ms,
        "headers": dict(resp.headers),
    }
    if parsed_json is not None:
        result["json"] = parsed_json
    else:
        result["body"] = body_text
        if truncated:
            result["truncated"] = True
    return result


# ---------------------------------------------------------------------------
# OAuth 2.1 / RFC 9728 / RFC 8414 / Dynamic Client Registration (RFC 7591)
# ---------------------------------------------------------------------------

@app.get("/.well-known/oauth-protected-resource")
@app.get("/.well-known/oauth-protected-resource/mcp")
async def oauth_protected_resource(request: Request) -> JSONResponse:
    base = _base_url(request)
    return JSONResponse(
        {
            "resource": f"{base}/mcp",
            "authorization_servers": [base],
            "bearer_methods_supported": ["header"],
            "scopes_supported": ["github:all"],
        }
    )


@app.get("/.well-known/oauth-authorization-server")
@app.get("/.well-known/openid-configuration")
async def oauth_metadata(request: Request) -> JSONResponse:
    base = _base_url(request)
    return JSONResponse(
        {
            "issuer": base,
            "authorization_endpoint": f"{base}/oauth/authorize",
            "token_endpoint": f"{base}/oauth/token",
            "registration_endpoint": f"{base}/oauth/register",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": [
                "none",
                "client_secret_post",
                "client_secret_basic",
            ],
            "scopes_supported": ["github:all"],
        }
    )


@app.post("/oauth/register")
async def oauth_register(request: Request) -> JSONResponse:
    try:
        body = await request.json()
    except Exception:
        body = {}
    client_id = f"mcp_{secrets.token_urlsafe(16)}"
    auth_method = body.get("token_endpoint_auth_method", "none")
    client_data: dict[str, Any] = {
        "client_id": client_id,
        "client_id_issued_at": int(time.time()),
        "redirect_uris": body.get("redirect_uris", []),
        "grant_types": body.get("grant_types", ["authorization_code", "refresh_token"]),
        "response_types": body.get("response_types", ["code"]),
        "token_endpoint_auth_method": auth_method,
        "client_name": body.get("client_name", "MCP Client"),
    }
    if auth_method in ("client_secret_post", "client_secret_basic"):
        client_data["client_secret"] = secrets.token_urlsafe(32)
        client_data["client_secret_expires_at"] = 0
    _registered_clients[client_id] = client_data
    return JSONResponse(client_data, status_code=201)


def _render_authorize_form(
    *,
    client_id: str,
    redirect_uri: str,
    state: str,
    code_challenge: str,
    code_challenge_method: str,
    scope: str,
    error: str = "",
) -> HTMLResponse:
    err_html = f'<p style="color:#b91c1c;margin:0 0 12px;font-size:14px;">{html.escape(error)}</p>' if error else ""
    page = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Authorize Custom GitHub MCP</title>
</head>
<body style="font-family:system-ui,-apple-system,sans-serif;background:#f8fafc;color:#0f172a;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;">
  <form method="post" action="/oauth/authorize" style="background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:28px;max-width:380px;width:90%;box-shadow:0 4px 20px rgba(0,0,0,0.06);">
    <h1 style="font-size:20px;margin:0 0 8px;">Authorize GitHub &amp; Tunnel MCP</h1>
    <p style="font-size:14px;color:#475569;margin:0 0 18px;">
      Enter your server's <code>MCP_BEARER_TOKEN</code> to grant full GitHub &amp; HTTPS tunnel access.
    </p>
    {err_html}
    <input type="hidden" name="client_id" value="{html.escape(client_id)}" />
    <input type="hidden" name="redirect_uri" value="{html.escape(redirect_uri)}" />
    <input type="hidden" name="state" value="{html.escape(state)}" />
    <input type="hidden" name="code_challenge" value="{html.escape(code_challenge)}" />
    <input type="hidden" name="code_challenge_method" value="{html.escape(code_challenge_method)}" />
    <input type="hidden" name="scope" value="{html.escape(scope)}" />
    <label for="token" style="display:block;font-size:13px;font-weight:600;margin-bottom:6px;">MCP_BEARER_TOKEN</label>
    <input id="token" name="token" type="password" required autofocus
      style="width:100%;box-sizing:border-box;padding:10px 12px;border:1px solid #cbd5e1;border-radius:8px;font-size:14px;margin-bottom:16px;" />
    <button type="submit"
      style="width:100%;padding:10px 14px;background:#0f172a;color:#fff;border:none;border-radius:8px;font-size:14px;font-weight:600;cursor:pointer;">
      Authorize
    </button>
  </form>
</body>
</html>"""
    return HTMLResponse(page)


@app.get("/oauth/authorize")
async def oauth_authorize_get(
    client_id: str = "",
    redirect_uri: str = "",
    response_type: str = "code",
    state: str = "",
    code_challenge: str = "",
    code_challenge_method: str = "",
    scope: str = "github:all",
) -> Response:
    if response_type != "code":
        return JSONResponse({"error": "unsupported_response_type"}, status_code=400)
    if not redirect_uri:
        return JSONResponse({"error": "invalid_request", "error_description": "Missing redirect_uri"}, status_code=400)
    return _render_authorize_form(
        client_id=client_id,
        redirect_uri=redirect_uri,
        state=state,
        code_challenge=code_challenge,
        code_challenge_method=code_challenge_method,
        scope=scope,
    )


@app.post("/oauth/authorize")
async def oauth_authorize_post(request: Request) -> Response:
    form = await request.form()
    client_id = str(form.get("client_id", ""))
    redirect_uri = str(form.get("redirect_uri", ""))
    state = str(form.get("state", ""))
    code_challenge = str(form.get("code_challenge", ""))
    code_challenge_method = str(form.get("code_challenge_method", ""))
    scope = str(form.get("scope", "github:all"))
    token = str(form.get("token", "")).strip()

    if not MCP_BEARER_TOKEN:
        return JSONResponse({"error": "server_error", "error_description": "MCP_BEARER_TOKEN is not set."}, status_code=500)

    if not token or not hmac.compare_digest(token, MCP_BEARER_TOKEN):
        return _render_authorize_form(
            client_id=client_id,
            redirect_uri=redirect_uri,
            state=state,
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method,
            scope=scope,
            error="Invalid MCP_BEARER_TOKEN. Please try again.",
        )

    code = secrets.token_urlsafe(32)
    _auth_codes[code] = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "code_challenge": code_challenge,
        "code_challenge_method": code_challenge_method or "S256",
        "scope": scope,
        "exp": int(time.time()) + AUTH_CODE_TTL,
    }
    params = {"code": code}
    if state:
        params["state"] = state
    sep = "&" if "?" in redirect_uri else "?"
    return RedirectResponse(f"{redirect_uri}{sep}{urlencode(params)}", status_code=302)


@app.post("/oauth/token")
async def oauth_token(request: Request, authorization: str | None = Header(default=None)) -> JSONResponse:
    content_type = request.headers.get("content-type", "")
    if "application/json" in content_type:
        data = await request.json()
    else:
        form = await request.form()
        data = dict(form)

    grant_type = str(data.get("grant_type", ""))
    client_id = str(data.get("client_id", ""))
    client_secret = str(data.get("client_secret", ""))

    if authorization and authorization.startswith("Basic "):
        try:
            decoded = base64.b64decode(authorization.removeprefix("Basic ").strip()).decode("utf-8")
            basic_id, basic_secret = decoded.split(":", 1)
            client_id = client_id or basic_id
            client_secret = client_secret or basic_secret
        except Exception:
            return JSONResponse({"error": "invalid_client"}, status_code=401)

    if OAUTH_CLIENT_ID and client_id == OAUTH_CLIENT_ID and OAUTH_CLIENT_SECRET:
        if not hmac.compare_digest(client_secret, OAUTH_CLIENT_SECRET):
            return JSONResponse({"error": "invalid_client"}, status_code=401)

    reg = _registered_clients.get(client_id)
    if reg and reg.get("client_secret"):
        if not hmac.compare_digest(client_secret, reg["client_secret"]):
            return JSONResponse({"error": "invalid_client"}, status_code=401)

    if grant_type == "authorization_code":
        code = str(data.get("code", ""))
        record = _auth_codes.pop(code, None)
        if not record or record["exp"] < int(time.time()):
            return JSONResponse({"error": "invalid_grant", "error_description": "Invalid or expired code."}, status_code=400)
        if record["code_challenge"]:
            verifier = str(data.get("code_verifier", ""))
            if not verifier or not _verify_pkce(verifier, record["code_challenge"], record["code_challenge_method"]):
                return JSONResponse({"error": "invalid_grant", "error_description": "PKCE verification failed."}, status_code=400)
        cid = client_id or record["client_id"] or "mcp-client"
        return JSONResponse(
            {
                "access_token": _sign_token("access", cid, ACCESS_TOKEN_TTL),
                "token_type": "Bearer",
                "expires_in": ACCESS_TOKEN_TTL,
                "refresh_token": _sign_token("refresh", cid, ACCESS_TOKEN_TTL * 6),
                "scope": record.get("scope", "github:all"),
            }
        )

    if grant_type == "refresh_token":
        rt = str(data.get("refresh_token", ""))
        payload = _verify_signed_token(rt, "refresh")
        if not payload:
            return JSONResponse({"error": "invalid_grant", "error_description": "Invalid refresh token."}, status_code=400)
        cid = client_id or payload.get("cid", "mcp-client")
        return JSONResponse(
            {
                "access_token": _sign_token("access", cid, ACCESS_TOKEN_TTL),
                "token_type": "Bearer",
                "expires_in": ACCESS_TOKEN_TTL,
                "refresh_token": _sign_token("refresh", cid, ACCESS_TOKEN_TTL * 6),
                "scope": "github:all",
            }
        )

    return JSONResponse({"error": "unsupported_grant_type"}, status_code=400)


# ---------------------------------------------------------------------------
# MCP Tools (14 GitHub + 6 HTTPS Tunnel = 20 total)
# ---------------------------------------------------------------------------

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
    {
        "name": "http_request",
        "description": (
            "Send any HTTP request (GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS) to any public HTTPS "
            "tunnel server (Cloudflare Quick Tunnel, ngrok, localtunnel, FastAPI workers, etc.)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "method": {"type": "string", "enum": ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]},
                "url": {"type": "string", "description": "Full https:// URL to call."},
                "headers": {"type": "object", "description": "Optional HTTP headers."},
                "params": {"type": "object", "description": "Optional query parameters."},
                "json_body": {"type": "object", "description": "Optional JSON request body."},
                "text_body": {"type": "string", "description": "Optional raw UTF-8 text body."},
                "timeout": {"type": "number", "description": "Request timeout in seconds (1-300)."},
                "follow_redirects": {"type": "boolean"},
            },
            "required": ["method", "url"],
        },
    },
    {
        "name": "fetch_json",
        "description": "Perform a GET request to an HTTPS tunnel URL and return the parsed JSON response.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "headers": {"type": "object"},
                "params": {"type": "object"},
                "timeout": {"type": "number"},
            },
            "required": ["url"],
        },
    },
    {
        "name": "health_check",
        "description": "Probe an HTTPS tunnel endpoint and report status code, latency (ms), and response preview.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Tunnel base URL or health endpoint (e.g. https://xxx.trycloudflare.com/health)."},
                "timeout": {"type": "number"},
            },
            "required": ["url"],
        },
    },
    {
        "name": "openai_chat",
        "description": "Send a chat completion request to any OpenAI-compatible HTTPS tunnel (/v1/chat/completions).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "base_url": {"type": "string", "description": "Base HTTPS URL (e.g. https://xxx.trycloudflare.com)."},
                "model": {"type": "string"},
                "messages": {"type": "array", "items": {"type": "object"}},
                "temperature": {"type": "number"},
                "max_tokens": {"type": "integer"},
                "api_key": {"type": "string", "description": "Optional Bearer API key for the target tunnel."},
                "timeout": {"type": "number"},
            },
            "required": ["base_url", "model", "messages"],
        },
    },
    {
        "name": "ollama_list_models",
        "description": "List available models from an Ollama HTTPS tunnel (/api/tags).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "base_url": {"type": "string"},
                "timeout": {"type": "number"},
            },
            "required": ["base_url"],
        },
    },
    {
        "name": "ollama_generate",
        "description": "Send a non-streaming generation request to an Ollama HTTPS tunnel (/api/generate).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "base_url": {"type": "string"},
                "model": {"type": "string"},
                "prompt": {"type": "string"},
                "system": {"type": "string"},
                "options": {"type": "object"},
                "timeout": {"type": "number"},
            },
            "required": ["base_url", "model", "prompt"],
        },
    },
]


async def _call_tool(name: str, args: dict[str, Any]) -> Any:
    if name == "http_request":
        return await _send_tunnel_request(
            args["method"],
            args["url"],
            headers=args.get("headers"),
            params=args.get("params"),
            json_body=args.get("json_body"),
            text_body=args.get("text_body"),
            timeout=args.get("timeout"),
            follow_redirects=bool(args.get("follow_redirects", True)),
        )

    if name == "fetch_json":
        return await _send_tunnel_request(
            "GET",
            args["url"],
            headers=args.get("headers"),
            params=args.get("params"),
            timeout=args.get("timeout"),
        )

    if name == "health_check":
        res = await _send_tunnel_request("GET", args["url"], timeout=args.get("timeout", 15))
        return {
            "reachable": res["status_code"] < 500,
            "status_code": res["status_code"],
            "elapsed_ms": res["elapsed_ms"],
            "url": res["url"],
            "json": res.get("json"),
            "body_preview": (res.get("body") or "")[:500] if "json" not in res else None,
        }

    if name == "openai_chat":
        base = args["base_url"].rstrip("/")
        url = base if base.endswith("/chat/completions") else f"{base}/v1/chat/completions"
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if args.get("api_key"):
            headers["Authorization"] = f"Bearer {args['api_key']}"
        payload: dict[str, Any] = {
            "model": args["model"],
            "messages": args["messages"],
            "stream": False,
        }
        if args.get("temperature") is not None:
            payload["temperature"] = args["temperature"]
        if args.get("max_tokens") is not None:
            payload["max_tokens"] = args["max_tokens"]
        return await _send_tunnel_request("POST", url, headers=headers, json_body=payload, timeout=args.get("timeout", 180))

    if name == "ollama_list_models":
        url = f"{args['base_url'].rstrip('/')}/api/tags"
        return await _send_tunnel_request("GET", url, timeout=args.get("timeout", 30))

    if name == "ollama_generate":
        url = f"{args['base_url'].rstrip('/')}/api/generate"
        payload = {
            "model": args["model"],
            "prompt": args["prompt"],
            "stream": False,
        }
        if args.get("system"):
            payload["system"] = args["system"]
        if args.get("options"):
            payload["options"] = args["options"]
        return await _send_tunnel_request("POST", url, json_body=payload, timeout=args.get("timeout", 240))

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
            payload = {"query": args["query"]}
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
        "version": "2.2.0",
        "github_pat_configured": bool(GITHUB_PAT),
        "auth_configured": bool(MCP_BEARER_TOKEN),
        "oauth_enabled": True,
        "tunnel_tools_enabled": True,
        "tools_count": len(TOOLS),
        "repo_restrictions": "none (full PAT access)",
    }


@app.get("/mcp")
async def mcp_get() -> Response:
    return Response(status_code=405)


@app.post("/mcp")
async def mcp_endpoint(request: Request, authorization: str | None = Header(default=None)) -> Response:
    if not _is_authorized(authorization):
        return _unauthorized_response(request)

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
                    "serverInfo": {"name": "custom-github-mcp", "version": "2.2.0"},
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
