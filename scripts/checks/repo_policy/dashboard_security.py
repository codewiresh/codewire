"""Static security hygiene checks for crates/codewire-dashboard-web (#6990).

Enforces three invariants locally and in CI (<0.2 s):
  1. Every Set-Cookie builder in crates/codewire-dashboard-web/src/ sets
     HttpOnly, SameSite=Strict|Lax, Path=, and conditional Secure.
  2. No new POST action route in crates/codewire-dashboard-web/src/routes/mod.rs
     may omit DefaultBodyLimit::max(...) (ratchet over legacy routes so the
     unbounded count can only shrink).
  3. OAuth authorization redirect helpers under routes/credentials/ keep
     Referrer-Policy: no-referrer and Cache-Control: no-store headers.
"""

from __future__ import annotations

import re
from pathlib import Path

from .shared import ROOT, argparse

DASHBOARD_SRCS = (
    Path("crates/codewire-dashboard-core/src"),
    Path("crates/codewire-dashboard-web/src"),
)
ROUTES_MOD = Path("crates/codewire-dashboard-web/src/routes/mod.rs")
GITHUB_INSTALL_RS = Path("crates/codewire-dashboard-web/src/routes/credentials/github_install.rs")

# Pre-existing POST routes in routes/mod.rs without an explicit per-route
# DefaultBodyLimit::max(...). New POST routes must carry DefaultBodyLimit::max
# rather than joining this list; removing routes from this set is encouraged.
LEGACY_POST_ROUTES_WITHOUT_LIMIT: frozenset[str] = frozenset({
    "/admin/accounts/_actions/activate",
    "/admin/accounts/_actions/enabled",
    "/admin/accounts/_actions/resend-verification",
    "/admin/accounts/_actions/suspend",
    "/admin/accounts/_actions/unsuspend",
    "/admin/billing/_actions/migrations/preview",
    "/admin/billing/_actions/migrations/run",
    "/admin/billing/_actions/plans/archive",
    "/admin/billing/_actions/plans/create",
    "/admin/billing/_actions/plans/update",
    "/admin/billing/_actions/prices/archive",
    "/admin/billing/_actions/prices/create",
    "/admin/billing/_actions/prices/update",
    "/admin/billing/_actions/settings/update",
    "/admin/organizations/_actions/credit/adjust",
    "/admin/organizations/_actions/defaults/set",
    "/admin/organizations/_actions/features/set",
    "/admin/organizations/_actions/quota/clear",
    "/admin/organizations/_actions/quota/set",
    "/admin/organizations/_actions/rate-card/set",
    "/admin/pricing/_actions/review",
    "/admin/pricing/_actions/update",
    "/device/_actions/approve",
    "/forgot-password/_actions/request",
    "/login/_actions/resend-verification",
    "/login/_actions/sign-in",
    "/login/link/_actions/confirm",
    "/reset-password/_actions/reset",
    "/settings/_actions/git-identity",
    "/settings/_actions/sign-out",
    "/settings/credentials/_actions/git-identity",
    "/settings/credentials/_actions/profiles/create",
    "/settings/credentials/_actions/profiles/delete",
    "/settings/credentials/_actions/profiles/update",
    "/setup-2fa/_actions/skip",
    "/setup-2fa/_actions/verify",
    "/signup/_actions/sign-up",
    "/signup/complete/_actions/complete",
    "/signup/invited",
    "/two-factor/_actions/validate",
    "/{slug}/_actions/sandboxes/create",
    "/{slug}/_actions/sandboxes/delete",
    "/{slug}/_actions/sandboxes/fork",
    "/{slug}/_actions/sandboxes/hibernate",
    "/{slug}/_actions/sandboxes/ports/create",
    "/{slug}/_actions/sandboxes/ports/delete",
    "/{slug}/_actions/sandboxes/resize/apply",
    "/{slug}/_actions/sandboxes/resize/plan",
    "/{slug}/_actions/sandboxes/resume",
    "/{slug}/_actions/sandboxes/retry-setup",
    "/{slug}/_actions/sandboxes/snapshot",
    "/{slug}/_actions/sandboxes/snapshot/delete",
    "/{slug}/_actions/sandboxes/sources",
    "/{slug}/_actions/sandboxes/start",
    "/{slug}/_actions/sandboxes/stop",
    "/{slug}/_actions/sandboxes/suspend",
    "/{slug}/_fragments/github-repositories",
    "/{slug}/api-keys/_actions/create",
    "/{slug}/api-keys/_actions/delete",
    "/{slug}/api-keys/_actions/toggle",
    "/{slug}/billing/_actions/add-credit",
    "/{slug}/billing/_actions/auto-top-up",
    "/{slug}/billing/_actions/card-setup",
    "/{slug}/billing/_actions/card-setup/finish",
    "/{slug}/billing/_actions/cards/default",
    "/{slug}/billing/_actions/cards/remove",
    "/{slug}/members/_actions/assignments",
    "/{slug}/members/_actions/invite",
    "/{slug}/members/_actions/remove",
    "/{slug}/members/_actions/revoke-invitation",
    "/{slug}/members/_actions/role",
    "/{slug}/network-policies/_actions/create",
    "/{slug}/network-policies/{name}/_actions/allow",
    "/{slug}/network-policies/{name}/_actions/delete",
    "/{slug}/network-policies/{name}/_actions/remove",
    "/{slug}/presets/_actions/create",
    "/{slug}/presets/_actions/delete",
    "/{slug}/presets/_actions/update",
    "/{slug}/secrets/_actions/projects/create",
    "/{slug}/secrets/_actions/projects/delete",
    "/{slug}/secrets/{bucket}/_actions/delete",
    "/{slug}/secrets/{bucket}/_actions/environments/create",
    "/{slug}/secrets/{bucket}/_actions/environments/delete",
    "/{slug}/secrets/{bucket}/_actions/environments/rename",
    "/{slug}/secrets/{bucket}/_actions/rename",
    "/{slug}/secrets/{bucket}/_actions/set",
    "/{slug}/{environment_id}/audit/_actions/allow",
    "organizations::CREATE_ORGANIZATION_ACTION_PATH",
})

COOKIE_LITERAL_RE = re.compile(r'"([^"\n]*;\s*Path=[^"\n]*)"')


def _strip_test_module(source: str) -> str:
    idx = source.find("#[cfg(test)]")
    return source[:idx] if idx != -1 else source


def _check_cookies(root: Path) -> list[str]:
    failures: list[str] = []
    for rel_src in DASHBOARD_SRCS:
        src_dir = root / rel_src
        if not src_dir.is_dir():
            return [f"dashboard-security: missing {rel_src}"]
        for rs_file in sorted(src_dir.rglob("*.rs")):
            if rs_file.name == "tests.rs" or rs_file.name.endswith("_tests.rs") or "tests" in rs_file.relative_to(src_dir).parts:
                continue
            body = _strip_test_module(rs_file.read_text(encoding="utf-8"))
            for match in COOKIE_LITERAL_RE.finditer(body):
                cookie = match.group(1)
                rel = rs_file.relative_to(root)
                line_no = body.count("\n", 0, match.start()) + 1
                missing = []
                if "HttpOnly" not in cookie:
                    missing.append("HttpOnly")
                if "SameSite=Strict" not in cookie and "SameSite=Lax" not in cookie:
                    missing.append("SameSite=Strict|Lax")
                if "Secure" not in cookie and "{secure}" not in cookie:
                    missing.append("Secure/{secure}")
                if missing:
                    failures.append(
                        f"dashboard-security: {rel}:{line_no} cookie literal missing {', '.join(missing)}: {cookie!r}"
                    )
    return failures


def _extract_route_calls(text: str) -> list[tuple[str, str]]:
    calls: list[tuple[str, str]] = []
    i = 0
    while True:
        idx = text.find(".route(", i)
        if idx == -1:
            break
        depth = 0
        j = idx + len(".route")
        while j < len(text):
            if text[j] == "(":
                depth += 1
            elif text[j] == ")":
                depth -= 1
                if depth == 0:
                    j += 1
                    break
            j += 1
        chunk = text[idx:j]
        i = j
        if "post(" not in chunk:
            continue
        m_lit = re.search(r'\.route\(\s*"([^"]+)"', chunk)
        if m_lit:
            route_id = m_lit.group(1)
        else:
            m_const = re.search(r"\.route\(\s*([A-Za-z0-9_:]+)\s*,", chunk)
            route_id = m_const.group(1) if m_const else "<unknown>"
        calls.append((route_id, chunk))
    return calls


def _check_post_body_limits(root: Path) -> list[str]:
    failures: list[str] = []
    mod_path = root / ROUTES_MOD
    if not mod_path.is_file():
        return [f"dashboard-security: missing {ROUTES_MOD}"]
    body = _strip_test_module(mod_path.read_text(encoding="utf-8"))
    unbounded: set[str] = set()
    for route_id, chunk in _extract_route_calls(body):
        if "DefaultBodyLimit::max(" not in chunk:
            unbounded.add(route_id)
    new_unbounded = sorted(unbounded - LEGACY_POST_ROUTES_WITHOUT_LIMIT)
    for route_id in new_unbounded:
        failures.append(
            f"dashboard-security: POST route {route_id} in {ROUTES_MOD} has no .layer(DefaultBodyLimit::max(...))"
        )
    return failures


def _check_oauth_redirect_headers(root: Path) -> list[str]:
    failures: list[str] = []
    path = root / GITHUB_INSTALL_RS
    if not path.is_file():
        return []
    body = _strip_test_module(path.read_text(encoding="utf-8"))
    if "REFERRER_POLICY" not in body or "no-referrer" not in body:
        failures.append(
            f"dashboard-security: {GITHUB_INSTALL_RS} must set Referrer-Policy: no-referrer on OAuth redirects"
        )
    if "CACHE_CONTROL" not in body or "no-store" not in body:
        failures.append(
            f"dashboard-security: {GITHUB_INSTALL_RS} must set Cache-Control: no-store on OAuth redirects"
        )
    return failures


def validate_tree(root: Path) -> list[str]:
    return [
        *_check_cookies(root),
        *_check_post_body_limits(root),
        *_check_oauth_redirect_headers(root),
    ]


def self_test() -> list[str]:
    import tempfile

    failures: list[str] = []
    with tempfile.TemporaryDirectory(prefix="dashboard-security-") as td:
        root = Path(td)
        core_src, web_src = DASHBOARD_SRCS
        (root / core_src).mkdir(parents=True)
        (root / web_src / "routes/credentials").mkdir(parents=True)
        (root / core_src / "security.rs").write_text(
            'fn ok() -> String { format!("c=v; Path=/; HttpOnly; SameSite=Lax{secure}") }\n',
            encoding="utf-8",
        )
        (root / ROUTES_MOD).write_text(
            'fn r() { Router::new().route("/x/_actions/do", post(h).layer(DefaultBodyLimit::max(2048))); }\n',
            encoding="utf-8",
        )
        (root / GITHUB_INSTALL_RS).write_text(
            'fn f() { let _ = (header::REFERRER_POLICY, "no-referrer", header::CACHE_CONTROL, "no-store"); }\n',
            encoding="utf-8",
        )
        good = validate_tree(root)
        if good:
            failures.append(f"self-test: valid dashboard tree failed: {good}")

        # 1. Cookie missing HttpOnly fails.
        (root / core_src / "security.rs").write_text(
            'fn bad() -> String { format!("c=v; Path=/; SameSite=Lax{secure}") }\n',
            encoding="utf-8",
        )
        c_fail = validate_tree(root)
        if not any("HttpOnly" in msg for msg in c_fail):
            failures.append(f"self-test: missing HttpOnly not caught: {c_fail}")

        # 2. New POST route without DefaultBodyLimit fails.
        (root / core_src / "security.rs").write_text(
            'fn ok() -> String { format!("c=v; Path=/; HttpOnly; SameSite=Strict{secure}") }\n',
            encoding="utf-8",
        )
        (root / ROUTES_MOD).write_text(
            'fn r() { Router::new().route("/new/_actions/unbounded", post(h)); }\n',
            encoding="utf-8",
        )
        p_fail = validate_tree(root)
        if not any("/new/_actions/unbounded" in msg for msg in p_fail):
            failures.append(f"self-test: unbounded POST route not caught: {p_fail}")

        # 3. Missing Referrer-Policy on github_install.rs fails.
        (root / ROUTES_MOD).write_text(
            'fn r() { Router::new().route("/x/_actions/do", post(h).layer(DefaultBodyLimit::max(2048))); }\n',
            encoding="utf-8",
        )
        (root / GITHUB_INSTALL_RS).write_text("fn f() {}\n", encoding="utf-8")
        h_fail = validate_tree(root)
        if not any("Referrer-Policy" in msg for msg in h_fail):
            failures.append(f"self-test: missing Referrer-Policy not caught: {h_fail}")
    return failures


def check_dashboard_security(args: argparse.Namespace) -> int:
    if args.self_test:
        failures = self_test()
        if failures:
            for item in failures:
                print(item)
            return 1
        print("dashboard-security: OK (self-test)")
        return 0
    failures = validate_tree(ROOT)
    if failures:
        for item in failures:
            print(item)
        return 1
    print("dashboard-security: OK")
    return 0
