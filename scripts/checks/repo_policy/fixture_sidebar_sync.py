"""Keep design reference fixture sidebars synced with the live dashboard templates.

The left-hand console sidebar is defined in one place:
  - crates/codewire-dashboard-web/templates/sidebar.html
  - crates/codewire-dashboard-web/templates/sandbox-rail.html

Reference fixtures under packages/codewire-design/reference/fixtures/*.html
exercise production CSS and JavaScript offline without a backend. This guard
renders each console fixture's desktop and mobile-drawer sidebars directly from
the live Askama templates (applying only minimal, audited offline asset/link
adaptations) and fails CI if any fixture drifts, if a new console fixture is
added without being managed here, or if the live templates gain an expression
this renderer does not yet know how to project.

Run `python3 scripts/checks/repo_checks.py fixture-sidebar-sync --sync` after
updating sidebar.html or sandbox-rail.html to regenerate every fixture sidebar.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from html import escape as html_escape
import json
from pathlib import Path
import re
import tempfile
from typing import Any

from .shared import ROOT, argparse


TEMPLATES_DIR_REL = Path("crates/codewire-dashboard-web/templates")
FIXTURES_DIR_REL = Path("packages/codewire-design/reference/fixtures")

# components.html contains a minimal shell-primitive showcase (<nav class="cw-sidebar">)
# rather than the full console sidebar (<nav class="cw-sidebar cw-console-sidebar">).
NON_CONSOLE_SIDEBAR_FIXTURES = frozenset({"components.html"})

TEMPLATE_TOKEN_RE = re.compile(r"(\{%.*?%\}|\{\{.*?\}\})", re.DOTALL)
SIDEBAR_SLOT_RE = re.compile(
    r"(<aside class=\"cw-sidebar-slot\">)(.*?)(</aside>)",
    re.DOTALL,
)
MOBILE_DRAWER_RE = re.compile(
    r"(<aside class=\"cw-mobile-drawer\">)(.*?)(</aside>)",
    re.DOTALL,
)
NAV_BLOCK_RE = re.compile(
    r"<nav class=\"cw-sidebar cw-console-sidebar\"[^>]*>.*?</nav>",
    re.DOTALL,
)
OUTER_QUICK_SEARCH_RE = re.compile(
    r"\n?[ \t]*<dialog class=\"cw-command\"[^>]*data-quick-search[^>]*>.*?</dialog>",
    re.DOTALL,
)


# ---------------------------------------------------------------------------
# Strict Askama-subset template evaluator
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _TextNode:
    text: str


@dataclass(frozen=True)
class _ExprNode:
    expr: str


@dataclass(frozen=True)
class _IncludeNode:
    template_name: str


@dataclass(frozen=True)
class _IfNode:
    branches: list[tuple[str | None, list[Any]]]


@dataclass(frozen=True)
class _ForNode:
    var_name: str
    iterable_expr: str
    body: list[Any]


def _tokenize_template(source: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    pos = 0
    for match in TEMPLATE_TOKEN_RE.finditer(source):
        if match.start() > pos:
            tokens.append(("text", source[pos : match.start()]))
        raw = match.group(1)
        if raw.startswith("{{"):
            tokens.append(("expr", raw[2:-2].strip()))
        else:
            tokens.append(("tag", raw[2:-2].strip()))
        pos = match.end()
    if pos < len(source):
        tokens.append(("text", source[pos:]))
    return tokens


def _parse_block(
    tokens: list[tuple[str, str]],
    index: int,
    stop_prefixes: tuple[str, ...],
) -> tuple[list[Any], int, str | None]:
    nodes: list[Any] = []
    while index < len(tokens):
        kind, value = tokens[index]
        if kind == "text":
            nodes.append(_TextNode(value))
            index += 1
        elif kind == "expr":
            nodes.append(_ExprNode(value))
            index += 1
        elif kind == "tag":
            if any(
                value == prefix or value.startswith(prefix + " ")
                for prefix in stop_prefixes
            ):
                return nodes, index, value
            if value.startswith("include "):
                quoted = value[len("include ") :].strip()
                if not (
                    len(quoted) >= 2
                    and quoted[0] == quoted[-1]
                    and quoted[0] in ('"', "'")
                ):
                    raise ValueError(f"unsupported include tag: {{% {value} %}}")
                nodes.append(_IncludeNode(quoted[1:-1]))
                index += 1
            elif value.startswith("if "):
                branches: list[tuple[str | None, list[Any]]] = []
                cond: str | None = value[len("if ") :].strip()
                index += 1
                while True:
                    body, index, stop = _parse_block(
                        tokens, index, ("else if", "else", "endif")
                    )
                    branches.append((cond, body))
                    if stop is None:
                        raise ValueError("unclosed {% if %} tag in sidebar template")
                    if stop == "endif":
                        index += 1
                        break
                    if stop == "else":
                        cond = None
                        index += 1
                    elif stop.startswith("else if "):
                        cond = stop[len("else if ") :].strip()
                        index += 1
                    else:
                        raise ValueError(f"unexpected tag inside if: {{% {stop} %}}")
                nodes.append(_IfNode(branches))
            elif value.startswith("for "):
                match = re.fullmatch(r"for\s+([A-Za-z_][A-Za-z0-9_]*)\s+in\s+(.+)", value)
                if not match:
                    raise ValueError(f"unsupported for tag: {{% {value} %}}")
                var_name, iterable_expr = match.group(1), match.group(2).strip()
                index += 1
                body, index, stop = _parse_block(tokens, index, ("endfor",))
                if stop != "endfor":
                    raise ValueError(f"unclosed {{% {value} %}} tag in sidebar template")
                index += 1
                nodes.append(_ForNode(var_name, iterable_expr, body))
            else:
                raise ValueError(f"unsupported Askama tag in sidebar template: {{% {value} %}}")
    return nodes, index, None


def _split_top_level(expr: str, op: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    in_quote: str | None = None
    start = 0
    i = 0
    while i < len(expr):
        ch = expr[i]
        if in_quote:
            if ch == in_quote and (i == 0 or expr[i - 1] != "\\"):
                in_quote = None
            i += 1
            continue
        if ch in ('"', "'"):
            in_quote = ch
            i += 1
            continue
        if ch == "(":
            depth += 1
            i += 1
            continue
        if ch == ")":
            depth -= 1
            i += 1
            continue
        if depth == 0 and expr.startswith(op, i):
            parts.append(expr[start:i].strip())
            i += len(op)
            start = i
            continue
        i += 1
    parts.append(expr[start:].strip())
    return parts


def _eval_atom(expr: str, env: dict[str, Any]) -> Any:
    expr = expr.strip()
    if expr.startswith("(") and expr.endswith(")"):
        return _eval_expr(expr[1:-1], env)
    if len(expr) >= 2 and expr[0] == expr[-1] and expr[0] in ('"', "'"):
        return expr[1:-1]
    if expr == "true":
        return True
    if expr == "false":
        return False

    if expr.startswith('view.i18n.t("') and expr.endswith('")'):
        return env["view"].i18n.t(expr[len('view.i18n.t("') : -2])
    segments = expr.split(".")
    head = segments[0]
    if head not in env:
        raise ValueError(f"unknown Askama identifier {head!r} in expression {expr!r}")
    current = env[head]
    for seg in segments[1:]:
        is_call = seg.endswith("()")
        name = seg[:-2] if is_call else seg
        if is_call and name == "is_empty":
            if isinstance(current, (str, list, tuple, dict, set)):
                current = len(current) == 0
                continue
            raise ValueError(f"cannot call is_empty() on {type(current).__name__} in {expr!r}")
        if not hasattr(current, name):
            raise ValueError(
                f"unknown Askama member {seg!r} on {type(current).__name__} in {expr!r}"
            )
        attr = getattr(current, name)
        if is_call:
            if not callable(attr):
                raise ValueError(f"member {name!r} is not callable in {expr!r}")
            current = attr()
        else:
            if callable(attr):
                raise ValueError(f"member {name!r} is a method; expected () in {expr!r}")
            current = attr
    return current


def _eval_expr(expr: str, env: dict[str, Any]) -> Any:
    expr = expr.strip()
    or_parts = _split_top_level(expr, "||")
    if len(or_parts) > 1:
        return any(bool(_eval_expr(part, env)) for part in or_parts)

    and_parts = _split_top_level(expr, "&&")
    if len(and_parts) > 1:
        return all(bool(_eval_expr(part, env)) for part in and_parts)

    for op in ("==", "!="):
        cmp_parts = _split_top_level(expr, op)
        if len(cmp_parts) == 2:
            left = _eval_expr(cmp_parts[0], env)
            right = _eval_expr(cmp_parts[1], env)
            return (left == right) if op == "==" else (left != right)
        if len(cmp_parts) > 2:
            raise ValueError(f"chained comparison unsupported: {expr!r}")

    if expr.startswith("!"):
        return not bool(_eval_expr(expr[1:], env))

    return _eval_atom(expr, env)


def _format_askama_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return html_escape(str(value), quote=True).replace("&#x27;", "&#x27;")


def _render_nodes(
    nodes: list[Any],
    env: dict[str, Any],
    templates_dir: Path,
) -> str:
    out: list[str] = []
    for node in nodes:
        if isinstance(node, _TextNode):
            out.append(node.text)
        elif isinstance(node, _ExprNode):
            out.append(_format_askama_value(_eval_expr(node.expr, env)))
        elif isinstance(node, _IncludeNode):
            included = (templates_dir / node.template_name).read_text(encoding="utf-8")
            out.append(_render_askama(included, env, templates_dir))
        elif isinstance(node, _IfNode):
            for cond, body in node.branches:
                if cond is None or bool(_eval_expr(cond, env)):
                    out.append(_render_nodes(body, env, templates_dir))
                    break
        elif isinstance(node, _ForNode):
            items = _eval_expr(node.iterable_expr, env)
            for item in items:
                child_env = dict(env)
                child_env[node.var_name] = item
                out.append(_render_nodes(node.body, child_env, templates_dir))
        else:
            raise ValueError(f"unexpected AST node: {node!r}")
    return "".join(out)


def _render_askama(source: str, env: dict[str, Any], templates_dir: Path) -> str:
    tokens = _tokenize_template(source)
    nodes, index, stop = _parse_block(tokens, 0, ())
    if stop is not None or index != len(tokens):
        raise ValueError(f"unexpected trailing tag in sidebar template: {stop!r}")
    return _render_nodes(nodes, env, templates_dir)


# ---------------------------------------------------------------------------
# View models mirroring crates/codewire-dashboard-core/src/view.rs
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class OrganizationRow:
    name: str
    slug: str
    role: str
    href: str | None = None


@dataclass(frozen=True)
class SandboxRow:
    id: str
    name: str
    state: str = "running"
    visibility: str = "private"
    suspended: bool = False
    hibernated: bool = False
    can_start: bool | None = None
    can_stop: bool | None = None
    can_destroy: bool | None = None
    isolation_tier: str = "standard"
    confidential_actions_allowed: bool = True
    lifecycle_only: bool = False
    href: str | None = None
    # Fixture-only hooks used by sidebar-sessions.html.
    expanded_override: bool | None = None
    sessions_seed: list[dict[str, Any]] | None = None
    mesh_network: str = ""

    def mesh_network_name(self) -> str:
        return self.mesh_network

    def __post_init__(self) -> None:
        if self.can_start is None:
            object.__setattr__(self, "can_start", self.state in ("stopped", "error"))
        if self.can_stop is None:
            object.__setattr__(self, "can_stop", self.state == "running")
        if self.can_destroy is None:
            object.__setattr__(self, "can_destroy", self.state != "destroying")

    def deletion_started(self) -> bool:
        return self.state in ("destroying", "destroyed")

    def state_label(self) -> str:
        if self.deletion_started():
            return "deleting…"
        if self.suspended:
            return "suspended"
        if self.hibernated:
            return "hibernated"
        return self.state

    @property
    def state_tone(self) -> str:
        if self.state in ("stopping", "destroying", "starting", "resizing"):
            return "warning"
        if self.suspended or self.state in ("stopped", "destroyed"):
            return "neutral"
        if self.state == "running":
            return "success"
        if self.state in ("error", "build failed"):
            return "danger"
        return "warning"

    def interactive_actions_allowed(self) -> bool:
        return self.confidential_actions_allowed and not self.lifecycle_only

    def can_suspend(self) -> bool:
        return self.state == "running" and not self.suspended and self.isolation_tier == "standard"

    def can_resume(self) -> bool:
        return self.state == "running" and self.suspended and self.isolation_tier == "standard"

    def can_hibernate(self) -> bool:
        return self.state == "running" and self.isolation_tier == "standard"

    def visibility_icon(self) -> str:
        return "icon-eye" if self.visibility == "organization" else "icon-eye-off"

    def visibility_label(self) -> str:
        return "Organization" if self.visibility == "organization" else "Private"

    def visibility_tooltip(self) -> str:
        if self.visibility == "organization":
            return "Organization — usable by organization members"
        if self.lifecycle_only:
            return "Private — only its creator can open or use; organization admins can Stop or Delete"
        return "Private — only you can open or use"


@dataclass
class SidebarFixtureSpec:
    organizations: list[OrganizationRow]
    account_id: str = ""
    selected_organization_name: str = ""
    selected_organization_slug: str = ""
    has_selected_organization: bool = True
    organization_navigation_unavailable: bool = False
    sandbox_rail_loading: bool = False
    sandbox_rail_available: bool = True
    sandboxes: list[SandboxRow] = field(default_factory=list)
    is_admin: bool = False
    selected_organization_automations: bool = True
    selected_organization_artifacts: bool = True
    selected_organization_mesh_inbox: bool = True
    selected_organization_can_admin: bool = False
    updates_enabled: bool = True
    updates_active: bool = False
    user_name: str = "Example user"
    csrf_token: str = "fixture-csrf"
    # Fixture-local link targets (replaces backend paths with offline gallery links).
    brand_href: str = "index.html"
    new_organization_url: str = "#new-organization"
    selected_organization_url: str = "sandboxes.html"
    create_sandbox_href: str = "create-sandbox-repository-picker.html"
    snapshots_href: str = "snapshots.html"
    hosts_href: str = "hosts.html"
    automations_href: str = "automations.html"
    messages_href: str = "mesh-messages.html"
    networks_href: str = "mesh-networks.html"
    artifacts_href: str = "organization-artifacts.html"
    get_started_href: str = "#docs-getting-started"
    updates_href: str = "dashboard-updates.html"
    docs_href: str = "#docs"
    settings_url: str = "settings-account.html"
    demo_rail_list: bool = False

    def sidebar_mesh_networks(self) -> list[str]:
        nets = sorted({sb.mesh_network_name() for sb in self.sandboxes if sb.mesh_network_name()})
        return nets

    @property
    def has_organizations(self) -> bool:
        return len(self.organizations) > 0

    def selected_organization_initial(self) -> str:
        for ch in self.selected_organization_name:
            if ch.isalnum():
                return ch.upper()
        return "·"

    def selected_organization_plan_label(self) -> str:
        return ""

    def show_upgrade_plan_menu_item(self) -> bool:
        return False

    def user_initial(self) -> str:
        for ch in self.user_name:
            if ch.isalnum():
                return ch.upper()
        return "·"

    @property
    def i18n(self) -> "_FixtureI18n":
        return _FIXTURE_I18N


class _FixtureI18n:
    def __init__(self) -> None:
        self._catalog: dict[str, str] | None = None

    def _load(self) -> dict[str, str]:
        if self._catalog is None:
            import tomllib

            en_path = (
                Path(__file__).resolve().parents[3]
                / "crates"
                / "codewire-dashboard-core"
                / "locales"
                / "en.toml"
            )
            self._catalog = tomllib.loads(en_path.read_text(encoding="utf-8"))
        return self._catalog

    def lang(self) -> str:
        return "en"

    def native_name(self) -> str:
        return "English"

    def next_locale_code(self) -> str:
        return "ja"

    def t(self, key: str) -> str:
        return self._load().get(key, "")


_FIXTURE_I18N = _FixtureI18n()


# ---------------------------------------------------------------------------
# Fixture sidebar definitions
# ---------------------------------------------------------------------------


def _default_three_sandboxes() -> list[SandboxRow]:
    return [
        SandboxRow(
            id="00000000-0000-0000-0000-000000000001",
            name="quiet-mesa",
            state="running",
            visibility="private",
            href="#quiet-mesa",
        ),
        SandboxRow(
            id="00000000-0000-0000-0000-000000000002",
            name="amber-loop",
            state="running",
            visibility="private",
            href="#amber-loop",
        ),
        SandboxRow(
            id="00000000-0000-0000-0000-000000000003",
            name="dry-harbor",
            state="stopped",
            visibility="private",
            href="#dry-harbor",
        ),
    ]


def _personal_org(href: str = "#personal") -> list[OrganizationRow]:
    return [OrganizationRow(name="Personal", slug="personal", role="owner", href=href)]


def _example_org_inventory(
    *,
    view_all: str = "#sandbox-inventory",
    slug: str = "example-org",
    is_admin: bool = False,
    sandboxes: list[SandboxRow] | None = None,
    user_name: str = "Example user",
) -> SidebarFixtureSpec:
    return SidebarFixtureSpec(
        organizations=[OrganizationRow(name="Personal", slug=slug, role="owner", href="#personal")],
        selected_organization_name="Personal",
        selected_organization_slug=slug,
        selected_organization_url=view_all,
        sandboxes=_default_three_sandboxes() if sandboxes is None else sandboxes,
        is_admin=is_admin,
        user_name=user_name,
    )


def _sidebar_more_menu_sandboxes() -> list[SandboxRow]:
    return [
        SandboxRow("00000000-0000-0000-0000-000000000001", "sonica-music-platform-revolution", state="running", href="#sonica-music-platform-revolution"),
        SandboxRow("00000000-0000-0000-0000-000000000002", "quiet-mesa", state="running", href="#quiet-mesa"),
        SandboxRow("00000000-0000-0000-0000-000000000003", "amber-loop", state="running", suspended=True, href="#amber-loop"),
        SandboxRow("00000000-0000-0000-0000-000000000004", "frost-atelier-workspace", state="stopped", hibernated=True, href="#frost-atelier-workspace"),
        SandboxRow("00000000-0000-0000-0000-000000000005", "dry-harbor", state="stopped", href="#dry-harbor"),
        SandboxRow("00000000-0000-0000-0000-000000000006", "nova-build-pipeline", state="starting", href="#nova-build-pipeline"),
        SandboxRow("00000000-0000-0000-0000-000000000007", "cobalt-worker-02", state="stopping", href="#cobalt-worker-02"),
        SandboxRow("00000000-0000-0000-0000-000000000008", "vault-edge-runner", state="running", isolation_tier="confidential", href="#vault-edge-runner"),
        SandboxRow("00000000-0000-0000-0000-000000000009", "broken-migration-test", state="error", href="#broken-migration-test"),
        SandboxRow("00000000-0000-0000-0000-000000000010", "old-pier", state="destroying", href="#old-pier"),
        SandboxRow("00000000-0000-0000-0000-000000000011", "audio-reader-synth-engine", state="running", href="#audio-reader-synth-engine"),
        SandboxRow("00000000-0000-0000-0000-000000000012", "glsl-landing-page-wire-animation", state="running", href="#glsl-landing-page-wire-animation"),
        SandboxRow("00000000-0000-0000-0000-000000000013", "supabase-edge-functions", state="stopped", href="#supabase-edge-functions"),
        SandboxRow("00000000-0000-0000-0000-000000000014", "bottom-edge-flip-test", state="running", href="#bottom-edge-flip-test"),
    ]


def _sidebar_sessions_sandboxes() -> list[SandboxRow]:
    return [
        SandboxRow(
            id="00000000-0000-0000-0000-000000000001",
            name="codewire-core",
            state="running",
            visibility="private",
            href="sidebar-sessions.html",
            expanded_override=True,
            mesh_network="dev-mesh",
            sessions_seed=[
                {
                    "id": "session-00000000-0000-0000-0000-000000000101",
                    "kind": "agent",
                    "app": "claude",
                    "title": "Refactor sidebar layout",
                    "state": "working",
                    "activity": "Editing dashboard.css",
                },
                {
                    "id": "session-00000000-0000-0000-0000-000000000102",
                    "kind": "agent",
                    "app": "codex",
                    "title": "Review migration PR",
                    "state": "blocked",
                    "kindDetail": "permission",
                },
                {
                    "id": "session-00000000-0000-0000-0000-000000000103",
                    "kind": "terminal",
                    "app": "terminal",
                    "title": "Terminal 1",
                    "state": "idle",
                },
                {
                    "id": "desktop",
                    "kind": "desktop",
                    "app": "desktop",
                    "title": "Desktop",
                    "state": "connected",
                },
            ],
        ),
        SandboxRow(
            id="00000000-0000-0000-0000-000000000002",
            name="quiet-mesa",
            state="running",
            visibility="private",
            href="#quiet-mesa",
            expanded_override=False,
            mesh_network="dev-mesh",
            sessions_seed=[
                {
                    "id": "session-00000000-0000-0000-0000-000000000201",
                    "kind": "terminal",
                    "app": "claude",
                    "title": "Build passed",
                    "state": "done",
                },
            ],
        ),
        SandboxRow(
            id="00000000-0000-0000-0000-000000000003",
            name="amber-loop",
            state="running",
            visibility="private",
            suspended=True,
            href="#amber-loop",
            mesh_network="byom-lab",
        ),
        SandboxRow(
            id="00000000-0000-0000-0000-000000000004",
            name="dry-harbor",
            state="stopped",
            visibility="private",
            href="#dry-harbor",
            mesh_network="byom-lab",
        ),
    ]


FIXTURE_SIDEBAR_SPECS: dict[str, SidebarFixtureSpec] = {
    "account-overview.html": SidebarFixtureSpec(
        organizations=[OrganizationRow(name="example-org", slug="example-org", role="Owner", href="#example-org")],
        selected_organization_name="example-org",
        selected_organization_slug="example-org",
        selected_organization_url="sandboxes-empty.html",
        sandboxes=[],
    ),
    "account-overview-active.html": SidebarFixtureSpec(
        organizations=[
            OrganizationRow(name="example-org", slug="example-org", role="Owner", href="#example-org"),
            OrganizationRow(name="acme-research", slug="acme-research", role="Member", href="#acme-research"),
        ],
        selected_organization_name="example-org",
        selected_organization_slug="example-org",
        selected_organization_url="sandboxes.html",
        sandboxes=_default_three_sandboxes(),
    ),
    "account-overview-unlimited.html": SidebarFixtureSpec(
        organizations=[OrganizationRow(name="example-org", slug="example-org", role="Owner", href="#example-org")],
        selected_organization_name="example-org",
        selected_organization_slug="example-org",
        selected_organization_url="sandboxes-empty.html",
        sandboxes=[],
    ),
    "admin-accounts.html": _example_org_inventory(slug="personal", is_admin=True),
    "admin-fleet.html": _example_org_inventory(slug="personal", is_admin=True),
    "admin-fleet-unavailable.html": _example_org_inventory(slug="personal", is_admin=True),
    "admin-overview.html": _example_org_inventory(slug="personal", is_admin=True),
    "dashboard-updates.html": SidebarFixtureSpec(
        organizations=[OrganizationRow(name="Example organization", slug="example-org", role="Owner", href="sandboxes.html")],
        selected_organization_name="Example organization",
        selected_organization_slug="example-org",
        selected_organization_url="sandboxes.html",
        sandboxes=[
            SandboxRow(
                id="00000000-0000-0000-0000-000000000001",
                name="api-server",
                state="running",
                visibility="private",
                href="terminal-tabs.html",
            ),
        ],
        updates_active=True,
        user_name="Ada Lovelace",
    ),
    "mesh-messages.html": SidebarFixtureSpec(
        organizations=_personal_org(),
        selected_organization_name="Personal",
        selected_organization_slug="personal",
        selected_organization_url="sandboxes.html",
        sandboxes=_sidebar_sessions_sandboxes(),
        user_name="noel",
    ),
    "mesh-network-detail.html": SidebarFixtureSpec(
        organizations=_personal_org(),
        selected_organization_name="Personal",
        selected_organization_slug="personal",
        selected_organization_url="sandboxes.html",
        sandboxes=_sidebar_sessions_sandboxes(),
        user_name="noel",
    ),
    "mesh-networks.html": SidebarFixtureSpec(
        organizations=_personal_org(),
        selected_organization_name="Personal",
        selected_organization_slug="personal",
        selected_organization_url="sandboxes.html",
        sandboxes=_sidebar_sessions_sandboxes(),
        user_name="noel",
    ),
    "automations.html": SidebarFixtureSpec(
        organizations=_personal_org(),
        selected_organization_name="Personal",
        selected_organization_slug="personal",
        selected_organization_url="sandboxes.html",
        sandboxes=_sidebar_sessions_sandboxes(),
        user_name="noel",
    ),
    "organization-artifacts.html": SidebarFixtureSpec(
        organizations=_personal_org(),
        selected_organization_name="Personal",
        selected_organization_slug="personal",
        selected_organization_url="sandboxes.html",
        sandboxes=_sidebar_sessions_sandboxes(),
        user_name="noel",
    ),
    "organization-artifacts-empty.html": SidebarFixtureSpec(
        organizations=_personal_org(),
        selected_organization_name="Personal",
        selected_organization_slug="personal",
        selected_organization_url="sandboxes.html",
        sandboxes=_sidebar_sessions_sandboxes(),
        user_name="noel",
    ),
    "sandbox-journey.html": _example_org_inventory(slug="personal"),
    "sandbox-metrics.html": _example_org_inventory(
        view_all="sandboxes.html",
        slug="personal",
        user_name="Preview owner",
    ),
    "sandbox-network-access.html": _example_org_inventory(slug="personal", is_admin=True),
    "sandboxes-credit-charging.html": _example_org_inventory(slug="example-org"),
    "sandboxes-credit-low-top-up.html": _example_org_inventory(slug="example-org"),
    "sandboxes-credit-low.html": _example_org_inventory(slug="example-org"),
    "sandboxes-credit-out.html": _example_org_inventory(slug="example-org"),
    "sandboxes-empty.html": _example_org_inventory(slug="example-org", sandboxes=[]),
    "sandboxes-panels.html": _example_org_inventory(slug="example-org"),
    "sandboxes.html": _example_org_inventory(slug="example-org"),
    "settings-api-keys.html": SidebarFixtureSpec(
        organizations=[
            OrganizationRow(name="Alpha team", slug="alpha-team", role="Owner", href="#alpha-team"),
            OrganizationRow(name="Beta lab", slug="beta-lab", role="Member", href="#beta-lab"),
        ],
        selected_organization_name="Alpha team",
        selected_organization_slug="alpha-team",
        selected_organization_url="sandboxes.html",
        new_organization_url="create-organization.html",
        sandboxes=_default_three_sandboxes(),
        user_name="Codewire Owner",
    ),
    "settings-api-keys-empty.html": SidebarFixtureSpec(
        organizations=[],
        has_selected_organization=False,
        selected_organization_name="",
        selected_organization_slug="",
        new_organization_url="create-organization.html",
        user_name="Codewire Owner",
    ),
    "settings-api-keys-one-time.html": SidebarFixtureSpec(
        organizations=[
            OrganizationRow(name="Alpha team", slug="alpha-team", role="Owner", href="#alpha-team"),
            OrganizationRow(name="Beta lab", slug="beta-lab", role="Member", href="#beta-lab"),
        ],
        selected_organization_name="Alpha team",
        selected_organization_slug="alpha-team",
        selected_organization_url="sandboxes.html",
        new_organization_url="create-organization.html",
        sandboxes=_default_three_sandboxes()[:1],
        user_name="Codewire Owner",
    ),
    "settings-api-keys-unavailable.html": SidebarFixtureSpec(
        organizations=[],
        has_selected_organization=False,
        organization_navigation_unavailable=True,
        selected_organization_name="",
        selected_organization_slug="",
        new_organization_url="create-organization.html",
        user_name="Codewire Owner",
    ),
    "settings-secrets-empty.html": SidebarFixtureSpec(
        organizations=[
            OrganizationRow(name="Example organization", slug="example-org", role="member", href="sandboxes.html"),
        ],
        has_selected_organization=False,
        selected_organization_name="",
        selected_organization_slug="",
        new_organization_url="create-organization.html",
    ),
    "setup-progress.html": _example_org_inventory(slug="personal"),
    "setup-retry.html": _example_org_inventory(slug="personal"),
    "sidebar-more-menu.html": SidebarFixtureSpec(
        organizations=[OrganizationRow(name="Codewire", slug="codewire", role="owner", href="#codewire")],
        selected_organization_name="Codewire",
        selected_organization_slug="codewire",
        selected_organization_url="sandboxes.html",
        sandboxes=_sidebar_more_menu_sandboxes(),
        user_name="Noel",
        demo_rail_list=True,
    ),
    "sidebar-sessions.html": SidebarFixtureSpec(
        organizations=_personal_org(),
        selected_organization_name="Personal",
        selected_organization_slug="personal",
        selected_organization_url="sandboxes.html",
        sandboxes=_sidebar_sessions_sandboxes(),
        user_name="noel",
    ),
    "snapshots-empty.html": _example_org_inventory(
        view_all="sandboxes.html",
        slug="example-org",
        sandboxes=[],
    ),
    "snapshots.html": _example_org_inventory(
        view_all="sandboxes.html",
        slug="example-org",
    ),
    "terminal-tabs.html": _example_org_inventory(slug="personal", is_admin=True),
}


# ---------------------------------------------------------------------------
# Rendering & offline fixture adaptation
# ---------------------------------------------------------------------------


def _compact_blank_lines(html: str) -> str:
    lines = [line.rstrip() for line in html.splitlines() if line.strip()]
    return "\n".join(lines)


def _adapt_rendered_sidebar_for_fixture(rendered: str, spec: SidebarFixtureSpec) -> str:
    """Apply minimal, audited offline asset/link adaptations to rendered sidebar.html."""
    out = rendered
    # 1. Production versioned asset paths -> local design-system package paths.
    out = out.replace("/assets/codewire/console-logo-v1.svg", "../../assets/console-logo.svg")
    out = out.replace("/assets/codewire/icons-v2.svg", "../../assets/icons.svg")

    # 2. Brand home link -> fixture gallery index.
    out = out.replace(
        '<a class="cw-brand cw-console-brand" href="/dashboard/">',
        f'<a class="cw-brand cw-console-brand" href="{html_escape(spec.brand_href, quote=True)}">',
    )

    # 3. Create Machine button -> static fixture page without backend drawer trigger.
    prod_create_href = f"{spec.selected_organization_url}new/"
    create_label = html_escape(spec.i18n.t("nav.create_sandbox"), quote=True)
    out = out.replace(
        f'href="{html_escape(prod_create_href, quote=True)}" aria-label="{create_label}" data-drawer-trigger',
        f'href="{html_escape(spec.create_sandbox_href, quote=True)}" aria-label="{create_label}"',
    )
    out = out.replace(
        f'href="{html_escape(prod_create_href, quote=True)}" data-drawer-trigger',
        f'href="{html_escape(spec.create_sandbox_href, quote=True)}"',
    )

    # 4. Sandbox rail container -> static sessions mode, no live HTMX endpoint.
    out = re.sub(
        r'hx-get="[^"]*" hx-trigger="sandbox-rail-refresh"(?: hx-ext="[^"]*")? hx-swap="(?:morph:)?innerHTML" data-sandbox-rail data-rail-loading="([^"]*)"',
        r'data-sandbox-rail data-rail-loading="\1" data-rail-static-sessions="true"',
        out,
    )

    # 5. Offline-safe local links for organization switcher, rail rows, footer nav, admin, and quick search.
    for org in spec.organizations:
        if org.href:
            out = out.replace(
                f'href="?org={html_escape(org.slug, quote=True)}"',
                f'href="{html_escape(org.href, quote=True)}"',
            )
            out = out.replace(
                f'href="/{html_escape(org.slug, quote=True)}/"',
                f'href="{html_escape(org.href, quote=True)}"',
            )

    if spec.selected_organization_slug:
        slug_esc = html_escape(spec.selected_organization_slug, quote=True)
        out = out.replace(
            f'href="/{slug_esc}/snapshots/"',
            f'href="{html_escape(spec.snapshots_href, quote=True)}"',
        )
        out = out.replace(
            f'href="/{slug_esc}/hosts/"',
            f'href="{html_escape(spec.hosts_href, quote=True)}"',
        )
        out = out.replace(
            f'href="/{slug_esc}/automations/"',
            f'href="{html_escape(spec.automations_href, quote=True)}"',
        )
        out = out.replace(
            f'href="/{slug_esc}/messages/"',
            f'href="{html_escape(spec.messages_href, quote=True)}"',
        )
        out = out.replace(
            f'href="/{slug_esc}/networks/"',
            f'href="{html_escape(spec.networks_href, quote=True)}"',
        )
        out = out.replace(
            f'href="/{slug_esc}/artifacts/"',
            f'href="{html_escape(spec.artifacts_href, quote=True)}"',
        )
        out = out.replace(
            f'href="/{slug_esc}/secrets/"',
            'href="application-secrets.html"',
        )
        out = out.replace(
            f'href="/{slug_esc}/secrets/organization/"',
            'href="application-secrets.html#organization-secrets"',
        )
        for sandbox in spec.sandboxes:
            if sandbox.href:
                prod_sb_href = f"/{spec.selected_organization_slug}/{sandbox.id}/"
                out = out.replace(
                    f'href="{html_escape(prod_sb_href, quote=True)}"',
                    f'href="{html_escape(sandbox.href, quote=True)}"',
                )

    for prod_href, local_href in (
        ('href="/docs/quickstart"', f'href="{html_escape(spec.get_started_href, quote=True)}"'),
        ('href="/updates"', f'href="{html_escape(spec.updates_href, quote=True)}"'),
        ('href="/docs"', f'href="{html_escape(spec.docs_href, quote=True)}"'),
        ('href="/dashboard/"', f'href="{html_escape(spec.brand_href, quote=True)}"'),
        ('href="/settings/"', 'href="settings-account.html"'),
        ('href="/settings/credentials/"', 'href="settings-credentials.html"'),
        ('href="/settings/secrets/"', 'href="settings-secrets.html"'),
        ('href="/admin/"', 'href="admin-overview.html"'),
        ('href="/admin/fleet/"', 'href="admin-fleet.html"'),
        ('href="/admin/accounts/"', 'href="admin-accounts.html"'),
        ('href="/admin/organizations/"', 'href="admin-organizations.html"'),
        ('href="/admin/audit/"', 'href="#admin-audit"'),
        ('href="/admin/feedback/"', 'href="#admin-feedback"'),
        ('href="/admin/billing/"', 'href="#admin-billing"'),
        ('href="/admin/pricing/"', 'href="admin-pricing.html"'),
        ('href="/admin/rate-limits/"', 'href="admin-rate-limits.html"'),
    ):
        out = out.replace(prod_href, local_href)

    # 6. Sign-out form: keep CSRF token for dashboard.js, keep button offline-safe (no POST).
    out = out.replace(
        '<form method="post" action="/settings/_actions/sign-out" data-sign-out>',
        "<form data-sign-out>",
    )
    out = out.replace(
        '<button class="cw-menu-item" type="submit"><svg class="cw-icon" aria-hidden="true"><use href="../../assets/icons.svg#icon-log-out"/></svg>',
        '<button class="cw-menu-item" type="button"><svg class="cw-icon" aria-hidden="true"><use href="../../assets/icons.svg#icon-log-out"/></svg>',
    )

    # 7. Optional fixture test hooks (demo list / static session seeds / collapsed demo row).
    if spec.demo_rail_list:
        out = out.replace('<ul class="cw-rail-list">', '<ul class="cw-rail-list" data-rail-demo-list>', 1)

    for sandbox in spec.sandboxes:
        item_marker = f'data-rail-sandbox-id="{html_escape(sandbox.id, quote=True)}"'
        if sandbox.expanded_override is not None:
            want = "true" if sandbox.expanded_override else "false"
            pattern = re.compile(
                rf'(<li class="cw-rail-item"[^>]*? {re.escape(item_marker)}[^>]*? data-rail-expanded=")(?:true|false)(")'
            )
            out, count = pattern.subn(rf"\g<1>{want}\g<2>", out, count=1)
            if count != 1:
                raise RuntimeError(f"failed to apply expanded_override for sandbox {sandbox.name!r}")
        if sandbox.sessions_seed is not None:
            seed_json = json.dumps(sandbox.sessions_seed, separators=(",", ":"))
            if "'" in seed_json:
                raise RuntimeError(f"sessions_seed for {sandbox.name!r} must not contain single quotes")
            pattern = re.compile(
                rf'(<li class="cw-rail-item"[^>]*? {re.escape(item_marker)}[^>]*)(>)'
            )
            out, count = pattern.subn(rf"\g<1> data-rail-sessions-seed='{seed_json}'\g<2>", out, count=1)
            if count != 1:
                raise RuntimeError(f"failed to attach sessions_seed for sandbox {sandbox.name!r}")

    return _compact_blank_lines(out)


def render_fixture_sidebar(spec: SidebarFixtureSpec, templates_dir: Path) -> str:
    sidebar_src = (templates_dir / "sidebar.html").read_text(encoding="utf-8")
    rendered = _render_askama(sidebar_src, {"view": spec}, templates_dir)
    return _adapt_rendered_sidebar_for_fixture(rendered, spec)


def _normalize_nav(html: str) -> str:
    return "\n".join(line.strip() for line in html.splitlines() if line.strip())


def _indent_block(block: str, indent: str) -> str:
    return "\n" + "\n".join(f"{indent}{line}" for line in block.splitlines()) + "\n" + indent[:-2]


def _detect_indent(document: str, match_start: int) -> str:
    line_start = document.rfind("\n", 0, match_start) + 1
    prefix = document[line_start:match_start]
    base = prefix if prefix.strip() == "" else "  "
    return base + "  "


def sync_fixture_file(path: Path, expected_nav: str) -> bool:
    original = path.read_text(encoding="utf-8")
    updated = original

    for pattern, label in (
        (SIDEBAR_SLOT_RE, "cw-sidebar-slot"),
        (MOBILE_DRAWER_RE, "cw-mobile-drawer"),
    ):
        match = pattern.search(updated)
        if not match:
            raise RuntimeError(f"{path.name}: missing <aside class=\"{label}\">")
        indent = _detect_indent(updated, match.start())
        replacement = f"{match.group(1)}{_indent_block(expected_nav, indent)}{match.group(3)}"
        updated = updated[: match.start()] + replacement + updated[match.end() :]

    # Remove any legacy outer <dialog class="cw-command" data-quick-search> outside <nav>.
    # The live sidebar.html owns <dialog class="cw-command" data-quick-search> inside <nav>.
    parts = NAV_BLOCK_RE.split(updated)
    navs = NAV_BLOCK_RE.findall(updated)
    cleaned_parts = [OUTER_QUICK_SEARCH_RE.sub("", part) for part in parts]
    rebuilt: list[str] = []
    for idx, part in enumerate(cleaned_parts):
        rebuilt.append(part)
        if idx < len(navs):
            rebuilt.append(navs[idx])
    updated = "".join(rebuilt)

    if updated != original:
        path.write_text(updated, encoding="utf-8")
        return True
    return False


# ---------------------------------------------------------------------------
# Verification
# ---------------------------------------------------------------------------


def verify_fixtures(
    root: Path,
    specs: dict[str, SidebarFixtureSpec] | None = None,
) -> list[str]:
    templates_dir = root / TEMPLATES_DIR_REL
    fixtures_dir = root / FIXTURES_DIR_REL
    specs = FIXTURE_SIDEBAR_SPECS if specs is None else specs
    failures: list[str] = []

    if not (templates_dir / "sidebar.html").is_file():
        return [f"fixture-sidebar-sync: missing {TEMPLATES_DIR_REL / 'sidebar.html'}"]
    if not (templates_dir / "sandbox-rail.html").is_file():
        return [f"fixture-sidebar-sync: missing {TEMPLATES_DIR_REL / 'sandbox-rail.html'}"]
    if not fixtures_dir.is_dir():
        return [f"fixture-sidebar-sync: missing {FIXTURES_DIR_REL}"]

    discovered: set[str] = set()
    for html_file in sorted(fixtures_dir.glob("*.html")):
        text = html_file.read_text(encoding="utf-8")
        if html_file.name in NON_CONSOLE_SIDEBAR_FIXTURES:
            continue
        if (
            "cw-console-sidebar" in text
            or "cw-sidebar-slot" in text
            or "cw-mobile-drawer" in text
        ):
            discovered.add(html_file.name)
        if "cw-rail-state" in text:
            failures.append(
                f"fixture-sidebar-sync: {html_file.name} still contains legacy class cw-rail-state"
            )
        if "data-theme-label" in text:
            failures.append(
                f"fixture-sidebar-sync: {html_file.name} still contains legacy attribute data-theme-label"
            )

    unmanaged = sorted(discovered - set(specs))
    for name in unmanaged:
        failures.append(
            f"fixture-sidebar-sync: {name} renders a console sidebar but is not registered in "
            "FIXTURE_SIDEBAR_SPECS in scripts/checks/repo_policy/fixture_sidebar_sync.py"
        )

    for name, spec in sorted(specs.items()):
        path = fixtures_dir / name
        if not path.is_file():
            failures.append(f"fixture-sidebar-sync: registered fixture {name} does not exist")
            continue
        try:
            expected_nav = render_fixture_sidebar(spec, templates_dir)
        except Exception as err:
            failures.append(f"fixture-sidebar-sync: failed to render live sidebar for {name}: {err}")
            continue

        expected_norm = _normalize_nav(expected_nav)
        text = path.read_text(encoding="utf-8")

        for pattern, label in (
            (SIDEBAR_SLOT_RE, "desktop sidebar (.cw-sidebar-slot)"),
            (MOBILE_DRAWER_RE, "mobile drawer (.cw-mobile-drawer)"),
        ):
            match = pattern.search(text)
            if not match:
                failures.append(f"fixture-sidebar-sync: {name} is missing {label}")
                continue
            actual_norm = _normalize_nav(match.group(2))
            if actual_norm != expected_norm:
                diff_line = _first_diff_line(expected_norm, actual_norm)
                failures.append(
                    f"fixture-sidebar-sync: {name} {label} drifted from live sidebar.html/sandbox-rail.html "
                    f"({diff_line}); run `python3 scripts/checks/repo_checks.py fixture-sidebar-sync --sync`"
                )

        # Ensure no stale duplicate quick-search dialog lingers outside <nav>.
        outside_nav = NAV_BLOCK_RE.sub("", text)
        if OUTER_QUICK_SEARCH_RE.search(outside_nav):
            failures.append(
                f"fixture-sidebar-sync: {name} has a duplicate <dialog class=\"cw-command\" data-quick-search> "
                "outside <nav class=\"cw-sidebar cw-console-sidebar\">; run --sync to clean it up"
            )

    return failures


def _first_diff_line(expected: str, actual: str) -> str:
    exp_lines = expected.splitlines()
    act_lines = actual.splitlines()
    for idx, (exp, act) in enumerate(zip(exp_lines, act_lines), start=1):
        if exp != act:
            return f"first diff at nav line {idx}: expected {exp[:90]!r}, got {act[:90]!r}"
    if len(exp_lines) != len(act_lines):
        return f"line count mismatch: expected {len(exp_lines)}, got {len(act_lines)}"
    return "markup differs"


# ---------------------------------------------------------------------------
# Self-test
# ---------------------------------------------------------------------------


def self_test() -> list[str]:
    failures: list[str] = []
    real_templates = ROOT / TEMPLATES_DIR_REL
    with tempfile.TemporaryDirectory(prefix="fixture-sidebar-sync-") as td:
        tmp = Path(td)
        tmp_templates = tmp / TEMPLATES_DIR_REL
        tmp_fixtures = tmp / FIXTURES_DIR_REL
        tmp_templates.mkdir(parents=True)
        tmp_fixtures.mkdir(parents=True)

        sidebar_text = (real_templates / "sidebar.html").read_text(encoding="utf-8")
        rail_text = (real_templates / "sandbox-rail.html").read_text(encoding="utf-8")
        (tmp_templates / "sidebar.html").write_text(sidebar_text, encoding="utf-8")
        (tmp_templates / "sandbox-rail.html").write_text(rail_text, encoding="utf-8")

        spec = _example_org_inventory(slug="example-org")
        specs = {"sample.html": spec}
        sample_path = tmp_fixtures / "sample.html"
        sample_path.write_text(
            "<!doctype html><html><body><div class=\"cw-app\">"
            "<aside class=\"cw-sidebar-slot\">stale</aside>"
            "<aside class=\"cw-mobile-drawer\">stale</aside>"
            "</div>"
            "<dialog class=\"cw-command\" data-quick-search></dialog>"
            "</body></html>\n",
            encoding="utf-8",
        )

        # 1. Stale fixture + duplicate outer quick-search must fail.
        bad_initial = verify_fixtures(tmp, specs)
        if len(bad_initial) < 3:
            failures.append(f"self-test: expected desktop, mobile, and outer quick-search failures, got {bad_initial}")

        # 2. --sync repairs the fixture and clean verification passes.
        expected_nav = render_fixture_sidebar(spec, tmp_templates)
        sync_fixture_file(sample_path, expected_nav)
        clean = verify_fixtures(tmp, specs)
        if clean:
            failures.append(f"self-test: synced fixture failed verification: {clean}")

        # 3. Updating live sidebar.html must immediately fail drift check.
        (tmp_templates / "sidebar.html").write_text(
            sidebar_text.replace(
                '<span>{{ view.i18n.t("nav.docs") }}</span>', "<span>Docs &amp; API</span>"
            ),
            encoding="utf-8",
        )
        drifted_sidebar = verify_fixtures(tmp, specs)
        if not any("drifted from live sidebar.html/sandbox-rail.html" in m for m in drifted_sidebar):
            failures.append(f"self-test: sidebar.html edit was not caught: {drifted_sidebar}")
        (tmp_templates / "sidebar.html").write_text(sidebar_text, encoding="utf-8")

        # 4. Updating live sandbox-rail.html must immediately fail drift check.
        (tmp_templates / "sandbox-rail.html").write_text(
            rail_text.replace("cw-rail-visibility", "cw-rail-privacy"),
            encoding="utf-8",
        )
        drifted_rail = verify_fixtures(tmp, specs)
        if not any("drifted from live sidebar.html/sandbox-rail.html" in m for m in drifted_rail):
            failures.append(f"self-test: sandbox-rail.html edit was not caught: {drifted_rail}")
        (tmp_templates / "sandbox-rail.html").write_text(rail_text, encoding="utf-8")

        # 5. Mobile-only drift must fail even when desktop is clean.
        synced_text = sample_path.read_text(encoding="utf-8")
        sample_path.write_text(
            MOBILE_DRAWER_RE.sub(
                '<aside class="cw-mobile-drawer"><nav class="cw-sidebar cw-console-sidebar"></nav></aside>',
                synced_text,
                count=1,
            ),
            encoding="utf-8",
        )
        drifted_mobile = verify_fixtures(tmp, specs)
        if not any("mobile drawer" in m for m in drifted_mobile):
            failures.append(f"self-test: mobile drawer drift not caught: {drifted_mobile}")
        sample_path.write_text(synced_text, encoding="utf-8")

        # 6. Unknown Askama expression in sidebar.html must fail loudly.
        (tmp_templates / "sidebar.html").write_text(
            sidebar_text.replace("{{ view.user_name }}", "{{ view.brand_new_field }}"),
            encoding="utf-8",
        )
        unknown_expr = verify_fixtures(tmp, specs)
        if not any("brand_new_field" in m for m in unknown_expr):
            failures.append(f"self-test: unknown Askama expression not caught: {unknown_expr}")
        (tmp_templates / "sidebar.html").write_text(sidebar_text, encoding="utf-8")

        # 7. Unregistered console fixture must fail.
        unregistered = tmp_fixtures / "rogue.html"
        unregistered.write_text(
            '<nav class="cw-sidebar cw-console-sidebar"></nav>\n',
            encoding="utf-8",
        )
        bad_unregistered = verify_fixtures(tmp, specs)
        if not any("rogue.html" in m and "not registered" in m for m in bad_unregistered):
            failures.append(f"self-test: unregistered console fixture not caught: {bad_unregistered}")
        unregistered.unlink()

    return failures


def check_fixture_sidebar_sync(args: argparse.Namespace) -> int:
    if args.self_test:
        failures = self_test()
        if failures:
            for item in failures:
                print(item)
            return 1
        print("fixture-sidebar-sync: OK (self-test)")
        return 0

    root = Path(getattr(args, "root", ROOT))
    if getattr(args, "sync", False):
        templates_dir = root / TEMPLATES_DIR_REL
        fixtures_dir = root / FIXTURES_DIR_REL
        changed: list[str] = []
        for name, spec in sorted(FIXTURE_SIDEBAR_SPECS.items()):
            path = fixtures_dir / name
            expected_nav = render_fixture_sidebar(spec, templates_dir)
            if sync_fixture_file(path, expected_nav):
                changed.append(name)
        print(
            f"fixture-sidebar-sync: synced {len(changed)} of {len(FIXTURE_SIDEBAR_SPECS)} console fixtures"
            + (f" ({', '.join(changed)})" if changed else "")
        )

    failures = verify_fixtures(root)
    if failures:
        for item in failures:
            print(item)
        return 1
    print(f"fixture-sidebar-sync: OK ({len(FIXTURE_SIDEBAR_SPECS)} console fixtures match live sidebar)")
    return 0
