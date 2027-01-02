#!/usr/bin/env python3
"""The Codewire chart renders what the Kustomize trees render (#2908).

The chart takes over the Kustomize trees one component at a time. For each
environment this renders both, keeps the objects the chart has taken over so
far (MIGRATED), and requires each to be the same object in both renders: the
same kind, name and namespace, and equal once parsed, so only formatting and
key order may differ. A generated ConfigMap's hashed name must match too. The
chart may render nothing else, and each migrated object must appear exactly
once in each render. The only exceptions are listed in ALLOWED, each with its
reason.

The environments are the two Kind overlays, and Production's source tree
(its directories composed, as Production's overlay builds on them) with the
values in fixtures/helm-chart-values-source.yaml. Dev and Production
themselves are checked in codewire/deploy, where their overlays live.

Needs `helm` and `kustomize` on PATH, at the versions CI pins.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Callable, Iterator

import yaml

ROOT = Path(__file__).resolve().parents[3]
CHART = ROOT / "deployments/helm/codewire"
K8S = ROOT / "deployments/k8s"
SOURCE_VALUES = ROOT / "scripts/ci/tests/fixtures/helm-chart-values-source.yaml"

# ConfigMaps Kustomize generates, whose names end in a hash of their data.
GENERATED = {"codewire-config", "codewire-dashboard-public-config"}
GENERATED_SUFFIX = re.compile(r"-[a-z0-9]{10}$")

# The Rust services, alike in every environment.
_SERVICES = {
    ("Deployment", "codewire-coordinator"),
    ("ServiceAccount", "codewire-coordinator"),
    ("Service", "codewire-coordinator"),
    ("Deployment", "codewire-idp"),
    ("Service", "codewire-idp"),
    ("NetworkPolicy", "codewire-idp"),
    ("Deployment", "codewire-billing"),
    ("Service", "codewire-billing"),
    ("NetworkPolicy", "codewire-billing"),
    ("Deployment", "codewire-credential-service"),
    ("ServiceAccount", "codewire-credential-service"),
    ("Service", "codewire-credential-service"),
    ("ClusterRole", "codewire-credential-service-tokenreview"),
    ("ClusterRoleBinding", "codewire-credential-service-tokenreview"),
    ("Role", "codewire-credential-service-tokenrequest"),
    ("RoleBinding", "codewire-credential-service-tokenrequest"),
    ("Role", "codewire-credential-service-runtime"),
    ("RoleBinding", "codewire-credential-service-runtime"),
    ("Certificate", "codewire-credential-broker"),
    ("NetworkPolicy", "codewire-credential-service"),
    ("PodDisruptionBudget", "codewire-credential-service"),
    # Orchestration, with its RBAC, admission policies and ConfigMaps.
    ("ClusterRole", "codewire-orchestration"),
    ("ClusterRoleBinding", "codewire-orchestration"),
    ("ConfigMap", "codewire-hosted-egress"),
    ("ConfigMap", "codewire-image-registries"),
    ("ConfigMap", "codewire-standard-runtime"),
    ("Deployment", "codewire-orchestration"),
    ("NetworkPolicy", "codewire-orchestration-workspace-binding"),
    ("NetworkPolicy", "cw-confidential-claimed"),
    ("NetworkPolicy", "cw-direct-warm-claimed"),
    ("NetworkPolicy", "cw-direct-warm-claimed-gvisor"),
    ("NetworkPolicy", "cw-direct-warm-pool"),
    ("NetworkPolicy", "cw-image-cache"),
    ("NetworkPolicy", "cw-live-migration"),
    ("NetworkPolicy", "cw-oci-image-cache-build"),
    ("NetworkPolicy", "cw-snapshot-clearing"),
    ("PodDisruptionBudget", "cw-sandbox-workspaces"),
    ("PriorityClass", "codewire-sandbox"),
    ("Role", "codewire-orchestration-image-cache"),
    ("Role", "codewire-orchestration-internal-roots"),
    ("Role", "codewire-orchestration-release-revision"),
    ("Role", "codewire-orchestration-sandboxes"),
    ("Role", "codewire-orchestration-tokenrequest"),
    ("RoleBinding", "codewire-orchestration-image-cache"),
    ("RoleBinding", "codewire-orchestration-internal-roots"),
    ("RoleBinding", "codewire-orchestration-release-revision"),
    ("RoleBinding", "codewire-orchestration-sandboxes"),
    ("RoleBinding", "codewire-orchestration-tokenrequest"),
    ("Service", "codewire-orchestration"),
    ("Service", "codewire-orchestration-grpc"),
    ("Service", "codewire-orchestration-workspace-binding"),
    ("ServiceAccount", "codewire-node-maintenance"),
    ("ServiceAccount", "codewire-orchestration"),
    ("ServiceAccount", "cw-image-cache"),
    ("ValidatingAdmissionPolicy", "codewire-orchestration-image-cache"),
    ("ValidatingAdmissionPolicy", "codewire-orchestration-direct-warm-pool"),
    ("ValidatingAdmissionPolicy", "codewire-orchestration-direct-warm-pool-pvc"),
    ("ValidatingAdmissionPolicy", "codewire-orchestration-warm-pool"),
    ("ValidatingAdmissionPolicy", "codewire-orchestration-warm-pool-member"),
    ("ValidatingAdmissionPolicy", "codewire-orchestration-warm-pool-template"),
    ("ValidatingAdmissionPolicy", "codewire-sandbox-broker-mode"),
    ("ValidatingAdmissionPolicy", "codewire-orchestration-network-policy"),
    ("ValidatingAdmissionPolicy", "codewire-orchestration-sandbox-claim"),
    ("ValidatingAdmissionPolicyBinding", "codewire-orchestration-image-cache"),
    ("ValidatingAdmissionPolicyBinding", "codewire-orchestration-direct-warm-pool"),
    ("ValidatingAdmissionPolicyBinding", "codewire-orchestration-direct-warm-pool-pvc"),
    ("ValidatingAdmissionPolicyBinding", "codewire-orchestration-warm-pool"),
    ("ValidatingAdmissionPolicyBinding", "codewire-orchestration-warm-pool-member"),
    ("ValidatingAdmissionPolicyBinding", "codewire-orchestration-warm-pool-template"),
    ("ValidatingAdmissionPolicyBinding", "codewire-sandbox-broker-mode"),
    ("ValidatingAdmissionPolicyBinding", "codewire-orchestration-network-policy"),
    ("ValidatingAdmissionPolicyBinding", "codewire-orchestration-sandbox-claim"),
}
# DERP, in every environment.
_DERP = {
    ("Deployment", "codewire-derp"),
    ("ServiceAccount", "codewire-derp"),
    ("Service", "codewire-derp"),
    ("Service", "codewire-derp-mesh"),
    ("PodDisruptionBudget", "codewire-derp"),
}
# The UDP relay, which Kind does not run.
_UDP_RELAY = {
    ("Deployment", "codewire-udp-relay"),
    ("Service", "codewire-udp-relay"),
    ("Certificate", "codewire-udp-relay-allocator"),
    ("NetworkPolicy", "codewire-udp-relay"),
}
# Kind's own hostless Ingresses. The source tree renders none: Dev's and
# Production's public routes live in infra (#6250).
_LOCAL_INGRESSES = {
    ("Ingress", name)
    for name in (
        "codewire-local", "codewire-coordinator-connect-local", "codewire-mesh-coordinator-grpc-local",
        "codewire-environment-session-grpc-local", "codewire-idp-local", "codewire-billing-local",
        "codewire-connect-local",
    )
}
# Orchestration's cert-manager Certificates, which Kind does not render.
_CERTIFICATES = {
    ("Certificate", "codewire-orchestration-internal"),
    ("Certificate", "codewire-orchestration-udp-relay-allocator-client"),
}
_KIND = {
    ("Namespace", "default"),
    ("ConfigMap", "codewire-config"),
    ("ConfigMap", "codewire-dashboard-public-config"),
    ("Deployment", "codewire-dashboard"),
    ("Service", "dashboard"),
    ("RuntimeClass", "runc"),
} | _SERVICES | _DERP | _LOCAL_INGRESSES
# What the chart renders so far, by kind and name, per environment.
MIGRATED: dict[str, set[tuple[str, str]]] = {
    "source": {
        ("Namespace", "prod"),
        ("ConfigMap", "codewire-config"),
        ("ConfigMap", "codewire-dashboard-public-config"),
        ("Deployment", "codewire-dashboard"),
        ("Service", "codewire-dashboard"),
        ("NetworkPolicy", "codewire-dashboard"),
        ("RuntimeClass", "runc"),
    }
    | _SERVICES
    | _CERTIFICATES
    | _DERP
    | _UDP_RELAY,
    "local-kind": _KIND,
    "local-kind-static": _KIND,
}

# Differences the chart makes on purpose, each with its reason: by environment
# (None for every one), kind, name (None for any) and the path the comparison
# reports, which covers the paths below it. Nothing else may differ.
ALLOWED: dict[tuple[str | None, str, str | None, str], str] = {
    (None, "Namespace", None, "metadata.annotations.helm.sh/resource-policy"): (
        "a Helm uninstall or upgrade keeps the namespace and everything in it, "
        "as the clusters' deletion guard requires (#3542); Kustomize has no "
        "uninstall, and nothing but Helm reads the annotation"
    ),
    (None, "CustomResourceDefinition", None, "metadata.annotations.helm.sh/resource-policy"): (
        "a Helm uninstall or upgrade never deletes a CRD, which would delete "
        "every object of its kind; the clusters' deletion guard requires it "
        "(#3542), and nothing but Helm reads the annotation"
    ),
    **{
        (environment, "NetworkPolicy", "codewire-credential-service", "spec.ingress[0].from[1].podSelector.matchLabels"): (
            "Kind's overlay retargets this policy's edge but not its dashboard "
            "peer, which keeps production's labels that Kind's dashboard does "
            "not carry; the chart names the dashboard each environment runs"
        )
        for environment in ("local-kind", "local-kind-static")
    },
}


def allowed(environment: str | None, kind: str, name: str, path: str) -> bool:
    return any(
        (scope in (None, environment))
        and kind == allowed_kind
        and (allowed_name in (None, name))
        and (path == prefix or path.startswith(prefix + "."))
        for scope, allowed_kind, allowed_name, prefix in ALLOWED
    )


# Deployments whose environment may list the same variables in another order,
# per environment, with the reason. Their variables are compared by name, and
# only while order_cannot_matter holds on both sides.
ENV_ORDER_ALLOWED: dict[str, dict[str, str]] = {
    environment: {
        "codewire-credential-service": (
            "Kind's strategic-merge patch of CREDENTIAL_PUBLIC_ORIGIN moves it "
            "to the front of the list; the chart keeps the source's order"
        ),
        "codewire-derp": (
            "Kind's strategic-merge patch of DERP_MESH_HOSTNAME, TLS_PORT and "
            "TLS_HOSTS moves them to the front of the list; the chart keeps "
            "the source's order"
        ),
    }
    for environment in ("local-kind", "local-kind-static")
}

# Each environment: its namespace, the Kustomize directories it composes, and
# the chart's values files for it, in order.
ENVIRONMENTS: dict[str, tuple[str, list[Path], list[Path]]] = {
    "source": (
        "prod",
        [
            K8S / name
            for name in (
                "base", "dashboard", "coordinator", "idp", "billing", "credential-service", "orchestration",
                "derp", "udp-relay",
            )
        ],
        [SOURCE_VALUES],
    ),
    "local-kind": (
        "default",
        [K8S / "overlays/local-kind"],
        [CHART / "values-local-kind.yaml"],
    ),
    "local-kind-static": (
        "default",
        [K8S / "overlays/local-kind-static"],
        [CHART / "values-local-kind.yaml", CHART / "values-local-kind-static.yaml"],
    ),
}


def run(command: list[str]) -> str:
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(f"{' '.join(command)} failed:\n{result.stderr}")
    return result.stdout


def kustomize(directories: list[Path]) -> str:
    if len(directories) == 1:
        return run(["kustomize", "build", str(directories[0])])
    # Compose them as an overlay would. Kustomize refuses absolute resource
    # paths, so they are given relative to the scratch directory.
    with tempfile.TemporaryDirectory() as scratch:
        resources = "".join(
            f"  - {os.path.relpath(directory, scratch)}\n" for directory in directories
        )
        Path(scratch, "kustomization.yaml").write_text(f"resources:\n{resources}")
        return run(["kustomize", "build", scratch])


def helm(namespace: str, values: list[Path], extra: tuple[str, ...] = ()) -> str:
    command = ["helm", "template", "codewire", str(CHART), "--namespace", namespace]
    for path in values:
        command += ["-f", str(path)]
    return run([*command, *extra])


def probe(template: str) -> str:
    """Render one template against the chart's helpers alone, so a helper's
    own refusal is tested without the rest of the chart refusing first."""
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        (root / "templates").mkdir()
        (root / "Chart.yaml").write_text("apiVersion: v2\nname: probe\nversion: 0.1.0\n")
        shutil.copy(CHART / "templates/_helpers.tpl", root / "templates/_helpers.tpl")
        # Helm parses what a template renders as an object, so the output is
        # a ConfigMap's value.
        (root / "templates/probe.yaml").write_text(
            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: probe\ndata:\n"
            "  out: |\n    {{- " + template.removeprefix("{{ ").removesuffix(" }}") + " | nindent 4 }}\n"
        )
        return objects(run(["helm", "template", "probe", scratch]))[0]["data"]["out"]


def objects(rendered: str) -> list[dict[str, Any]]:
    return [document for document in yaml.safe_load_all(rendered) if document]


def key(document: dict[str, Any]) -> tuple[str, str]:
    name = document["metadata"]["name"]
    base = GENERATED_SUFFIX.sub("", name)
    if document["kind"] == "ConfigMap" and base in GENERATED:
        return ("ConfigMap", base)
    return (document["kind"], name)


def differences(
    left: Any, right: Any, path: str = "", reference: str = "Kustomize"
) -> Iterator[tuple[str, str]]:
    """Each path where the chart's object (left) and the reference's differ,
    with what differs there."""
    if isinstance(left, dict) and isinstance(right, dict):
        for name in sorted(set(left) | set(right), key=str):
            child = f"{path}.{name}" if path else str(name)
            if name not in right:
                yield child, "only the chart has it"
            elif name not in left:
                yield child, f"only {reference} has it"
            else:
                yield from differences(left[name], right[name], child, reference)
    elif isinstance(left, list) and isinstance(right, list) and len(left) == len(right):
        for index, (a, b) in enumerate(zip(left, right)):
            yield from differences(a, b, f"{path}[{index}]", reference)
    elif left != right:
        yield path, f"chart {left!r}, {reference} {right!r}"


def order_cannot_matter(deployment: dict[str, Any]) -> bool:
    """Whether every container's variables mean the same in any order.
    Kubernetes expands $(NAME) only from a variable listed earlier, so the
    order is free when no name is listed twice and every reference names a
    variable listed before it (or one never listed, which stays as written)."""
    for container in deployment["spec"]["template"]["spec"]["containers"]:
        env = container.get("env", [])
        names = [variable["name"] for variable in env]
        if len(set(names)) != len(names):
            return False
        for index, variable in enumerate(env):
            for name in re.findall(r"\$\(([^)]*)\)", str(variable.get("value", ""))):
                if name in names and name not in names[:index]:
                    return False
    return True


def sort_env(deployment: dict[str, Any]) -> None:
    for container in deployment["spec"]["template"]["spec"]["containers"]:
        container.get("env", []).sort(key=lambda variable: variable["name"])


def compare(
    migrated: set[tuple[str, str]],
    chart: list[dict[str, Any]],
    kustomized: list[dict[str, Any]],
    environment: str | None = None,
    reference: str = "Kustomize",
) -> list[str]:
    """Every way the two renders differ on the migrated objects in an
    environment; empty if none."""
    problems = []
    env_order = ENV_ORDER_ALLOWED.get(environment or "", {})
    by_key: dict[str, dict[tuple[str, str], list[dict[str, Any]]]] = {
        "chart": {},
        reference: {},
    }
    for side, documents in (("chart", chart), (reference, kustomized)):
        for document in documents:
            by_key[side].setdefault(key(document), []).append(document)
    for extra in sorted(set(by_key["chart"]) - migrated):
        problems.append(f"{extra}: the chart renders it, but it is not migrated")
    for wanted in sorted(migrated):
        found = {side: by_key[side].get(wanted, []) for side in by_key}
        for side, documents in found.items():
            if len(documents) != 1:
                problems.append(f"{wanted}: {side} renders it {len(documents)} times")
        if all(len(documents) == 1 for documents in found.values()):
            # Compared by name only where the order cannot matter on either
            # side; otherwise the order is compared as it is.
            if (
                wanted[0] == "Deployment"
                and wanted[1] in env_order
                and all(order_cannot_matter(found[side][0]) for side in found)
            ):
                for side in found:
                    sort_env(found[side][0])
            for path, what in differences(found["chart"][0], found[reference][0], reference=reference):
                if not allowed(environment, wanted[0], wanted[1], path):
                    problems.append(f"{wanted}: {path}: {what}")
    return problems


# Mesh's environments: the values file Dev's or Production's Mesh release
# renders apps/cli/charts/codewire-mesh with. The chart renders Mesh with the
# same values under mesh.values, and must render every object that chart does,
# without its helm test hook.
MESH_CHART = ROOT / "apps/cli/charts/codewire-mesh"
MESH_ENVIRONMENTS = {
    "mesh-dev": K8S / "mesh-dev/values.yaml",
    "mesh-production": K8S / "mesh-production/values.yaml",
}


def check_mesh(environment: str) -> list[str]:
    values = MESH_ENVIRONMENTS[environment]
    reference = objects(run(["helm", "template", "codewire-mesh", str(MESH_CHART), "--no-hooks", "-f", str(values)]))
    if not reference:
        return [f"{environment}: the Mesh chart renders nothing, so nothing was compared"]
    with tempfile.TemporaryDirectory() as scratch:
        mesh = Path(scratch, "mesh.yaml")
        mesh.write_text(yaml.safe_dump({"mesh": {"enabled": True, "values": yaml.safe_load(values.read_text())}}))
        chart = objects(helm("prod", [SOURCE_VALUES, mesh], ("--show-only", "templates/mesh.yaml")))
    return compare({key(document) for document in reference}, chart, reference, environment, "the Mesh chart")


SANDBOX_FILES = CHART / "files/agent-sandbox"
SMOKE = K8S / "runtime-profiles/confidential-smoke"


def variant(directory: Path, kustomization: str) -> str:
    """Kustomize's render of a directory with another of its kustomization
    files in place of kustomization.yaml, as a reviewed PR swaps them."""
    with tempfile.TemporaryDirectory() as scratch:
        copy = Path(scratch, directory.name)
        shutil.copytree(directory, copy)
        shutil.copy(directory / kustomization, copy / "kustomization.yaml")
        return run(["kustomize", "build", str(copy)])


# Components Kustomize applies from trees of their own, each compared in an
# environment of its own: the tree's render, the chart's values and settings,
# and the one template that renders the component. Every object the tree
# renders must be the chart's.
COMPONENTS: dict[str, tuple[Callable[[], str], list[Path], tuple[str, ...], str]] = {
    "agent-sandbox": (
        lambda: kustomize([K8S / "agent-sandbox/base"]), [SOURCE_VALUES], (), "agent-sandbox.yaml",
    ),
    "agent-sandbox-kind": (
        lambda: kustomize([K8S / "agent-sandbox/overlays/local-kind"]),
        [CHART / "values-local-kind.yaml"], (), "agent-sandbox.yaml",
    ),
    "runtime-profiles": (
        lambda: kustomize([K8S / "runtime-profiles/base"]), [SOURCE_VALUES], (), "runtime-profiles.yaml",
    ),
    "confidential-smoke-baseline": (
        lambda: variant(SMOKE, "kustomization.baseline.yaml"), [SOURCE_VALUES],
        ("--set", "confidentialSmoke.enabled=true", "--set", "confidentialSmoke.phase=inactive"),
        "confidential-smoke.yaml",
    ),
    "confidential-smoke-snp": (
        lambda: variant(SMOKE, "kustomization.confidential-snp.yaml"), [SOURCE_VALUES],
        ("--set", "confidentialSmoke.enabled=true", "--set", "confidentialSmoke.phase=confidential-snp"),
        "confidential-smoke.yaml",
    ),
}
# The main environments leave out the components Kustomize applies separately.
SEPARATE = ("--set", "agentSandbox.enabled=false", "--set", "runtimeProfiles.enabled=false")


def check_component(environment: str) -> list[str]:
    render, values, settings, template = COMPONENTS[environment]
    reference = objects(render())
    if not reference:
        return [f"{environment}: Kustomize renders nothing, so nothing was compared"]
    chart = objects(helm("default", values, settings + ("--show-only", f"templates/{template}")))
    return compare({key(document) for document in reference}, chart, reference, environment)


def check(environment: str, extra: tuple[str, ...] = ()) -> list[str]:
    namespace, directories, values = ENVIRONMENTS[environment]
    return compare(
        MIGRATED[environment],
        objects(helm(namespace, values, SEPARATE + extra)),
        objects(kustomize(directories)),
        environment,
    )


class ChartEquivalence(unittest.TestCase):
    def test_each_environment_renders_as_kustomize_does(self) -> None:
        for environment in ENVIRONMENTS:
            with self.subTest(environment=environment):
                self.assertEqual(check(environment), [])

    def test_each_component_renders_as_its_own_tree_does(self) -> None:
        for environment in COMPONENTS:
            with self.subTest(environment=environment):
                self.assertEqual(check_component(environment), [])

    def test_the_vendored_agent_sandbox_files_are_the_pinned_ones(self) -> None:
        # Until slice 8 removes deployments/k8s/agent-sandbox, whose files
        # scripts/ci/tests/test-agent-sandbox-pin.sh pins, the chart's copy must
        # be byte-identical to them.
        source = K8S / "agent-sandbox/base"
        vendored = sorted(p.relative_to(source) for p in source.rglob("*.yaml") if p.name != "kustomization.yaml")
        self.assertEqual(sorted(p.relative_to(SANDBOX_FILES) for p in SANDBOX_FILES.rglob("*")
                                if p.is_file()), vendored)
        for path in vendored:
            with self.subTest(path=str(path)):
                self.assertEqual((SANDBOX_FILES / path).read_bytes(), (source / path).read_bytes())

    def test_every_object_a_release_must_never_delete_is_kept(self) -> None:
        # A Helm uninstall or upgrade deletes what it stops rendering; the
        # clusters' deletion guard refuses that for these kinds (#3542).
        guarded = {"Namespace", "PersistentVolumeClaim", "CustomResourceDefinition"}
        renders = {
            name: objects(helm(namespace, values))
            for name, (namespace, _, values) in ENVIRONMENTS.items()
        }
        for name, documents in renders.items():
            for document in documents:
                if document["kind"] in guarded:
                    with self.subTest(environment=name, object=(document["kind"], document["metadata"]["name"])):
                        self.assertEqual(
                            (document["metadata"].get("annotations") or {}).get("helm.sh/resource-policy"), "keep"
                        )

    def test_mesh_renders_as_its_own_chart_does(self) -> None:
        for environment in MESH_ENVIRONMENTS:
            with self.subTest(environment=environment):
                self.assertEqual(check_mesh(environment), [])

    def test_mesh_templates_and_defaults_are_the_mesh_charts_own(self) -> None:
        # Renders under Dev's and Production's values cannot see a branch
        # neither takes, or a default both override, so the folded text and
        # defaults must be the Mesh chart's own until it is deleted (slice 8).
        folded = (CHART / "templates/_mesh.tpl").read_text()
        driver = (CHART / "templates/mesh.yaml").read_text()
        self.assertIn((MESH_CHART / "templates/_helpers.tpl").read_text().rstrip() + "\n", folded)
        templates = sorted((MESH_CHART / "templates").glob("*.yaml"))
        self.assertTrue(templates)
        for template in templates:
            with self.subTest(template=template.name):
                body = template.read_text().rstrip()
                self.assertIn(f'{{{{- define "codewire.mesh.{template.stem}" -}}}}\n{body}\n{{{{- end }}}}', folded)
                self.assertIn(f'"{template.stem}"', driver)
        self.assertEqual(
            set(re.findall(r'define "codewire\.mesh\.([^"]+)"', folded)),
            {template.stem for template in templates},
        )
        chart = yaml.safe_load((MESH_CHART / "Chart.yaml").read_text())
        for field in ("Name", "Version", "AppVersion"):
            self.assertIn(f'"{field}" "{chart[field[0].lower() + field[1:]]}"', driver)
        self.assertEqual(
            yaml.safe_load((CHART / "values.yaml").read_text())["mesh"]["values"],
            yaml.safe_load((MESH_CHART / "values.yaml").read_text()),
        )

    def test_a_changed_field_is_reported_by_its_path(self) -> None:
        problems = check("local-kind", ("--set", "dashboard.replicas=3"))
        self.assertEqual(
            problems,
            ["('Deployment', 'codewire-dashboard'): spec.replicas: chart 3, Kustomize 1"],
        )

    def test_changed_configuration_renames_its_configmap(self) -> None:
        problems = check("source", ("--set-string", "config.PORT=9090"))
        self.assertIn(
            "('ConfigMap', 'codewire-config'): data.PORT: chart '9090', Kustomize '8080'",
            problems,
        )
        self.assertTrue(
            any(p.startswith("('ConfigMap', 'codewire-config'): metadata.name:") for p in problems),
            problems,
        )

    def test_an_object_only_one_side_renders_is_reported(self) -> None:
        chart = objects(helm("prod", [SOURCE_VALUES], SEPARATE + ("--set", "dashboard.networkPolicy.enabled=false")))
        problems = compare(MIGRATED["source"], chart, objects(kustomize(ENVIRONMENTS["source"][1])), "source")
        self.assertEqual(problems, ["('NetworkPolicy', 'codewire-dashboard'): chart renders it 0 times"])

    def test_an_unmigrated_object_the_chart_renders_is_reported(self) -> None:
        migrated = MIGRATED["local-kind"] - {("Service", "dashboard")}
        _, directories, values = ENVIRONMENTS["local-kind"]
        problems = compare(migrated, objects(helm("default", values, SEPARATE)), objects(kustomize(directories)), "local-kind")
        self.assertEqual(problems, ["('Service', 'dashboard'): the chart renders it, but it is not migrated"])

    def test_an_allowed_difference_covers_its_own_path_only(self) -> None:
        namespace, directories, values = ENVIRONMENTS["local-kind"]
        chart = objects(helm(namespace, values, SEPARATE))
        kustomized = objects(kustomize(directories))
        for document in chart:
            if document["kind"] == "Namespace":
                self.assertEqual(document["metadata"]["annotations"]["helm.sh/resource-policy"], "keep")
                document["metadata"]["annotations"]["example.test/extra"] = "x"
        self.assertEqual(
            compare(MIGRATED["local-kind"], chart, kustomized, "local-kind"),
            ["('Namespace', 'default'): metadata.annotations.example.test/extra: only the chart has it"],
        )

    def test_a_peer_in_no_named_namespace_is_refused(self) -> None:
        # Without a namespace, a peer selects the policy's own namespace, not
        # the sandbox namespace the workspace-binding policy means.
        peer = '{{ include "codewire.podPeer" (dict "labels" (dict "a" "b") "namespace" %s "from" "probe.namespace") }}'
        self.assertIn("kubernetes.io/metadata.name: sandboxes", probe(peer % '"sandboxes"'))
        for empty in ('""', "nil"):
            with self.subTest(namespace=empty):
                with self.assertRaisesRegex(RuntimeError, "probe.namespace is empty: the peer must name its namespace"):
                    probe(peer % empty)

    def test_a_runtime_class_that_is_not_a_name_never_reaches_cel(self) -> None:
        names = '{{ include "codewire.runtimeClassesCel" (dict "names" (list %s) "from" "probe.names") }}'
        self.assertEqual(probe(names % '"commodity" "runc" ""').strip(), "['commodity', 'runc', '']")
        for bad in ("\"x', 'y\"", '"Runc"', '"a b"', '"a\\\\b"', '"-a"', '"a.-b"'):
            with self.subTest(name=bad):
                with self.assertRaisesRegex(RuntimeError, "probe.names: .* is not a RuntimeClass name"):
                    probe(names % bad)

    def test_the_local_edge_needs_its_hosts_and_secret(self) -> None:
        for name in ("previewHost", "tlsHost", "tlsSecret"):
            with self.subTest(name=name):
                with self.assertRaisesRegex(RuntimeError, f"ingress.local.{name} is required"):
                    helm("default", [CHART / "values-local-kind.yaml"], ("--set", f"ingress.local.{name}="))

    def test_the_smoke_phase_is_one_it_knows(self) -> None:
        with self.assertRaisesRegex(RuntimeError, 'confidentialSmoke.phase is "snp": it is inactive or confidential-snp'):
            helm("prod", [SOURCE_VALUES], ("--set", "confidentialSmoke.enabled=true", "--set", "confidentialSmoke.phase=snp"))

    def test_a_non_string_hosted_egress_value_is_refused(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "codewire-hosted-egress: CODEWIRE_HOSTED_EGRESS_ENABLED must be a string"):
            helm("prod", [SOURCE_VALUES], ("--set", "hostedEgress.CODEWIRE_HOSTED_EGRESS_ENABLED=false"))

    def test_every_policy_peer_goes_through_a_guarded_helper(self) -> None:
        # A peer written into a template would skip the refusal tests above.
        # Only a policy's own podSelector, directly under spec, is written
        # there; every peer comes from codewire.podPeer or codewire.edgePeers.
        selector = re.compile(r"\s*-?\s*(podSelector|namespaceSelector|ipBlock):")
        # The Mesh chart's templates are kept in _mesh.tpl; _helpers.tpl holds the
        # guarded helpers themselves.
        for template in sorted([*(CHART / "templates").glob("*.yaml"), CHART / "templates/_mesh.tpl"]):
            for number, line in enumerate(template.read_text().splitlines(), 1):
                if selector.match(line) and line.rstrip() != "  podSelector:":
                    self.fail(f"{template.name}:{number} writes a policy peer: use codewire.podPeer or codewire.edgePeers")

    def test_env_order_is_allowed_only_where_order_cannot_matter(self) -> None:
        def deployment(*env: dict[str, str]) -> dict[str, Any]:
            return {
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {"name": "codewire-credential-service"},
                "spec": {"template": {"spec": {"containers": [{"name": "c", "env": list(env)}]}}},
            }

        key = {("Deployment", "codewire-credential-service")}
        a, b = {"name": "A", "value": "1"}, {"name": "B", "value": "2"}
        self.assertEqual(compare(key, [deployment(a, b)], [deployment(b, a)], "local-kind"), [])
        # Outside the environments that allow it, order counts.
        self.assertNotEqual(compare(key, [deployment(a, b)], [deployment(b, a)], "source"), [])
        # A $(...) reference or a twice-listed name falls back to the order.
        ref = {"name": "B", "value": "$(A)/x"}
        self.assertEqual(
            compare(key, [deployment(a, ref)], [deployment(ref, a)], "local-kind"),
            [
                "('Deployment', 'codewire-credential-service'): spec.template.spec.containers[0].env[0].name: chart 'A', Kustomize 'B'",
                "('Deployment', 'codewire-credential-service'): spec.template.spec.containers[0].env[0].value: chart '1', Kustomize '$(A)/x'",
                "('Deployment', 'codewire-credential-service'): spec.template.spec.containers[0].env[1].name: chart 'B', Kustomize 'A'",
                "('Deployment', 'codewire-credential-service'): spec.template.spec.containers[0].env[1].value: chart '$(A)/x', Kustomize '1'",
            ],
        )
        # A reference to a variable listed before it in both orders expands
        # alike, so it still compares by name.
        c = {"name": "C", "value": "3"}
        self.assertEqual(compare(key, [deployment(a, ref, c)], [deployment(c, a, ref)], "local-kind"), [])
        twice = {"name": "A", "value": "3"}
        self.assertNotEqual(compare(key, [deployment(a, b, twice)], [deployment(b, twice, a)], "local-kind"), [])

    def test_a_non_string_configuration_value_is_refused(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "codewire-config: PORT must be a string"):
            helm("prod", [SOURCE_VALUES], ("--set", "config.PORT=8080"))

    def test_the_edge_must_be_named(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "edge.peers must name the public edge"):
            helm("prod", [SOURCE_VALUES], ("--set", "edge.peers=null"))

    def test_an_edge_entry_that_selects_every_peer_is_refused(self) -> None:
        for entry in ({}, {"podSelector": {}}, {"namespaceSelector": {"matchLabels": {}}}):
            with self.subTest(entry=entry), tempfile.TemporaryDirectory() as scratch:
                values = Path(scratch, "values.yaml")
                values.write_text(yaml.safe_dump({"edge": {"peers": [entry]}}))
                with self.assertRaisesRegex(RuntimeError, "selects every peer; name the public edge"):
                    helm("prod", [SOURCE_VALUES, values])

    def test_a_pod_peer_that_selects_every_pod_is_refused(self) -> None:
        # Each policy peer the chart builds from labels, by its value's path
        # and default keys. Helm merges a values file's {} into the defaults,
        # so a selector is emptied by null, or by nulling each default key.
        peers = {"dashboard.selectorLabels": ("app.kubernetes.io/component", "app.kubernetes.io/name")}
        for path, keys in peers.items():
            for labels in (None, dict.fromkeys(keys)):
                with self.subTest(path=path, labels=labels), tempfile.TemporaryDirectory() as scratch:
                    values: dict[str, Any] = {}
                    *parents, leaf = path.split(".")
                    node = values
                    for parent in parents:
                        node = node.setdefault(parent, {})
                    node[leaf] = labels
                    Path(scratch, "values.yaml").write_text(yaml.safe_dump(values))
                    with self.assertRaisesRegex(RuntimeError, f"{re.escape(path)} is empty: a peer selecting no labels admits every Pod"):
                        helm("prod", [SOURCE_VALUES, Path(scratch, "values.yaml")])

    def test_orchestration_local_keyring_toggle_mounts_secret_and_fails_closed(self) -> None:
        docs = objects(helm(
            "codewire",
            [SOURCE_VALUES],
            SEPARATE + (
                "--set", "orchestration.localKeyring.enabled=true",
                "--set", "orchestration.localKeyring.secretName=codewire-tenant-keks",
            ),
        ))
        orch = next(d for d in docs if d["kind"] == "Deployment" and d["metadata"]["name"] == "codewire-orchestration")
        container = orch["spec"]["template"]["spec"]["containers"][0]
        env_map = {e["name"]: e.get("value") for e in container["env"]}
        self.assertEqual(env_map.get("CODEWIRE_SECRET_KEK_PROVIDER"), "local-keyring")
        self.assertEqual(env_map.get("CODEWIRE_SECRET_KEK_DIR"), "/var/run/secrets/codewire/tenant-keks")
        self.assertEqual(env_map.get("CODEWIRE_SECRET_KEK_ACTIVE_ID"), "v1")
        self.assertTrue(any(m["name"] == "tenant-keks" and m["readOnly"] for m in container["volumeMounts"]))
        self.assertTrue(any(
            v["name"] == "tenant-keks" and v["secret"]["secretName"] == "codewire-tenant-keks"
            for v in orch["spec"]["template"]["spec"]["volumes"]
        ))
        with self.assertRaisesRegex(RuntimeError, "orchestration.localKeyring.secretName is required"):
            helm("codewire", [SOURCE_VALUES], SEPARATE + (
                "--set", "orchestration.localKeyring.enabled=true",
                "--set", "orchestration.localKeyring.secretName=",
            ))

    def test_temporal_and_bootstrap_jobs_render_and_fail_closed(self) -> None:
        docs = objects(helm(
            "codewire",
            [SOURCE_VALUES],
            SEPARATE + (
                "--set", "temporal.enabled=true",
                "--set", "temporal.postgres.host=rds.internal.test",
                "--set", "images.temporal.repository=mirror.example.test/temporalio/auto-setup",
                "--set", "images.temporal.digest=",
                "--set", "images.temporal.tag=1.29.0",
                "--set", "databaseInit.enabled=true",
                "--set", "databaseInit.host=rds.internal.test",
                "--set", "images.databaseInit.repository=mirror.example.test/library/postgres",
                "--set", "images.databaseInit.digest=",
                "--set", "images.databaseInit.tag=17-alpine",
                "--set", "adminBootstrap.enabled=true",
                "--set", "adminBootstrap.email=admin@example.test",
                "--set", "adminBootstrap.passwordSecretName=codewire-admin-init",
                "--set", "orchestration.internalIssuer.create=true",
            ),
        ))
        kinds_names = {(d["kind"], d["metadata"]["name"]) for d in docs}
        self.assertIn(("Deployment", "codewire-temporal"), kinds_names)
        self.assertIn(("Service", "temporal-frontend"), kinds_names)
        self.assertIn(("NetworkPolicy", "codewire-temporal"), kinds_names)
        self.assertIn(("Job", "codewire-database-init"), kinds_names)
        self.assertIn(("Job", "codewire-admin-bootstrap"), kinds_names)
        self.assertIn(("Issuer", "codewire-orchestration-internal"), kinds_names)
        temporal_dep = next(d for d in docs if d["kind"] == "Deployment" and d["metadata"]["name"] == "codewire-temporal")
        self.assertEqual(
            temporal_dep["spec"]["template"]["spec"]["containers"][0]["image"],
            "mirror.example.test/temporalio/auto-setup:1.29.0",
        )
        db_init_job = next(d for d in docs if d["kind"] == "Job" and d["metadata"]["name"] == "codewire-database-init")
        self.assertEqual(
            db_init_job["spec"]["template"]["spec"]["containers"][0]["image"],
            "mirror.example.test/library/postgres:17-alpine",
        )
        self.assertEqual(
            db_init_job["spec"]["template"]["spec"].get("imagePullSecrets"),
            [{"name": "harbor-registry"}],
        )
        admin_job = next(d for d in docs if d["kind"] == "Job" and d["metadata"]["name"] == "codewire-admin-bootstrap")
        admin_pod = admin_job["spec"]["template"]["spec"]
        admin_container = admin_pod["containers"][0]
        admin_env_names = {e["name"] for e in admin_container.get("env") or []}
        self.assertNotIn("IDP_SIGNING_KEK_DIR", admin_env_names)
        self.assertNotIn("IDP_SIGNING_ACTIVE_KEK_ID", admin_env_names)
        self.assertFalse(any(
            "idp-signing-kek" in (v.get("name", "") + (v.get("secret") or {}).get("secretName", ""))
            for v in admin_pod.get("volumes") or []
        ))
        self.assertFalse(any(
            "idp-signing-kek" in (m.get("name", "") + m.get("mountPath", ""))
            for m in admin_container.get("volumeMounts") or []
        ))
        with self.assertRaisesRegex(RuntimeError, "temporal.postgres.host is required"):
            helm("codewire", [SOURCE_VALUES], SEPARATE + ("--set", "temporal.enabled=true"))
        with self.assertRaisesRegex(RuntimeError, "databaseInit.host is required"):
            helm("codewire", [SOURCE_VALUES], SEPARATE + ("--set", "databaseInit.enabled=true"))
        with self.assertRaisesRegex(RuntimeError, "adminBootstrap.email is required"):
            helm("codewire", [SOURCE_VALUES], SEPARATE + (
                "--set", "adminBootstrap.enabled=true",
                "--set", "adminBootstrap.passwordSecretName=codewire-admin-init",
            ))

    def test_gateway_api_routes_render_and_fail_closed(self) -> None:
        docs = objects(helm(
            "codewire",
            [SOURCE_VALUES],
            SEPARATE + (
                "--set", "gateway.enabled=true",
                "--set", "gateway.host=codewire.example.test",
                "--set", "gateway.tlsSecret=codewire-tls",
                "--set", "gateway.previewHost=*.preview.example.test",
                "--set", "gateway.previewTlsSecret=codewire-preview-tls",
                "--set", "gateway.derpHost=derp.example.test",
                "--set", "gateway.derpTlsSecret=codewire-derp-tls",
            ),
        ))
        kinds_names = {(d["kind"], d["metadata"]["name"]) for d in docs}
        for expected in (
            ("Gateway", "codewire-public"),
            ("Backend", "orchestration-h2c"),
            ("HTTPRoute", "codewire-http-redirect"),
            ("HTTPRoute", "codewire-apex"),
            ("HTTPRoute", "codewire-preview"),
            ("HTTPRoute", "codewire-derp"),
            ("BackendTrafficPolicy", "codewire-long-lived"),
            ("BackendTrafficPolicy", "codewire-derp"),
        ):
            self.assertIn(expected, kinds_names)
        apex = next(d for d in docs if d["kind"] == "HTTPRoute" and d["metadata"]["name"] == "codewire-apex")
        grpc_rule = next(r for r in apex["spec"]["rules"] if r["name"] == "environment-session-grpc")
        match_values = {m["path"]["value"] for m in grpc_rule["matches"]}
        self.assertIn("^/codewire[.]v1[.]HostAgentService/.*", match_values)
        self.assertIn("^/codewire[.]v1[.]EnvironmentSessionService/.*", match_values)
        dashboard_rule = next(r for r in apex["spec"]["rules"] if r["name"] == "dashboard")
        dashboard_matches = {m["path"]["value"] for m in dashboard_rule["matches"]}
        self.assertIn("/install.sh", dashboard_matches)
        self.assertIn("/install.ps1", dashboard_matches)
        ingress_docs = objects(helm(
            "codewire",
            [SOURCE_VALUES],
            SEPARATE + (
                "--set", "ingress.routes.dashboard=true",
                "--set", "ingress.host=codewire.example.test",
                "--set", "ingress.tlsSecret=codewire-tls",
            ),
        ))
        dashboard_ingress = next(
            d for d in ingress_docs if d["kind"] == "Ingress" and d["metadata"]["name"] == "codewire-dashboard"
        )
        ingress_paths = {p["path"] for p in dashboard_ingress["spec"]["rules"][0]["http"]["paths"]}
        self.assertIn("/install.sh", ingress_paths)
        self.assertIn("/install.ps1", ingress_paths)
        with self.assertRaisesRegex(RuntimeError, "gateway.host is required"):
            helm("codewire", [SOURCE_VALUES], SEPARATE + (
                "--set", "gateway.enabled=true",
                "--set", "gateway.tlsSecret=codewire-tls",
            ))

    def test_oauth_initiation_rate_limits_render_for_ingress_and_gateway(self) -> None:
        # NGINX Ingress renders a dedicated rate-limited Ingress for OAuth
        # initiation and registration paths by default when idp route is on.
        ingress_docs = objects(helm(
            "codewire",
            [SOURCE_VALUES],
            SEPARATE + (
                "--set", "ingress.routes.idp=true",
                "--set", "ingress.host=codewire.example.test",
                "--set", "ingress.tlsSecret=codewire-tls",
            ),
        ))
        rl_ingress = next(
            d for d in ingress_docs
            if d["kind"] == "Ingress" and d["metadata"]["name"] == "codewire-idp-oauth-initiation"
        )
        self.assertEqual(
            rl_ingress["metadata"]["annotations"]["nginx.ingress.kubernetes.io/limit-rpm"],
            "30",
        )
        self.assertEqual(
            rl_ingress["metadata"]["annotations"]["nginx.ingress.kubernetes.io/limit-burst-multiplier"],
            "2",
        )
        rl_paths = {p["path"] for p in rl_ingress["spec"]["rules"][0]["http"]["paths"]}
        self.assertEqual(
            rl_paths,
            {"/api/oauth/authorize", "/api/oauth/device_authorization", "/api/oauth/register"},
        )

        # Operators can disable the NGINX OAuth initiation rate-limit Ingress.
        disabled_ingress_docs = objects(helm(
            "codewire",
            [SOURCE_VALUES],
            SEPARATE + (
                "--set", "ingress.routes.idp=true",
                "--set", "ingress.oauthRateLimit.enabled=false",
                "--set", "ingress.host=codewire.example.test",
                "--set", "ingress.tlsSecret=codewire-tls",
            ),
        ))
        self.assertFalse(any(
            d["kind"] == "Ingress" and d["metadata"]["name"] == "codewire-idp-oauth-initiation"
            for d in disabled_ingress_docs
        ))

        # Envoy Gateway BackendTrafficPolicy enforces configurable local rate
        # limits covering /api/oauth/device_authorization as well as authorize,
        # register, and token.
        gw_docs = objects(helm(
            "codewire",
            [SOURCE_VALUES],
            SEPARATE + (
                "--set", "gateway.enabled=true",
                "--set", "gateway.host=codewire.example.test",
                "--set", "gateway.tlsSecret=codewire-tls",
                "--set", "gateway.rateLimit.authorizeRequestsPerMinute=45",
                "--set", "gateway.rateLimit.registerRequestsPerMinute=15",
            ),
        ))
        btp = next(
            d for d in gw_docs
            if d["kind"] == "BackendTrafficPolicy" and d["metadata"]["name"] == "codewire-long-lived"
        )
        rules = btp["spec"]["rateLimit"]["local"]["rules"]
        by_pattern = {
            r["clientSelectors"][0]["headers"][0]["value"]: r["limit"]["requests"]
            for r in rules
        }
        self.assertEqual(by_pattern["^/api/oauth/authorize([?].*)?$"], 45)
        self.assertEqual(by_pattern["^/api/oauth/register([?].*)?$"], 15)
        self.assertEqual(by_pattern["^/api/oauth/token([?].*)?$"], 120)
        device_pattern = "^/api/oauth/device(_authorization|/.*)?([?].*)?$"
        self.assertEqual(by_pattern[device_pattern], 20)
        self.assertIsNotNone(re.match(device_pattern, "/api/oauth/device_authorization"))
        self.assertIsNotNone(re.match(device_pattern, "/api/oauth/device/verify"))

        # Operators can disable Gateway local rateLimit cleanly.
        gw_disabled = objects(helm(
            "codewire",
            [SOURCE_VALUES],
            SEPARATE + (
                "--set", "gateway.enabled=true",
                "--set", "gateway.host=codewire.example.test",
                "--set", "gateway.tlsSecret=codewire-tls",
                "--set", "gateway.rateLimit.enabled=false",
            ),
        ))
        btp_disabled = next(
            d for d in gw_disabled
            if d["kind"] == "BackendTrafficPolicy" and d["metadata"]["name"] == "codewire-long-lived"
        )
        self.assertNotIn("rateLimit", btp_disabled["spec"])

    def test_direct_warm_pool_network_policy_renders_broker_only_egress_when_hosted_egress_on(self) -> None:
        docs = objects(helm(
            "dev",
            [SOURCE_VALUES],
            SEPARATE + (
                "--set-string", "hostedEgress.CODEWIRE_HOSTED_EGRESS_ENABLED=true",
                "--set-string", "hostedEgress.CODEWIRE_HOSTED_EGRESS_GATEWAY_NAMESPACE=envoy-gateway-system",
                "--set-string", "hostedEgress.CODEWIRE_HOSTED_EGRESS_GATEWAY_NAME=codewire-public",
                "--set-string", "hostedEgress.CODEWIRE_HOSTED_EGRESS_GATEWAY_OWNER_NAMESPACE=dev",
                "--set-string", "hostedEgress.CODEWIRE_HOSTED_EGRESS_GATEWAY_PORT=443",
            ),
        ))
        np = next(d for d in docs if d["kind"] == "NetworkPolicy" and d["metadata"]["name"] == "cw-direct-warm-pool")
        self.assertEqual(np["metadata"]["namespace"], "prod-sandboxes")
        self.assertEqual(
            np["spec"]["podSelector"]["matchExpressions"],
            [{"key": "codewire.sh/direct-warm-pool", "operator": "Exists"}],
        )
        egress = np["spec"]["egress"]
        # Broker mode must have zero ipBlock (world) and zero kube-system DNS rules.
        for rule in egress:
            for peer in rule.get("to", []):
                self.assertNotIn("ipBlock", peer)
                ns = (peer.get("namespaceSelector") or {}).get("matchLabels", {}).get("kubernetes.io/metadata.name")
                self.assertNotEqual(ns, "kube-system")
        self.assertEqual(len(egress), 5)
        gw_rule = egress[3]
        self.assertEqual(gw_rule["ports"], [{"protocol": "TCP", "port": 443}])
        self.assertEqual(
            gw_rule["to"][0]["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"],
            "envoy-gateway-system",
        )
        # Non-broker mode excludes codewire.sh/egress Pods so keepsBrokerStart Pods
        # never inherit additive world egress or kube-system DNS.
        non_broker_docs = objects(helm("dev", [SOURCE_VALUES], SEPARATE))
        non_broker_np = next(
            d for d in non_broker_docs
            if d["kind"] == "NetworkPolicy" and d["metadata"]["name"] == "cw-direct-warm-pool"
        )
        self.assertEqual(
            non_broker_np["spec"]["podSelector"]["matchExpressions"],
            [
                {"key": "codewire.sh/direct-warm-pool", "operator": "Exists"},
                {"key": "codewire.sh/egress", "operator": "DoesNotExist"},
            ],
        )
        # Partial gateway config and invalid gateway ports fail closed.
        with self.assertRaisesRegex(RuntimeError, "hostedEgress gateway peer requires all four"):
            helm(
                "dev",
                [SOURCE_VALUES],
                SEPARATE + (
                    "--set-string", "hostedEgress.CODEWIRE_HOSTED_EGRESS_ENABLED=true",
                    "--set-string", "hostedEgress.CODEWIRE_HOSTED_EGRESS_GATEWAY_NAMESPACE=envoy-gateway-system",
                ),
            )
        for bad_port in ("not-a-port", "0", "70000"):
            with self.assertRaisesRegex(RuntimeError, "TCP port number between 1 and 65535"):
                helm(
                    "dev",
                    [SOURCE_VALUES],
                    SEPARATE + (
                        "--set-string", "hostedEgress.CODEWIRE_HOSTED_EGRESS_ENABLED=true",
                        "--set-string", "hostedEgress.CODEWIRE_HOSTED_EGRESS_GATEWAY_NAMESPACE=envoy-gateway-system",
                        "--set-string", "hostedEgress.CODEWIRE_HOSTED_EGRESS_GATEWAY_NAME=codewire-public",
                        "--set-string", "hostedEgress.CODEWIRE_HOSTED_EGRESS_GATEWAY_OWNER_NAMESPACE=dev",
                        "--set-string", f"hostedEgress.CODEWIRE_HOSTED_EGRESS_GATEWAY_PORT={bad_port}",
                    ),
                )

    def test_direct_warm_claimed_network_policy_broker_and_direct_udp_modes(self) -> None:
        broker_args = SEPARATE + (
            "--set-string", "hostedEgress.CODEWIRE_HOSTED_EGRESS_ENABLED=true",
            "--set-string", "hostedEgress.CODEWIRE_HOSTED_EGRESS_GATEWAY_NAMESPACE=envoy-gateway-system",
            "--set-string", "hostedEgress.CODEWIRE_HOSTED_EGRESS_GATEWAY_NAME=codewire-public",
            "--set-string", "hostedEgress.CODEWIRE_HOSTED_EGRESS_GATEWAY_OWNER_NAMESPACE=dev",
            "--set-string", "hostedEgress.CODEWIRE_HOSTED_EGRESS_GATEWAY_PORT=443",
        )
        # Broker mode without standard direct-UDP LB: broker-only egress, no world UDP 31000.
        docs = objects(helm("dev", [SOURCE_VALUES], broker_args))
        np = next(d for d in docs if d["kind"] == "NetworkPolicy" and d["metadata"]["name"] == "cw-direct-warm-claimed")
        self.assertEqual(np["metadata"]["namespace"], "prod-sandboxes")
        self.assertEqual(
            np["spec"]["podSelector"]["matchExpressions"],
            [
                {"key": "codewire.sh/direct-warm-pool", "operator": "Exists"},
                {"key": "codewire.sh/claimed", "operator": "In", "values": ["true"]},
                {"key": "codewire.sh/runtime-profile", "operator": "NotIn", "values": ["gvisor"]},
            ],
        )
        self.assertEqual(len(np["spec"]["ingress"]), 1)
        self.assertEqual(
            np["spec"]["ingress"][0]["ports"],
            [
                {"protocol": "TCP", "port": 7777},
                {"protocol": "TCP", "port": 2222},
                {"protocol": "TCP", "port": 1, "endPort": 65535},
            ],
        )
        for rule in np["spec"]["egress"]:
            for peer in rule.get("to", []):
                self.assertNotIn("ipBlock", peer)
                ns = (peer.get("namespaceSelector") or {}).get("matchLabels", {}).get("kubernetes.io/metadata.name")
                self.assertNotEqual(ns, "kube-system")
        self.assertEqual(len(np["spec"]["egress"]), 5)

        # Broker mode on a non-standard profile keeps world UDP 31000 closed even when LB IP is set.
        gvisor_lb_docs = objects(helm(
            "dev",
            [SOURCE_VALUES],
            broker_args + (
                "--set-string", "config.SANDBOX_RUNTIME_PROFILE=gvisor",
                "--set-string", "config.CODEWIRE_DIRECT_UDP_LB_ENABLED=true",
                "--set-string", "config.CODEWIRE_DIRECT_UDP_LB_IP=203.0.113.11",
            ),
        ))
        gvisor_np = next(
            d for d in gvisor_lb_docs
            if d["kind"] == "NetworkPolicy" and d["metadata"]["name"] == "cw-direct-warm-claimed"
        )
        self.assertEqual(len(gvisor_np["spec"]["ingress"]), 1)

        # Broker mode on standard with direct-UDP LB opens world UDP 31000 only.
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as cfg_file:
            cfg_file.write('config:\n  SANDBOX_RUNTIME_CONFIG_JSON: \'{"default_profile":"standard"}\'\n')
            cfg_values = Path(cfg_file.name)
        try:
            for values_files, profile_arg in (
                ([SOURCE_VALUES], ()),
                ([SOURCE_VALUES], ("--set-string", "config.SANDBOX_RUNTIME_PROFILE=standard")),
                ([SOURCE_VALUES, cfg_values], ("--set-string", "config.SANDBOX_RUNTIME_PROFILE=gvisor")),
            ):
                standard_docs = objects(helm(
                    "dev",
                    values_files,
                    broker_args + profile_arg + (
                        "--set-string", "config.CODEWIRE_DIRECT_UDP_LB_ENABLED=true",
                        "--set-string", "config.CODEWIRE_DIRECT_UDP_LB_IP=203.0.113.11",
                    ),
                ))
                standard_np = next(
                    d for d in standard_docs
                    if d["kind"] == "NetworkPolicy" and d["metadata"]["name"] == "cw-direct-warm-claimed"
                )
                self.assertEqual(len(standard_np["spec"]["ingress"]), 2)
                self.assertEqual(
                    standard_np["spec"]["ingress"][1]["ports"],
                    [{"protocol": "UDP", "port": 31000}],
                )
                world_from = standard_np["spec"]["ingress"][1]["from"]
                self.assertEqual(
                    world_from,
                    [
                        {
                            "ipBlock": {
                                "cidr": "0.0.0.0/0",
                                "except": [
                                    "0.0.0.0/8",
                                    "10.0.0.0/8",
                                    "100.64.0.0/10",
                                    "127.0.0.0/8",
                                    "169.254.0.0/16",
                                    "172.16.0.0/12",
                                    "192.0.0.0/24",
                                    "192.0.2.0/24",
                                    "192.168.0.0/16",
                                    "198.18.0.0/15",
                                    "198.51.100.0/24",
                                    "203.0.113.0/24",
                                    "224.0.0.0/4",
                                    "240.0.0.0/4",
                                ],
                            }
                        },
                        {
                            "ipBlock": {
                                "cidr": "::/0",
                                "except": [
                                    "::/128",
                                    "::1/128",
                                    "64:ff9b::/96",
                                    "64:ff9b:1::/48",
                                    "100::/64",
                                    "2001::/32",
                                    "2001:db8::/32",
                                    "2002::/16",
                                    "fc00::/7",
                                    "fe80::/10",
                                    "ff00::/8",
                                ],
                            }
                        },
                    ],
                )
        finally:
            cfg_values.unlink(missing_ok=True)

        # Non-broker mode excludes codewire.sh/egress Pods so broker Pods never inherit world egress.
        non_broker_docs = objects(helm("dev", [SOURCE_VALUES], SEPARATE))
        non_broker_np = next(
            d for d in non_broker_docs
            if d["kind"] == "NetworkPolicy" and d["metadata"]["name"] == "cw-direct-warm-claimed"
        )
        self.assertEqual(
            non_broker_np["spec"]["podSelector"]["matchExpressions"],
            [
                {"key": "codewire.sh/direct-warm-pool", "operator": "Exists"},
                {"key": "codewire.sh/claimed", "operator": "In", "values": ["true"]},
                {"key": "codewire.sh/runtime-profile", "operator": "NotIn", "values": ["gvisor"]},
                {"key": "codewire.sh/egress", "operator": "DoesNotExist"},
            ],
        )
        self.assertEqual(len(non_broker_np["spec"]["ingress"]), 2)

        # gVisor claimed policy never opens world UDP 31000 even with direct-UDP LB enabled.
        gvisor_claimed_docs = objects(helm(
            "dev",
            [SOURCE_VALUES],
            broker_args + (
                "--set-string", "config.CODEWIRE_DIRECT_UDP_LB_ENABLED=true",
                "--set-string", "config.CODEWIRE_DIRECT_UDP_LB_IP=203.0.113.11",
            ),
        ))
        gvisor_claimed_np = next(
            d for d in gvisor_claimed_docs
            if d["kind"] == "NetworkPolicy" and d["metadata"]["name"] == "cw-direct-warm-claimed-gvisor"
        )
        self.assertEqual(
            gvisor_claimed_np["spec"]["podSelector"]["matchExpressions"],
            [
                {"key": "codewire.sh/direct-warm-pool", "operator": "Exists"},
                {"key": "codewire.sh/claimed", "operator": "In", "values": ["true"]},
                {"key": "codewire.sh/runtime-profile", "operator": "In", "values": ["gvisor"]},
            ],
        )
        self.assertEqual(len(gvisor_claimed_np["spec"]["ingress"]), 1)

        # Confidential claimed policy admits TCP 7777 only and adds configured Trustee KBS egress.
        conf_docs = objects(helm(
            "dev",
            [SOURCE_VALUES],
            broker_args + (
                "--set-string", "config.SANDBOX_KATA_COCO_KBS_URL=http://kbs.trustee.svc.cluster.local:8080",
                "--set-string", "config.SANDBOX_KATA_COCO_KBS_PEER=trustee:app=kbs",
            ),
        ))
        conf_np = next(
            d for d in conf_docs
            if d["kind"] == "NetworkPolicy" and d["metadata"]["name"] == "cw-confidential-claimed"
        )
        self.assertEqual(
            conf_np["spec"]["podSelector"]["matchExpressions"],
            [
                {"key": "codewire.sh/isolation-tier", "operator": "In", "values": ["confidential"]},
                {"key": "codewire.sh/type", "operator": "In", "values": ["workspace"]},
            ],
        )
        self.assertEqual(len(conf_np["spec"]["ingress"]), 1)
        self.assertEqual(conf_np["spec"]["ingress"][0]["ports"], [{"protocol": "TCP", "port": 7777}])
        self.assertEqual(len(conf_np["spec"]["egress"]), 6)
        self.assertEqual(
            conf_np["spec"]["egress"][-1],
            {
                "to": [
                    {
                        "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "trustee"}},
                        "podSelector": {"matchLabels": {"app": "kbs"}},
                    }
                ],
                "ports": [{"protocol": "TCP", "port": 8080}],
            },
        )

    def test_derp_mtls_mesh_and_mesh_multi_region_derp_map_values(self) -> None:
        regions_json = (
            '[{"region_id":1,"region_code":"eu","host":"derp.example.test"},'
            '{"region_id":2,"region_code":"us","host":"derp-us.example.test"}]'
        )
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as values_file:
            yaml.safe_dump(
                {
                    "derp": {
                        "verifyClientUrls": "http://eu-coord.internal:8097",
                        "service": {
                            "type": "NodePort",
                            "nodePorts": {"http": 30080},
                        },
                        "meshTls": {
                            "enabled": True,
                            "port": 8444,
                            "peers": [
                                "codewire-derp-mesh.prod.svc.cluster.local:8444",
                                "derp-mesh-eu.internal:8444",
                            ],
                            "secretName": "codewire-derp-mesh-tls",
                        },
                    },
                    "mesh": {
                        "enabled": True,
                        "values": {
                            "mesh": {
                                "baseURL": "https://mesh.example.test",
                                "derpRegionsJson": regions_json,
                            }
                        },
                    },
                },
                values_file,
            )
            values_path = Path(values_file.name)
        try:
            docs = objects(
                helm(
                    "prod",
                    [SOURCE_VALUES, values_path],
                    ("--show-only", "templates/derp.yaml", "--show-only", "templates/mesh.yaml"),
                )
            )
        finally:
            values_path.unlink(missing_ok=True)

        derp_deploy = next(
            d for d in docs if d["kind"] == "Deployment" and d["metadata"]["name"] == "codewire-derp"
        )
        derp_container = derp_deploy["spec"]["template"]["spec"]["containers"][0]
        derp_env = {entry["name"]: entry.get("value") for entry in derp_container["env"]}
        self.assertEqual(derp_env["DERP_VERIFY_CLIENT_URLS"], "http://eu-coord.internal:8097")
        self.assertEqual(derp_env["DERP_MESH_TLS_PORT"], "8444")
        self.assertEqual(
            derp_env["DERP_MESH_PEERS"],
            "codewire-derp-mesh.prod.svc.cluster.local:8444,derp-mesh-eu.internal:8444",
        )
        self.assertEqual(
            derp_env["DERP_MESH_TLS_CA_FILE"],
            "/var/run/secrets/codewire/derp-mesh-tls/ca.crt",
        )
        self.assertEqual(
            derp_env["DERP_MESH_TLS_CERT_FILE"],
            "/var/run/secrets/codewire/derp-mesh-tls/tls.crt",
        )
        self.assertEqual(
            derp_env["DERP_MESH_TLS_KEY_FILE"],
            "/var/run/secrets/codewire/derp-mesh-tls/tls.key",
        )
        self.assertNotIn("DERP_MESH_HOSTNAME", derp_env)
        self.assertIn({"containerPort": 8444, "name": "mesh-tls"}, derp_container["ports"])
        self.assertIn(
            {
                "name": "derp-mesh-tls",
                "mountPath": "/var/run/secrets/codewire/derp-mesh-tls",
                "readOnly": True,
            },
            derp_container["volumeMounts"],
        )
        self.assertIn(
            {
                "name": "derp-mesh-tls",
                "secret": {"secretName": "codewire-derp-mesh-tls", "defaultMode": 0o440},
            },
            derp_deploy["spec"]["template"]["spec"]["volumes"],
        )

        derp_svc = next(
            d for d in docs if d["kind"] == "Service" and d["metadata"]["name"] == "codewire-derp"
        )
        self.assertIn(
            {"port": 8080, "targetPort": 8080, "name": "http", "nodePort": 30080},
            derp_svc["spec"]["ports"],
        )
        self.assertNotIn("mesh-tls", [p["name"] for p in derp_svc["spec"]["ports"]])

        derp_mesh_svc = next(
            d for d in docs if d["kind"] == "Service" and d["metadata"]["name"] == "codewire-derp-mesh"
        )
        self.assertIn(
            {"port": 8444, "targetPort": 8444, "name": "mesh-tls"},
            derp_mesh_svc["spec"]["ports"],
        )

        mesh_deploy = next(
            d for d in docs if d["kind"] == "Deployment" and d["metadata"]["name"] == "codewire-mesh"
        )
        mesh_env = {
            entry["name"]: entry.get("value")
            for entry in mesh_deploy["spec"]["template"]["spec"]["containers"][0]["env"]
        }
        self.assertEqual(mesh_env["CODEWIRE_MESH_DERP_REGIONS_JSON"], regions_json)

    def test_metal_worker_daemonset_is_off_by_default_and_tainted_metal_v2_only(self) -> None:
        """Guardrail #2 (#8109): cw-metal-worker is off by default and schedules
        only on dedicated, tainted metal-v2 nodes when enabled."""
        def render(*extra: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                ["helm", "template", "cw-test", str(CHART), "-f", str(SOURCE_VALUES), *extra],
                capture_output=True,
                text=True,
                check=False,
            )

        default = render()
        self.assertEqual(default.returncode, 0, default.stderr)
        default_docs = [d for d in yaml.safe_load_all(default.stdout) if d]
        self.assertEqual(
            [d for d in default_docs if d.get("metadata", {}).get("name") == "cw-metal-worker"],
            [],
        )

        # Must fail closed without image or authSecretName.
        self.assertNotEqual(render("--set", "metalWorker.enabled=true").returncode, 0)
        digest_img = (
            "ghcr.io/example/cw-metal-worker"
            "@sha256:0000000000000000000000000000000000000000000000000000000000000000"
        )
        self.assertNotEqual(
            render("--set", "metalWorker.enabled=true", "--set", f"metalWorker.image={digest_img}").returncode,
            0,
        )

        enabled = render(
            "--set", "metalWorker.enabled=true",
            "--set", f"metalWorker.image={digest_img}",
            "--set", "metalWorker.authSecretName=cw-metal-worker-auth",
            "-s", "templates/metal-worker-daemonset.yaml",
        )
        self.assertEqual(enabled.returncode, 0, enabled.stderr)
        by_kind = {d["kind"]: d for d in yaml.safe_load_all(enabled.stdout) if d}
        self.assertEqual(set(by_kind), {"ServiceAccount", "Service", "DaemonSet", "NetworkPolicy"})
        self.assertIs(by_kind["ServiceAccount"]["automountServiceAccountToken"], False)

        pod_spec = by_kind["DaemonSet"]["spec"]["template"]["spec"]
        self.assertIs(pod_spec["automountServiceAccountToken"], False)
        self.assertEqual(pod_spec["nodeSelector"], {"codewire.sh/runtime-pool": "metal-v2"})
        self.assertEqual(
            pod_spec["tolerations"],
            [{
                "key": "codewire.sh/runtime-pool",
                "operator": "Equal",
                "value": "metal-v2",
                "effect": "NoSchedule",
            }],
        )
        terms = pod_spec["affinity"]["nodeAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"]["nodeSelectorTerms"]
        exprs = {(e["key"], e["operator"]) for e in terms[0]["matchExpressions"]}
        self.assertIn(("codewire.sh/runtime-pool", "In"), exprs)
        self.assertIn(("node-role.kubernetes.io/control-plane", "DoesNotExist"), exprs)
        self.assertIn(("node-role.kubernetes.io/master", "DoesNotExist"), exprs)
        self.assertIn(("node.codewire.sh/confidential-snp", "DoesNotExist"), exprs)

        self.assertEqual(
            pod_spec["securityContext"]["seccompProfile"],
            {"type": "RuntimeDefault"},
        )
        sc = pod_spec["containers"][0]["securityContext"]
        self.assertIs(sc["allowPrivilegeEscalation"], False)
        self.assertIs(sc["readOnlyRootFilesystem"], True)
        self.assertEqual(sc["seccompProfile"], {"type": "RuntimeDefault"})
        self.assertIn("ALL", sc["capabilities"]["drop"])
        self.assertNotIn("SYS_MODULE", sc["capabilities"]["add"])
        self.assertEqual(
            pod_spec["containers"][0]["readinessProbe"]["httpGet"]["path"],
            "/v1/readyz",
        )
        self.assertEqual(
            pod_spec["containers"][0]["livenessProbe"]["httpGet"]["path"],
            "/v1/healthz",
        )

    def test_metal_worker_kustomize_component_is_dormant_and_matches_guardrail_2(self) -> None:
        """Guardrail #2 (#8109): deployments/k8s/metal-worker is a dormant
        Kustomize Component matching the Helm DaemonSet's isolation contract."""
        component_dir = K8S / "metal-worker"
        base_kustomization = (K8S / "base" / "kustomization.yaml").read_text()
        self.assertNotIn("metal-worker", base_kustomization)
        allowed_overlays = {
            K8S / "overlays" / "local-kind-metal-v2" / "kustomization.yaml",
        }
        for overlay in (K8S / "overlays").glob("**/kustomization.yaml"):
            if overlay in allowed_overlays:
                continue
            self.assertNotIn("metal-worker", overlay.read_text(), f"unexpected inclusion in {overlay}")

        with tempfile.TemporaryDirectory() as tmpdir:
            overlay = Path(tmpdir)
            rel_component = os.path.relpath(component_dir, overlay)
            (overlay / "kustomization.yaml").write_text(
                "\n".join(
                    [
                        "apiVersion: kustomize.config.k8s.io/v1beta1",
                        "kind: Kustomization",
                        "namespace: dev",
                        "components:",
                        f"  - {rel_component}",
                        "",
                    ]
                )
            )
            proc = subprocess.run(
                ["kustomize", "build", "--load-restrictor=LoadRestrictionsNone", str(overlay)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            docs = [d for d in yaml.safe_load_all(proc.stdout) if d]

        by_kind = {(d["kind"], d["metadata"]["name"]): d for d in docs}
        self.assertEqual(
            set(by_kind),
            {
                ("ServiceAccount", "cw-metal-worker"),
                ("Service", "cw-metal-worker"),
                ("DaemonSet", "cw-metal-worker"),
                ("NetworkPolicy", "cw-metal-worker"),
            },
        )
        self.assertIs(by_kind[("ServiceAccount", "cw-metal-worker")]["automountServiceAccountToken"], False)
        self.assertEqual(by_kind[("Service", "cw-metal-worker")]["spec"]["clusterIP"], "None")

        pod_spec = by_kind[("DaemonSet", "cw-metal-worker")]["spec"]["template"]["spec"]
        self.assertIs(pod_spec["automountServiceAccountToken"], False)
        self.assertEqual(pod_spec["imagePullSecrets"], [{"name": "harbor-registry"}])
        self.assertEqual(pod_spec["nodeSelector"], {"codewire.sh/runtime-pool": "metal-v2"})
        self.assertEqual(
            pod_spec["tolerations"],
            [{
                "key": "codewire.sh/runtime-pool",
                "operator": "Equal",
                "value": "metal-v2",
                "effect": "NoSchedule",
            }],
        )
        terms = pod_spec["affinity"]["nodeAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"]["nodeSelectorTerms"]
        exprs = {(e["key"], e["operator"]) for e in terms[0]["matchExpressions"]}
        self.assertIn(("codewire.sh/runtime-pool", "In"), exprs)
        self.assertIn(("node-role.kubernetes.io/control-plane", "DoesNotExist"), exprs)
        self.assertIn(("node-role.kubernetes.io/master", "DoesNotExist"), exprs)
        self.assertIn(("node.codewire.sh/confidential-snp", "DoesNotExist"), exprs)

        self.assertEqual(
            pod_spec["securityContext"]["seccompProfile"],
            {"type": "RuntimeDefault"},
        )
        for init_container in pod_spec.get("initContainers", []):
            self.assertEqual(
                init_container["securityContext"]["seccompProfile"],
                {"type": "RuntimeDefault"},
            )
        container = pod_spec["containers"][0]
        self.assertIn("@sha256:", container["image"])
        sc = container["securityContext"]
        self.assertIs(sc["allowPrivilegeEscalation"], False)
        self.assertIs(sc["readOnlyRootFilesystem"], True)
        self.assertEqual(sc["seccompProfile"], {"type": "RuntimeDefault"})
        self.assertIn("ALL", sc["capabilities"]["drop"])
        self.assertNotIn("SYS_MODULE", sc["capabilities"]["add"])

        netpol = by_kind[("NetworkPolicy", "cw-metal-worker")]
        self.assertEqual(netpol["spec"]["policyTypes"], ["Ingress", "Egress"])
        self.assertEqual(netpol["spec"]["ingress"][0]["ports"][0]["port"], 9443)
        self.assertEqual(netpol["spec"]["egress"][0]["ports"][0]["port"], 9443)

    def test_sandbox_pdb_and_priority_class_render(self) -> None:
        """Sandbox Pods render with a disruption budget and a priority class (#6097)."""
        rendered = objects(helm("prod", [SOURCE_VALUES]))
        by_key = {key(document): document for document in rendered}

        pdb = by_key.get(("PodDisruptionBudget", "cw-sandbox-workspaces"))
        self.assertIsNotNone(pdb, "PodDisruptionBudget/cw-sandbox-workspaces missing from chart render")
        assert pdb is not None
        self.assertEqual(pdb["apiVersion"], "policy/v1")
        self.assertEqual(pdb["metadata"]["namespace"], "prod-sandboxes")
        self.assertEqual(pdb["spec"]["maxUnavailable"], 0)
        self.assertEqual(
            pdb["spec"]["selector"],
            {
                "matchLabels": {"codewire.sh/type": "workspace"},
                "matchExpressions": [
                    {"key": "codewire.sh/environment-id", "operator": "Exists"},
                ],
            },
        )

        pc = by_key.get(("PriorityClass", "codewire-sandbox"))
        self.assertIsNotNone(pc, "PriorityClass/codewire-sandbox missing from chart render")
        assert pc is not None
        self.assertEqual(pc["apiVersion"], "scheduling.k8s.io/v1")
        self.assertNotIn("namespace", pc["metadata"])
        self.assertEqual(pc["value"], 100000)
        self.assertIs(pc["globalDefault"], False)
        self.assertEqual(pc["preemptionPolicy"], "Never")


if __name__ == "__main__":
    sys.exit(unittest.main(verbosity=2))
