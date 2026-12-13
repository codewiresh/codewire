"""The exact `runs-on` values the workflows use.

Runner labels are repository Actions variables (docs/dev/CI-CONFIGURATION.md).
A missing one leaves the job queued on an `unset-<variable>` label that no
runner advertises; a main push never falls through to the untrusted runner.
Keep in step with scripts/ci/tests/fixtures/ci-runners.sh.
"""

MAIN_PUSH = "github.event_name == 'push' && github.ref == 'refs/heads/main'"


def one(variable: str) -> str:
    return f"${{{{ vars.{variable} || 'unset-{variable}' }}}}"


def by_trust(trusted: str, untrusted: str) -> str:
    return (f"${{{{ {MAIN_PUSH} && (vars.{trusted} || 'unset-{trusted}') "
            f"|| (vars.{untrusted} || 'unset-{untrusted}') }}}}")


def by_trust_or_docker(trusted: str, docker_untrusted: str, parallel_untrusted: str, docker_cond: str) -> str:
    return (f"${{{{ {MAIN_PUSH} && (vars.{trusted} || 'unset-{trusted}') "
            f"|| ({docker_cond} && (vars.{docker_untrusted} || 'unset-{docker_untrusted}') "
            f"|| (vars.{parallel_untrusted} || 'unset-{parallel_untrusted}')) }}}}")


UNTRUSTED_LIGHT = one("CODEWIRE_CI_RUNNER_UNTRUSTED_LIGHT")
TRUSTED_LIGHT = one("CODEWIRE_CI_RUNNER_TRUSTED_LIGHT")
TRUSTED_MEDIUM = one("CODEWIRE_CI_RUNNER_TRUSTED_MEDIUM")
# The small jobs every run starts and ends on (the gate, selection, the
# verdict, the Dev delivery start): a main push runs them on the trusted light
# runner, where they do not wait behind pull requests' gates (infra#1534).
LIGHT = by_trust("CODEWIRE_CI_RUNNER_TRUSTED_LIGHT", "CODEWIRE_CI_RUNNER_UNTRUSTED_LIGHT")
MACOS = one("CODEWIRE_CI_RUNNER_MACOS")
UNTRUSTED_BUILD = one("CODEWIRE_CI_RUNNER_UNTRUSTED_BUILD")
HEAVY = by_trust("CODEWIRE_CI_RUNNER_TRUSTED_HEAVY", "CODEWIRE_CI_RUNNER_UNTRUSTED_HEAVY")
# The medium metal class (infra#1534): every verification group that needs a
# metal guest but not the heavy one's memory.
MEDIUM = by_trust("CODEWIRE_CI_RUNNER_TRUSTED_MEDIUM", "CODEWIRE_CI_RUNNER_UNTRUSTED_MEDIUM")
# Warm medium-parallel VM for non-Docker PR/merge-queue medium jobs (infra#1534 Wave 5 Option B).
MEDIUM_PARALLEL = by_trust("CODEWIRE_CI_RUNNER_TRUSTED_MEDIUM", "CODEWIRE_CI_RUNNER_UNTRUSTED_MEDIUM_PARALLEL")
# Conditional medium routing (infra#3309): PR/MQ runs without Docker families
# route to the 8-slot medium-parallel warm VM (docker_host="-"), reserving the 2
# ephemeral Docker medium slots for web/docs/ios/workspace-agents/security and service tests.
MEDIUM_STANDARD = by_trust_or_docker(
    "CODEWIRE_CI_RUNNER_TRUSTED_MEDIUM",
    "CODEWIRE_CI_RUNNER_UNTRUSTED_MEDIUM",
    "CODEWIRE_CI_RUNNER_UNTRUSTED_MEDIUM_PARALLEL",
    "(contains(needs.verification-selection.outputs.selection, '|web|') || contains(needs.verification-selection.outputs.selection, '|docs|') || contains(needs.verification-selection.outputs.selection, '|ios|'))",
)
MEDIUM_TOOLING = by_trust_or_docker(
    "CODEWIRE_CI_RUNNER_TRUSTED_MEDIUM",
    "CODEWIRE_CI_RUNNER_UNTRUSTED_MEDIUM",
    "CODEWIRE_CI_RUNNER_UNTRUSTED_MEDIUM_PARALLEL",
    "(contains(needs.verification-selection.outputs.selection, '|workspace_agents|') || contains(needs.verification-selection.outputs.selection, '|security|'))",
)
KIND = by_trust("CODEWIRE_CI_RUNNER_TRUSTED_KIND", "CODEWIRE_CI_RUNNER_UNTRUSTED_KIND")
# Compile once (infra#1632): main on trusted Heavy, every other run on the build runner.
BUILD = by_trust("CODEWIRE_CI_RUNNER_TRUSTED_BUILD", "CODEWIRE_CI_RUNNER_UNTRUSTED_BUILD")
# Parallel Rust checks on main, PR, and merge-queue runs (infra#1534, #7423).
CHECKS = by_trust("CODEWIRE_CI_RUNNER_TRUSTED_CHECKS", "CODEWIRE_CI_RUNNER_UNTRUSTED_CHECKS")
