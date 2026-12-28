#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
readonly ROOT
readonly DOCKERFILE="$ROOT/images/base/Dockerfile"
readonly ENTRYPOINT="$ROOT/images/base/entrypoint.sh"
readonly SOURCES="$ROOT/images/base/ubuntu.sources"
readonly APT_TRANSPORT="$ROOT/images/base/apt-transport.conf"
readonly APT_RETRY="$ROOT/images/base/apt-get-with-retry"

fail() {
  printf '[test-base-image-source] ERROR: %s\n' "$*" >&2
  exit 1
}

[[ -f "$DOCKERFILE" ]] || fail 'base Dockerfile is missing'
[[ -x "$ENTRYPOINT" ]] || fail 'base entrypoint is not executable'
[[ -f "$SOURCES" ]] || fail 'base Ubuntu snapshot definition is missing'
[[ -f "$APT_TRANSPORT" ]] || fail 'base APT transport contract is missing'
[[ -x "$APT_RETRY" ]] || fail 'base APT retry helper is missing or not executable'
bash -n "$ENTRYPOINT" "$APT_RETRY"

grep -Eq '^FROM ubuntu:noble@sha256:[0-9a-f]{64}$' "$DOCKERFILE" ||
  fail 'base image is not rooted in a digest-pinned Ubuntu Noble definition'
grep -qF 'snapshot.ubuntu.com/ubuntu/20261218T000000Z/' "$SOURCES" ||
  fail 'base image does not use the reviewed Ubuntu snapshot'
grep -qF 'login=1:4.13+dfsg1-4ubuntu3.4 passwd=1:4.13+dfsg1-4ubuntu3.4' "$DOCKERFILE" ||
  fail 'base image does not upgrade login and passwd to the CVE-2026-150246 fix'
grep -qxF 'Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg' "$SOURCES" ||
  fail 'base Ubuntu snapshot does not require archive signature verification'
grep -qxF 'Acquire::http::Timeout "30";' "$APT_TRANSPORT" ||
  fail 'base APT HTTP timeout is not bounded at 30 seconds'
grep -qxF 'Acquire::https::Timeout "30";' "$APT_TRANSPORT" ||
  fail 'base APT HTTPS timeout is not bounded at 30 seconds'
grep -qF 'COPY --chmod=0755 apt-get-with-retry /usr/local/sbin/apt-get-with-retry' "$DOCKERFILE" ||
  fail 'base image does not install the bounded APT transaction helper'
grep -qF 'COPY --chmod=0755 images/base/apt-get-with-retry /usr/local/sbin/apt-get-with-retry' \
  "$ROOT/images/workspace/Dockerfile" ||
  fail 'workspace build stage does not install the bounded APT transaction helper'
grep -qxF 'USER codewire' "$DOCKERFILE" ||
  fail 'base image does not drop to the codewire runtime user'
grep -qF 'groupadd --gid 1000 codewire &&' "$DOCKERFILE" ||
  fail 'base image does not reserve the platform primary GID before docker'
grep -qF 'useradd codewire --create-home --shell=/bin/bash --uid=1000 --gid=1000 &&' "$DOCKERFILE" ||
  fail 'base image does not bind the codewire passwd identity to platform UID:GID 1000:1000'
grep -qxF 'ENTRYPOINT ["/entrypoint.sh"]' "$DOCKERFILE" ||
  fail 'base image entrypoint contract is missing'
grep -qF 'openssh-client postgresql-client' "$DOCKERFILE" ||
  fail 'base image does not retain the SSH client needed by git clone'
entrypoint_contract="$(sed '/^[[:space:]]*$/d' "$ENTRYPOINT")"
readonly entrypoint_contract
[[ "$entrypoint_contract" == $'#!/usr/bin/env bash\nset -euo pipefail\nexec "$@"' ]] ||
  fail 'base image entrypoint is not the plain supervised-command delegate'
for retired_ssh_surface in \
  openssh-server \
  /run/sshd \
  /etc/codewire/ssh \
  authorized_keys \
  AuthorizedKeysFile \
  'EXPOSE 2222' \
  CODEWIRE_SSH_AUTHORIZED_KEYS \
  ssh-keygen \
  /usr/sbin/sshd; do
  if grep -qF "$retired_ssh_surface" "$DOCKERFILE" "$ENTRYPOINT"; then
    fail "base image retains retired raw SSH surface: $retired_ssh_surface"
  fi
done
# The shared native/Dev SSH target is prepared by the workspace build, never by
# the base runtime or a live package transaction during environment creation.
workspace_dockerfile="$ROOT/images/workspace/Dockerfile"
stock_ssh="$ROOT/scripts/ci/verify/stock-ssh-workload.sh"
# One 503 from a download host must not fail a whole support image build.
if grep -hE '^[[:space:]]*curl ' "$DOCKERFILE" "$workspace_dockerfile" | grep -vF -- '--retry 5 --retry-connrefused' >/dev/null; then
  fail 'base or workspace image download does not retry a transient failure'
fi
# Workspace cw compiles the same schemas as product images, including the
# standard debug_redact field option unsupported by Bookworm's protoc.
grep -qF 'https://github.com/protocolbuffers/protobuf/releases/download/v35.1/protoc-35.1-linux-x86_64.zip' \
  "$workspace_dockerfile" || fail 'workspace builder lacks the shared pinned protobuf compiler'
grep -qF 'ADD --checksum=sha256:6930ebf62bd4ea607b98fff052596c6ee564b9835b4ce172c75a3f53ae9d91b7' \
  "$workspace_dockerfile" || fail 'workspace protobuf compiler checksum is not pinned'
grep -qxF 'ENV PROTOC=/opt/protoc/bin/protoc' "$workspace_dockerfile" ||
  fail 'workspace cw build does not select the pinned protobuf compiler'
# shellcheck disable=SC2016 # Match the literal Dockerfile build argument.
grep -qxF 'FROM ${BASE_IMAGE_REF} AS stock-ssh-fixture' "$workspace_dockerfile" ||
  fail 'workspace SSH fixture does not inherit the exact verified base'
grep -qF 'download openssh-server=1:9.6p1-3ubuntu13.20 libwrap0=7.6.q-33' "$workspace_dockerfile" ||
  fail 'workspace SSH fixture package versions are not pinned'
# Codex's Linux sandbox needs the system bubblewrap, from the same snapshot.
grep -qF '      bubblewrap=0.9.0-1ubuntu0.3 ' "$workspace_dockerfile" ||
  fail 'workspace image does not install the pinned bubblewrap for the Codex sandbox'
# The desktop's server and session come from the same snapshot, pinned.
grep -qF '      tigervnc-standalone-server=1.13.1+dfsg-2build2 tigervnc-common=1.13.1+dfsg-2build2 ' \
  "$workspace_dockerfile" || fail 'workspace image does not install the pinned VNC server for the desktop'
grep -qF '      tigervnc-tools=1.13.1+dfsg-2build2 ' "$workspace_dockerfile" ||
  fail 'workspace image does not install the pinned tool that writes the VNC password file'
# The browser is Debian's Chromium, pinned, from a dated snapshot that is a
# source for that one step, and without its setuid sandbox helper.
grep -qF '      chromium=156.0.8078.79-1~deb12u1 chromium-common=156.0.8078.79-1~deb12u1 ' "$workspace_dockerfile" ||
  fail 'workspace image does not install the pinned Chromium'
grep -qF 'snapshot.debian.org/archive/debian-security/20261118T000000Z/' "$ROOT/images/workspace/chromium/debian.sources" ||
  fail 'the Chromium source is not a dated Debian security snapshot'
grep -qF 'Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg' "$ROOT/images/workspace/chromium/debian.sources" ||
  fail 'the Chromium source is not verified with the Debian archive key'
grep -qF 'rm -f /etc/apt/sources.list.d/codewire-chromium.sources /etc/apt/preferences.d/codewire-chromium' \
  "$workspace_dockerfile" || fail 'the Debian source outlives the step that installs Chromium'
if grep -qE '(^|[ =])chromium-sandbox' "$workspace_dockerfile"; then
  fail 'workspace image installs the setuid Chromium sandbox helper'
fi
if grep -rqF -- '--no-sandbox' "$ROOT/images/workspace/chromium"; then
  fail 'the Chromium defaults turn its sandbox off'
fi
grep -qF '      xfce4-session=4.18.3-1build2 ' "$workspace_dockerfile" ||
  fail 'workspace image does not install the pinned desktop session'
grep -qxF 'COPY --chown=0:0 --chmod=0755 images/workspace/desktop/ /opt/codewire/desktop/' \
  "$workspace_dockerfile" || fail 'workspace image does not install the desktop launcher and its defaults root-owned'
# The daemon's start waits for one line from the launcher. A daemon test holds
# the same tie; this one runs when only the launcher changes.
desktop_ready_line="$(sed -n 's/^const READY_LINE: &\[u8\] = b"\(.*\)";$/\1/p' \
  "$ROOT/crates/codewire-daemon/src/desktop.rs")"
[[ -n "$desktop_ready_line" ]] || fail 'the daemon no longer names the line a desktop start waits for'
[[ "$(grep -cxF "echo '$desktop_ready_line'" "$ROOT/images/workspace/desktop/start")" == 1 ]] ||
  fail "the desktop launcher does not print the line the daemon waits for: $desktop_ready_line"
grep -qF 'APT::Update::Error-Mode=any' "$workspace_dockerfile" ||
  fail 'SSH artifact preparation tolerates partial package-index failures'
# shellcheck disable=SC2016 # Match the literal package loop, not this test's environment.
grep -qF 'dpkg-deb --extract "$package" /out' "$workspace_dockerfile" ||
  fail 'SSH artifact preparation no longer uses inert extraction'
grep -qxF 'COPY --from=stock-ssh-fixture /out/ /opt/codewire/fixtures/openssh/' "$workspace_dockerfile" ||
  fail 'workspace does not ship the prepared SSH artifact'
grep -qxF "readonly SERVER_ROOT='/opt/codewire/fixtures/openssh'" "$stock_ssh" ||
  fail 'SSH smoke does not use the image artifact'
if grep -Eq 'apt-get|dpkg-deb|snapshot\.ubuntu\.com|curl|wget' "$stock_ssh"; then
  fail 'SSH smoke retains a runtime package download or extraction dependency'
fi
if grep -qE '(^|[[:space:]])cw[[:space:]]+node([[:space:]]|$)' "$ENTRYPOINT"; then
  fail 'base image still starts the duplicate legacy Codewire node runtime'
fi

# The optional CI apt snapshot cache reaches BuildKit only as a secret. Every
# Dockerfile RUN that calls the APT helper mounts it optionally and removes the
# package lists named after the cache host before its layer ends; no other RUN
# mounts it.
mapfile -t tracked_dockerfiles < <(git -C "$ROOT" ls-files -- '*Dockerfile' '*.Dockerfile')
[[ "${#tracked_dockerfiles[@]}" -gt 0 ]] || fail 'no tracked Dockerfiles found'
apt_runs="$(cd "$ROOT" && python3 - "${tracked_dockerfiles[@]}" <<'PY'
import sys

MOUNT = "--mount=type=secret,id=codewire-apt-mirror,required=false"
CLEANUP = "rm -rf /var/lib/apt/lists/*"
count = 0
for path in sys.argv[1:]:
    instructions, current = [], ""
    for line in open(path, encoding="utf-8").read().splitlines():
        if line.lstrip().startswith("#"):
            continue
        if not current and not line.strip():
            continue
        if line.rstrip().endswith("\\"):
            current += line.rstrip()[:-1] + " "
            continue
        instructions.append(current + line.strip())
        current = ""
    for instruction in instructions:
        words = instruction.split()
        if not words or words[0].upper() != "RUN":
            continue
        flags = []
        for word in words[1:]:
            if not word.startswith("--"):
                break
            flags.append(word)
        uses_helper = "apt-get-with-retry" in instruction
        mentions_secret = "codewire-apt-mirror" in instruction
        if not uses_helper:
            if mentions_secret:
                raise SystemExit(f"{path}: RUN mounts the apt snapshot secret without the APT helper")
            continue
        count += 1
        if flags.count(MOUNT) != 1 or instruction.count("codewire-apt-mirror") != 1:
            raise SystemExit(f"{path}: APT helper RUN lacks exactly one optional apt snapshot secret mount")
        if CLEANUP not in instruction[instruction.rindex("apt-get-with-retry"):]:
            raise SystemExit(f"{path}: APT helper RUN keeps package lists named after the cache host")
print(count)
PY
)" || fail 'an APT helper RUN does not keep the apt snapshot cache out of its layer'
[[ "$apt_runs" == 8 ]] || fail "expected eight APT helper RUN steps (base 1, workspace 6, cw-runtime 1), found $apt_runs"
grep -qF '      systemd systemd-sysv dbus dbus-user-session libpam-systemd && \' "$workspace_dockerfile" ||
  fail 'workspace image does not install systemd packages directly'
grep -qxF 'COPY --chown=0:0 --chmod=0644 images/workspace/systemd/codewire-daemon.service /etc/systemd/system/codewire-daemon.service' \
  "$workspace_dockerfile" || fail 'workspace image does not install codewire-daemon.service'
daemon_unit="$ROOT/images/workspace/systemd/codewire-daemon.service"
grep -qxF 'DefaultDependencies=no' "$daemon_unit" ||
  fail 'codewire-daemon.service must set DefaultDependencies=no for early parallel boot'
grep -qxF 'After=local-fs.target' "$daemon_unit" ||
  fail 'codewire-daemon.service must order only after local-fs.target'
grep -qxF 'Wants=user@1000.service' "$daemon_unit" ||
  fail 'codewire-daemon.service must pull in user@1000.service in parallel'
if grep -qE '^After=.*user@1000\.service' "$daemon_unit"; then
  fail 'codewire-daemon.service must not block startup behind After=user@1000.service'
fi
grep -qxF 'USER codewire' "$workspace_dockerfile" ||
  fail 'workspace image must still finish as USER codewire for non-systemd runtimes'
python3 - "$workspace_dockerfile" <<'PY' ||
import sys

path = sys.argv[1]
instructions, current = [], ""
for line in open(path, encoding="utf-8").read().splitlines():
    if line.lstrip().startswith("#"):
        continue
    if not current and not line.strip():
        continue
    if line.rstrip().endswith("\\"):
        current += line.rstrip()[:-1] + " "
        continue
    instructions.append(current + line.strip())
    current = ""

stages = []
for instruction in instructions:
    words = instruction.split()
    if words and words[0].upper() == "FROM":
        stages.append([instruction])
    elif stages:
        stages[-1].append(instruction)

if not stages or not stages[-1][0].endswith(" AS workspace"):
    raise SystemExit("final Dockerfile stage is not AS workspace")

final_stage = stages[-1]
switch_index = None
required_snippets = (
    "URIs: http://archive.ubuntu.com/ubuntu/",
    "Suites: noble noble-updates noble-backports",
    "URIs: http://security.ubuntu.com/ubuntu/",
    "Suites: noble-security",
    "URIs: http://ports.ubuntu.com/ubuntu-ports/",
    "Suites: noble noble-updates noble-backports noble-security",
    "Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg",
    "/etc/apt/sources.list.d/ubuntu.sources",
    "chmod 0644 /etc/apt/sources.list.d/ubuntu.sources",
    "rm -rf /var/lib/apt/lists/*",
)
for index, instruction in enumerate(final_stage):
    if not instruction.split()[0].upper() == "RUN":
        continue
    if "/etc/apt/sources.list.d/ubuntu.sources" in instruction:
        switch_index = index
        missing = [snippet for snippet in required_snippets if snippet not in instruction]
        if missing:
            raise SystemExit(f"final workspace APT switch is missing: {missing}")
        if instruction.count("Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg") < 3:
            raise SystemExit("final workspace APT switch does not sign every archive stanza")
        if "snapshot.ubuntu.com" in instruction:
            raise SystemExit("final workspace APT switch still references snapshot.ubuntu.com")
        break

if switch_index is None:
    raise SystemExit("final workspace stage does not switch runtime APT sources")

for later in final_stage[switch_index + 1:]:
    if any(token in later for token in ("apt-get", "snapshot.ubuntu.com", "ubuntu.sources")):
        raise SystemExit(f"final workspace stage mutates APT after runtime switch: {later}")
PY
  fail 'final workspace image does not switch runtime APT sources to standard signed Ubuntu Noble archives'
# The cache host is CI configuration; no image input may name it.
if git -C "$ROOT" grep -nIE 'apt-snapshot-cache|forgejo-runner-control|svc\.cluster\.local' -- \
    images scripts/ci/images "${tracked_dockerfiles[@]}" docker-bake.hcl; then
  fail 'an image input names the CI apt snapshot cache host'
fi
# The cache is trusted only for availability: APT signature and hash checks
# stay mandatory and the canonical sources stay HTTPS.
mapfile -t apt_inputs < <(find "$ROOT/images/base" "$ROOT/images/workspace" -maxdepth 1 -type f | sort)
if grep -nE 'trusted=|AllowInsecureRepositories|AllowUnauthenticated|AllowDowngradeToInsecureRepositories|allow-(insecure|unauthenticated)|Signed-By: *$' \
    "${apt_inputs[@]}"; then
  fail 'base or workspace APT inputs weaken repository signature verification'
fi
if grep -nE '^(URIs:|deb) +http://' "$SOURCES" "$ROOT/images/workspace/debian.sources"; then
  fail 'canonical APT snapshot sources are not HTTPS'
fi
grep -qxF 'readonly mirror_secret=/run/secrets/codewire-apt-mirror' "$APT_RETRY" ||
  fail 'APT helper does not read the BuildKit apt snapshot secret'

echo 'base image source contract: OK'
