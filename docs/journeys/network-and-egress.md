# Network and egress

This walk proves what an environment may reach on the Internet, what a user
sees when a destination is refused, and that an agent in an environment works
with its stock settings while its credential stays outside. It belongs to
Program #3997 and its issues #3999 (local VMs), #4000 (hosted Sandboxes),
#2537 (local network policies) and #4015 (refusals an agent can act on).
`SPEC.md` "Networking and egress" defines the feature. The format is in
[README.md](README.md).

**This file describes the target, and every step reads "not yet observed".**
The owner's rule of 2026-11-15 (#3013) is that the spec and the journey are
written first and code follows; a review refuses code this file does not
describe. What ships today is in `docs/dev/SECRETS-AND-CREDENTIALS.md` and in
the user docs (`apps/docs/zola/content/secrets/egress.md`).

**Agents use the real provider hosts.** Retiring the base-URL routes for
agents (`ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL` and Codex's managed provider)
is required, not optional (owner, 2026-11-15, #3997). An agent's plan display,
`/usage` and account features depend on the agent talking to its provider's
own host with its own login. A TLS front door outside the environment makes
that possible while the environment holds only a placeholder. No step here is
met by a base-URL route.

## Where the walk stands

Updated 2026-12-12. A hosted Sandbox is recorded on Dev and on Production
separately.

| ID | Issue | Linux local VM | macOS local VM | Dev | Production |
| --- | --- | --- | --- | --- | --- |
| `policy-select` | #2537 | observed 2026-11-16, source 40a2877e7 (under the old `open`; the port rule under its new name, `web`, not yet observed) | observed 2026-11-28, released v0.4.43 (macOS 27.2.1, Apple silicon; including `web` and `open` port rules) | n/a | n/a |
| `policy-builtins` | #3997 | not yet observed | not yet observed | partly observed 2026-11-24, Dev source d9abce139c (cloud: list, check, the default, web, locked, the widening notice, UDP) | not yet observed |
| `policy-project-file` | #2537, #4835 | not yet observed | observed 2026-11-28, released v0.4.43 (macOS 27.2.1, Apple silicon) | observed 2026-11-28, released v0.4.43 (cloud create refuses `network.policy` as local-only) | not yet observed |
| `policy-hosted` | #4000, #4211 | n/a | n/a | partly observed 2026-11-23, Dev source 42306388f8 (steps 1 to 5 and 8, and the enforcement half; step 6 not walked); the built-ins under their new names 2026-11-24, d9abce139c | not yet observed |
| `policy-dashboard` | #5114, #5116, #5117 | n/a | n/a | partly observed 2026-12-06, Dev source `273f744606` (`codewire/deploy` `8d098865e4`, post-#7187; `cw` v0.4.51): #5114 NP1 walked end-to-end with live SSE updates (no not-enforced warning with hosted egress on, empty state, create/allow/remove, `10.0.0.0/8` refusal, destination check matching `cw --cloud policy`, two-tab live SSE list refresh without reload in 258 ms and stale-revision conflict, live `Used by` count + hover/focus/tap popovers, delete refusal while attached -> move -> live delete, non-admin member read-only view); built-in `web` row (#6226), switched-off store (step 8), #5116 and #5117 not yet walked | not yet observed |
| `policy-protected` | #2537, #4000 | observed 2026-11-16, source 40a2877e7 | observed 2026-11-28, released v0.4.43 (macOS 27.2.1, Apple silicon) | observed 2026-11-24, Dev source 7862128013 (#4000 comment 137354) | not yet observed |
| `locked-refuses-managed-github` | #4926 | partly observed 2026-11-28, source f883f3a943 (synthetic-broker build, interception off: `open`, `locked`, both-hosts, `github.com`-only, live allow and back to `open` with no restart; platform-profile state and real private-repo clone not yet walked) | not yet observed | n/a | n/a |
| `egress-late-answer` | #4948 | not yet observed | not yet observed | n/a | n/a |
| `refusal-log` | #5058, #4000, #3997, #6205 | observed 2026-11-21, a build of 385cf721d9, c403fcf960 after a rebase onto main (the egress broker's rows; an intercepted host's rows, slice 2, not yet observed; the UDP rows not yet observed) | observed 2026-12-12, released v0.4.80 (`212e0a8e0b`, #6205: immediate 0s DNS, TCP, protected-address and `1.1.1.1:3478` UDP rows, `policy allow`, 1,100-name 1,000-row cap with `dropped` count, `getent` loop, live updates to `locked`/`web`/`open` with updated `→` steps, stop/restart; failure observed on v0.4.31; intercepted-host rows and older supervisor not walked) | no command yet (#4000) | no command yet (#4000) |
| `operator-refusal-signal` | #7479 | n/a | n/a | not yet observed | not yet observed |
| `refusal-in-environment` | #4015 | no command yet | no command yet | no command yet | no command yet |
| `refusal-readable` | #5057, #5058 | no command yet | no command yet | n/a | n/a |
| `learn-mode` | #4015 | after launch | after launch | after launch | after launch |
| `agent-vm-interception` | #3999 (#4809, #4884, #4812, #4887) | partly observed 2026-11-18, source 582326b40 (an API key; the smoke), and the first command after a start, 2026-11-25, source 569a5c7a53 (#6123) | partly observed: the first command after a start, 2026-11-25, source 3e020c3405 (#6123) | n/a | n/a |
| `agent-vm-platform-profile` | #4909 | not yet observed | no command yet | n/a | n/a |
| `agent-claude` | #3999, #4001 | no command yet | partly observed 2026-11-19, v0.4.24 | partly observed 2026-11-29, Dev source `5f93780a58` (`#6774`, after `8c68d9ecd4`): Claude Code 2.1.332 with real sign-in `claude-login` — `platform.claude.com:443` serves `Codewire hosted egress CA` leaf with `DNS:platform.claude.com`, `claude -p` answered `WALKOK`, backdated `expiresAt` refreshed via `POST /v1/oauth/token` and answered `REFRESHOK` with stable `cwp1_` placeholder and rotated marker (`expires_in=315360000`), non-marker `POST /v1/oauth/token` and `GET /oauth/authorize` refused `403`; `/status` and `/usage` not walked (#6197) | no command yet |
| `agent-codex` | #3999, #4001 | no command yet | partly observed 2026-11-19, source 8f3a2d502 | partly observed 2026-11-29, Dev source `8c68d9ecd4` (`codex-cli 0.160.0`: placeholder `auth.json`, `codex exec` `ok`, own refresh at `auth.openai.com/oauth/token` after backdated `last_refresh` answered locally with same placeholder and `provider_requests=0`, non-marker refresh and `/authorize` refused `403 invalid_request`; `/status`, routed origin and revoked refresh not walked; #6197) | no command yet |
| `agent-codex-websocket` | #3999 | no command yet | no command yet | n/a | n/a |
| `agent-claude-websocket` | #3999 | no command yet | no command yet | n/a | n/a |
| `agent-github` | #3999 | no command yet | partly observed 2026-11-19, v0.4.24 (read only) | n/a | n/a |
| `no-token-at-rest` | #3999 (#4897), #4001, #4002, #6194 | partly observed 2026-11-28 (released v0.4.43) and 2026-12-08 (released v0.4.63 / `838cb532fb`, post-#7272: retired `egress-intercept=off` ignored, `OPENAI_BASE_URL` unset with `cwp1_` OpenAI/Anthropic front-door swaps, user-owned login files preserved across stop/start, canary scan exit 0 across VM disks, checkpoint and logs, shape scan 0 real/canary provider tokens; real sign-ins not yet walked) | not yet observed | partly observed 2026-11-28 (Dev `af17223b15`, v0.4.43) and 2026-12-08 (Dev `77066b9dfb`, `codewire/deploy` `edf9feea`, v0.4.63: `hosted-interception-gate.sh` pass with `OPENAI_API_KEY` `cwp1_` + `OPENAI_BASE_URL` unset, user-owned login preservation across stop/start, in-Sandbox shape scan exit 0 across `4,593` files; real sign-ins not yet walked) | not yet observed |
| `agent-own-key` | #3999, #4001, #5215 | partly observed 2026-11-21 (main e62d4d033: `locked` Anthropic swap & refusal, #5555), 2026-11-25 (main 2974028837: unselected host public CA, selection-change bind/unbind, `credential_conflict`), and 2026-12-06 (released v0.4.51 / 6b480610b3, post-#6481: `api.openai.com` stand-in `403 selected_credential_only`, own key/no-cred forwarded under `open` & `403 name_not_allowed` under `locked`, live custom policy allow/rm on running VM; `claude -p` under `locked` with real sign-in not yet walked) | no command yet | partly observed 2026-11-25 (Dev source 2974028837: selected/unselected host CA and selection change) and 2026-12-06 (Dev source 132d0f4a20, `codewire/deploy` `2bfc93b5`, post-#6478: `api.openai.com` front door refuses stand-in, own key and no-cred `403 selected_credential_only` while `OPENAI_BASE_URL` loopback swaps the synthetic key; #5215) | no command yet |
| `agent-fail-closed` | #3999, #4001 | partly observed 2026-11-19, source 911a51f01 (the ended front door shown) and 2026-11-18, source 582326b40 (the smoke) | no command yet | no command yet | no command yet |
| `agent-switch-off` | #3999, #4002 | retired (#4002, #7272) | retired (#4002, #7272) | n/a | n/a |
| `local-vm-disk-cleared` | #6277 | observed 2026-11-25, source a76dad14ba (#6277) | partly observed 2026-11-25, source c6470caabd: off then on, the scans and the flags (#6277) | n/a | n/a |
| `agent-hosted` | #4001, #4002 | n/a | n/a | partly observed 2026-11-29 (Dev `5f93780a58`: `platform.claude.com:443` leaf and Claude Code managed refresh, #6197; live profile edit #6736), 2026-12-01 (Dev `609828ede5`: joined front-door 120 s idle end and recovery, #4963), and 2026-12-08 (Dev `77066b9dfb`, `codewire/deploy` `edf9feea`, `cw v0.4.63`: `hosted-interception-gate.sh` pass including post-#7272/#7296 `OPENAI_API_KEY` `cwp1_` placeholder with `OPENAI_BASE_URL` unset and `api.openai.com` TLS front-door swap, `cw exec`/`cw run` parity, user-owned login preservation across stop/start, and in-Sandbox shape scan exit 0; live real-token `claude -p`/`codex exec` turns not yet walked) | no command yet |
| `hosted-enforcement` | #4000, #6111 | n/a | n/a | partly observed 2026-11-23, Dev source 42306388f8 (`cw info` on a selected and a changed revision and on `locked`), 2026-11-24, Dev source d9abce139c (a lockdown not applied fails closed), 2026-12-06, Dev source 0b06869b4d (#5565: `locked` blocks API/dashboard/preview from inside with one-line `cw` refusal and refusal-log counts while outside `cw exec`/`shell` work; custom policy allowing `codewire-dev.sh` restores inside `cw ls`), and 2026-12-16, Dev source `eaee81ed6c` (`codewire/deploy` `eeb2aa3c`, #6111: isolated scratch-Pod `lockdown_not_applied` refusal and recovery in `cw info` and dashboard Sandbox details, plus stopped `UNCONFIRMED`; running `UNCONFIRMED` not forced on shared Dev nodes) | not yet observed |
| `opt-in-outbound-udp` | #6844 | not yet observed | not yet observed | not yet observed | not yet observed |
| `policy-deny` | #5456 | not yet observed | not yet observed | n/a | n/a |
| `cred-profile-live-change` | #5798 | not yet observed | not yet observed | not yet observed | not yet observed |

#2537's status comment of 2026-10-24 records an earlier host walk of
`policy-select` (select at create and update, and a live edit across two VMs).
It names no source commit, so it is not carried here as an observation; walk
it again and record it in this file.

## Before the walk

- Record `cw version` with every observation. A local VM runs the runtime of
  the `cw` that started it: run `cw setup --local`, and stop and start an
  existing VM after an upgrade.
- A Linux local VM needs an x86_64 KVM host. A macOS local VM needs an Apple
  Silicon Mac. Record which.
- Give `cw` a throwaway `HOME` for everything except the agent steps, so the
  walk never touches the walker's own sign-in or policies.
- The agent steps need a real provider login. That is the owner's own Claude
  or ChatGPT sign-in, connected by the owner. Prepare everything else first
  and ask once for that step. Never print, copy or record a token; the proofs
  below read shapes and labels, not values.
- Record the agent's own version with every agent observation. An
  environment runs the agents' newest release, not the image's version
  (#4946): on first real use the image's `claude` installs Claude Code's own
  self-updating build in the home, and `PATH` prefers it from then on. The
  image's version (`images/workspace/agents/package.json`) is where an
  environment starts, and the fallback when that install cannot run. Until
  that first use, `claude --version` answers from the image's copy; after
  it, from the build that runs. `cw doctor` does not show either yet (#4946).
- Run `cw create --local` from an empty directory made for the walk. A
  create takes the directory it runs in as the VM's workspace and shares it
  live, read and write, so a walk started in a checkout hands that checkout
  to the VM.
- Use names that mark the walk (`egress-walk`, `egress-walk-policy`) and
  remove them at the end.

## `policy-select`: choose what a local VM may reach

Issue: #2537. Code: `crates/codewire-egress-policy`,
`crates/codewire-egress-broker`. User docs:
`apps/docs/zola/content/secrets/egress.md`.

- **Entry points:** `cw --local policy create | list | allow | rm | check |
  delete`; `cw create --local --policy REF`; `cw update ENV --policy REF`;
  `cw info ENV`.
- **States to exercise:**
  - the built-ins `open` (the default), `web` and `locked`
    (`policy-builtins` walks what each allows);
  - a policy made from `locked` that allows two names, one a wildcard;
  - a VM created with `--policy`, and a running VM moved with `cw update`;
  - an edit to a policy two running VMs select: an allow, then a removal;
  - deleting a policy a VM still selects.
- **Driving it:**

  ```sh
  cw --local policy list
  cw --local policy create egress-walk-policy --allow 'example.com,*.example.org'
  cw --local policy check egress-walk-policy example.com:443
  cw --local policy check egress-walk-policy example.net:443
  cw create --local --name egress-walk --policy egress-walk-policy -y
  cw --local info egress-walk
  cw --local exec --in egress-walk -- curl -sS -o /dev/null -w '%{http_code}\n' https://example.com/
  cw --local exec --in egress-walk -- curl -sS -m 10 https://example.net/
  cw --local policy allow egress-walk-policy example.net
  cw --local exec --in egress-walk -- curl -sS -o /dev/null -w '%{http_code}\n' https://example.net/
  cw --local policy rm egress-walk-policy example.net
  cw --local update egress-walk --policy locked
  cw --local policy delete egress-walk-policy
  ```

- **Proof:**
  - `check` prints `Allowed` for the first name and
    `Refused: … (name not allowed)` for the second;
  - `cw info` names the policy and its revision;
  - the first `curl` prints `200`; the second fails within a second, not
    after its 10 s limit;
  - after `allow`, the same `curl` prints `200` with no restart, and
    `cw policy allow` names the VMs that now enforce the edit;
  - after `rm`, an open connection to the removed name ends, and one to the
    still-allowed name stays open;
  - after `update --policy locked`, every outbound connection is refused;
  - `delete` is refused while a VM selects the policy, and succeeds after.
- **Gotchas:**
  - A policy allows names. The broker dials only an address it resolved for
    an allowed name, so a raw IP address is refused unless a rule covers it.
  - `web` allows TCP 22, 80 and 443 only. Under `web` a refusal on another
    port is the port rule, not the name. `open` allows every TCP port. Not
    yet observed under the new name: the walk below saw this rule under the
    old `open`.
  - In the VM a refused name fails as a lookup (`curl: (6) Could not resolve
    host`), and a refused address or port as a connection (`curl: (7) Failed
    to connect`), each within milliseconds. Neither is a DNS or network
    outage.
  - A wildcard does not cover its own apex: `*.example.org` allows
    `www.example.org` and refuses `example.org`.
  - `locked` still lets a selected model credential reach its own provider
    (#5215); `agent-own-key` walks it.
- **Observed:** Linux local VM (x86_64, KVM), 2026-11-16, `cw` 0.1.0 built
  from 40a2877e7 with the runtime built from the same commit, in a throwaway
  `HOME`:
  - `policy list` shows `open` and `locked`; `policy create` from
    `example.com,*.example.org` reports revision 1; `policy check` allows
    `example.com:443` and `www.example.org:443`, and refuses
    `example.net:443` and `example.org:443` with `(name not allowed)`, and
    `example.com:8443` under `open` with `(port not allowed)`;
  - a VM created with `--policy`: `cw info` shows `egress-walk-policy · rev
    1`; `curl` to `example.com` printed `200`; to `example.net` it failed in
    2 ms with a failed lookup;
  - `policy allow … example.net` reported revision 2 and `Enforced now in:
    egress-walk`, and the same `curl` printed `200` with no restart (the
    VM's generation stayed 1);
  - with a second VM on the policy and a TLS connection held open to
    `example.net` and to `example.com` in each: `policy rm … example.net`
    reported `Enforced now in: egress-walk, egress-walk-2`, and in both VMs
    the connection to `example.net` had ended and the one to `example.com`
    still answered `200`; allowing the name again was enforced in both;
  - `cw update … --policy locked` on the running VM: `cw info` shows
    `locked`, and `example.com`, `example.net` and the address `1.1.1.1`
    were each refused within 3 ms while the other VM still reached
    `example.com`; `--policy open` served both names again with no restart;
  - failure states: `cw update … --policy` and `cw create --local --policy`
    with a name that does not exist are refused (`no local network policy is
    named …`), the update leaving the VM on its policy and the create
    stopping at "Preparing sources" with nothing created; `policy delete` is
    refused while a VM selects the policy, naming that VM, and succeeds once
    none does.
  - This walk predates #3997. Its `open` is the old one, which allowed TCP
    22, 80 and 443 only, so `example.com:8443` was refused under it. That
    rule is `web` now, and the rename is not yet observed
    (`policy-builtins`).
  - macOS local VM (Apple silicon, macOS 27.2.1), 2026-11-28, released `cw`
    v0.4.43 (runtime `5905b31b7a35`), in a throwaway `HOME` (all scratch VMs
    and policies removed by exact name afterwards):
    - `policy list` showed `open`, `web` and `locked` and the UDP line;
      `policy create` from `example.com,*.example.org` reported revision 1;
      `policy check` allowed `example.com:443`, `www.example.org:443`,
      `example.com:8443` under `open` and `example.com:443` under `web`, and
      refused `example.org:443` and `example.net:443` with `(name not
      allowed)` and `example.com:8443` under `web` with `(port not allowed)`;
    - a VM created with `--policy`: `cw info` showed `egress-walk-policy ·
      rev 1`; `curl` to `example.com` printed `200`; to `example.net` it
      failed within 1 ms with `curl: (6)`;
    - `policy allow … example.net` reported revision 2 and `Enforced now in:
      egress-walk`, and the same `curl` printed `200` with no restart
      (generation stayed 1);
    - with a second VM on the policy and TLS keep-alive connections held open
      to `example.net` and `example.com` in each: `policy rm … example.net`
      reported revision 3 and `Enforced now in: egress-walk, egress-walk-2`,
      and in both VMs the connection to `example.net` ended (`EOF`) while the
      one to `example.com` still answered `HTTP/1.1 200 OK`; re-allowing
      `example.net` (revision 4) was enforced in both;
    - `cw update … --policy locked` on the running VM: `cw info` showed
      `locked`, and `example.com`, `example.net` and `1.1.1.1` were each
      refused within 1 ms while the second VM still reached `example.com`;
      `--policy web` served `example.com:443` (`200`) and refused
      `example.com:8443` within 1 ms (`curl: (7)`); `--policy open` printed
      the widening notice and served both names again with no restart;
    - failure states: `cw update … --policy` and `cw create --local --policy`
      with a nonexistent name were refused (`no local network policy is named
      …`), the update leaving the VM on `locked` and the create stopping at
      "Preparing sources" with nothing created; `policy delete` was refused
      while VMs selected the policy, naming them, and succeeded once none
      did.

## `policy-builtins`: the built-ins `open`, `web` and `locked`, and the default

Issue: #3997. `SPEC.md` "Networking and egress" defines the three built-ins
and the default, and "Hosted enforcement status" the two states a policy that
isn't enforced can read.

- **Entry points:** `cw --local policy list` and `cw --cloud policy list`;
  `cw policy check`; `cw info ENV`; a create with no `--policy`; the
  dashboard's Network policies page and a Sandbox's Network access.
- **States to exercise:**
  - a local VM and a hosted Sandbox created with no `--policy`;
  - the same on `web`;
  - a local VM and a hosted Sandbox that selected `open` before the rename,
    read again after it;
  - a local VM that selected the user's own policy named `web` before the
    rename, read again after it;
  - a UDP send other than DNS, from a local VM and from a hosted Sandbox
    with hosted egress on;
  - a hosted Sandbox on a deployment with hosted egress off;
  - a hosted Sandbox with hosted egress on and no fresh report, such as one
    whose node's `cw-egress` has been gone for over 15 minutes.
- **Driving it:** on a local VM, with `cw` and its runtime from the source
  under test:

  ```sh
  cw --local policy list
  cw --local policy check open example.com:8443
  cw --local policy check web example.com:8443
  cw --local policy check web example.com:443
  cw create --local --name egress-walk -y
  cw --local info egress-walk
  cw --local exec --in egress-walk -- curl -sS -m 5 http://example.com:8443/
  cw --local exec --in egress-walk -- python3 -c 'import socket; socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"walk", ("1.1.1.1", 123))'
  cw --local update egress-walk --policy web
  cw --local exec --in egress-walk -- curl -sS -m 5 http://example.com:8443/
  cw --local policy log egress-walk
  ```

  For the old selection, create a VM with `--policy open` from a release
  before the rename, then upgrade as "Before the walk" says, and read
  `cw --local info` and `cw --local policy log` after the same `curl`. For a
  hosted Sandbox, the same with `cw --cloud policy list`,
  `cw --cloud create --name builtins-walk`, `cw info builtins-walk` and
  `cw update builtins-walk --policy web`, on a deployment with hosted egress
  off and on one with it on.
- **Proof:**
  - `policy list` shows `open`, `web` and `locked` as built in, each with
    what it allows, and says that UDP other than DNS is blocked. So does the
    dashboard's Network policies page;
  - `check` allows `example.com:8443` under `open` and refuses it under
    `web` with `(port not allowed)`; both allow `example.com:443`;
  - a Sandbox created with no `--policy` shows `open (default)` in
    `cw info` and on its page. A local VM shows `open`: its store can't
    tell the default from a selection. Neither shows `hosted-default`;
  - under `open` the `curl` to port 8443 leaves no row in the refusal log;
    a timeout there is the server's, not a refusal. Under `web` it fails at
    once with `curl: (7)` and leaves a `port not allowed` row;
  - on a local VM the UDP send leaves a `udp` row in the refusal log under
    every policy. A hosted Sandbox's refusal log has no command yet
    (#4000);
  - an old `open` selection reads `open` in `cw info`, with no
    `(default)`, and the `curl` to port 8443 leaves no row: it now allows
    every TCP port;
  - `cw info` for any selection of `open`, and for every local VM on `open`,
    says "open now allows every public TCP port; select web to keep 22, 80
    and 443." beside the policy line, as do `cw update ENV --policy open`
    and a hosted create with `--policy open`. `cw info` for a Sandbox on
    `open (default)` doesn't, and `--output json` never does;
  - a VM that selected the user's own `web` still shows `web · rev N` in
    `cw info`, with no line about `open`, and its own rules apply, not the
    built-in's; `cw --local policy list` marks the policy and asks for a new
    name;
  - a protected address is refused under `open` and `web` alike, as in
    `policy-protected`;
  - with hosted egress off, `cw info` says "Network policy NAME isn't
    enforced on this deployment: outbound connections are not restricted.",
    the status reads `NOT_ENFORCED`, and `cw --cloud policy` and the
    dashboard say policies are not enforced on this deployment;
  - with hosted egress on, no command or page says policies are not
    enforced. A Sandbox with no fresh report reads `UNCONFIRMED`, and
    `cw info` says "We can't confirm network policy NAME is applied to this
    environment right now.";
  - `--output json` carries `not_enforced` and `unconfirmed` for the two
    states.
- **Gotchas:**
  - Widening an old `open` selection to every TCP port is the owner's call
    (#3997). Read it as the expected result, not a regression.
  - Under `open` no TCP connection is refused for its port.
  - A UDP send gets no answer either way, so only the refusal log shows it
    was refused.
- **Observed:** on Dev, 2026-11-24, Dev source d9abce139c, with `cw` built
  from #6224, as the Dev smoke identity (#4000 comment 138001, section 1):
  - `cw --cloud policy ls` listed `open` (built-in, the default, any TCP
    port), `web` (TCP 22, 80 and 443) and `locked`, and "UDP other than DNS
    is blocked under every policy.";
  - `check open example.com:8443` allowed it, and `check web
    example.com:8443` refused it `(port not allowed)`;
  - a Sandbox created with no policy read `open (default) · enforced`, and
    reached ports 443, 8080 and 2222. Under `web` only 443 answered, and
    8080 and 2222 could not connect (curl exit 7). Under `locked` the
    terminal worked, and `example.com` got no answer for its name (curl
    exit 6);
  - under `web`, a UDP datagram to 1.1.1.1:53 got no answer (a python3
    socket with a 3 s timeout);
  - an explicit `--policy open` printed the widening line, and `cw info`
    showed it as a Notice.

  Not yet observed: local VMs, the dashboard (#6226), an old `open`
  selection read after the upgrade, and the two enforcement sentences.

## `policy-project-file`: `codewire.yaml` names a policy

Issue: #2537 step C, pull request #4835.

- **Entry points:** `network: { policy: REF }` in `codewire.yaml`, read by
  `cw create --local`.
- **States to exercise:**
  - the file names a policy and no flag is given;
  - the file names one policy and `--policy` names another;
  - the file tries to define a rule (an `allow` key);
  - the file names a policy that does not exist;
  - the same file given to `cw --cloud create`.
- **Driving it:** create a VM from a directory whose `codewire.yaml` names
  `egress-walk-policy`, and read `cw info`; repeat with `--policy locked`,
  with an `allow` rule key, with a policy name that does not exist, and with
  `cw --cloud create`.
- **Proof:**
  - with no flag, the create's review and its result both show the file's
    policy and that it came from `codewire.yaml`, and `cw info` shows it;
  - with a flag, both show the flag's policy and that it came from
    `--policy`;
  - a rule key is refused before anything is created, naming the key;
  - a cloud create refuses the file's policy by name, as local-only, until
    the cloud command of `policy-hosted` exists. It is never silently
    ignored.
- **Gotchas:** the file is read at create. Editing it later does not change a
  running VM; `cw update ENV --policy REF` does.
- **Observed:**
  - macOS local VM (Apple silicon, macOS 27.2.1), 2026-11-28, released `cw`
    v0.4.43 (runtime `5905b31b7a35`), in a throwaway `HOME`:
    - `codewire.yaml` naming `egress-walk-policy` with no flag: create showed
      `Policy: egress-walk-policy (codewire.yaml)`, `cw info` showed
      `egress-walk-policy · rev 4`, `curl` to `example.com` printed `200` and
      `example.org` failed within 1 ms (`curl: (6)`);
    - the same directory with `--policy locked`: create showed `Policy:
      locked (--policy)`, `cw info` showed `locked`, and `example.com` failed
      within 1 ms (`curl: (6)`);
    - `codewire.yaml` with `network.allow`: refused before anything was
      created (``network.allow: unknown field `allow`, expected one of
      policy``);
    - `codewire.yaml` naming a policy that does not exist: create showed
      `Policy: no-such-policy (codewire.yaml)` and stopped at "Preparing
      sources" (`no local network policy is named no-such-policy`) with
      nothing created.
  - Dev, 2026-11-28, released `cw` v0.4.43: `cw --cloud create` from a
    directory whose `codewire.yaml` carried `network: { policy: open }` was
    refused before anything was created (`network.policy is local-only and is
    not supported by platform placement`).
  - Not yet observed: Linux local VM.

## `policy-hosted`: an organization's policies for hosted Sandboxes

Issue: #4000. The store and its API merged with #4211, behind a switch.

- **Entry points:** `cw --cloud policy create | list | allow | rm | check |
  delete`, and `--policy` on `cw --cloud create` and `cw update`. `cw info`
  shows the Sandbox's policy and revision. The dashboard has no page for
  this yet.
- **States to exercise:**
  - an organization policy created, edited and selected at create;
  - a running Sandbox moved to another policy;
  - a member of another organization trying to read or select it;
  - deleting a policy a Sandbox selects;
  - a deployment with the store switched off;
  - a Sandbox on `locked`, reached by its owner;
  - the default when nothing is selected, `open` (DNS and any TCP port
    through the broker; other UDP blocked), shown as `open (default)`
    (#3997, `policy-builtins`).
- **Driving it,** as a member of an organization whose deployment has the
  store switched on (Kind's overlay does; Dev once
  `CODEWIRE_PLATFORM_NETWORK_POLICIES_ENABLED` is set):
  1. `cw --cloud policy create walk-docs --allow docs.rs:443` makes revision
     1 from `locked`, the default base. `cw --cloud policy ls` lists it with
     its revision and rules; with `--output json` each policy also has its
     digest and its reference, `platform:id:…`. On a deployment with
     hosted egress off, each of these commands' text ends with one stderr
     line saying network policies aren't enforced on this deployment
     (create, allow and rm start it with "Stored."), and `check`'s JSON says
     `"enforced": false`. With hosted egress on there is no such line (#3997;
     not yet observed under this rule).
  2. `cw --cloud create --policy walk-docs --name policy-walk` selects it at
     create. With hosted egress off, `cw info policy-walk` shows `walk-docs ·
     rev 1` and that it isn't enforced on this deployment, and the create
     prints one notice on stderr, never in `--output json`: "Network policy
     walk-docs isn't enforced on this deployment: outbound connections are
     not restricted." A create without `--policy` prints none (#3997; not
     yet observed in these words). If the server doesn't record the
     selection, the create says so instead.
  3. `cw --cloud policy allow walk-docs crates.io:443` makes revision 2.
     `cw --cloud policy check walk-docs crates.io` says it is allowed, and
     by which rule. `cw info policy-walk` shows revision 2 desired.
  4. `cw update policy-walk --policy locked` moves the running Sandbox to a
     built-in policy.
  5. `cw --cloud policy delete walk-docs` while a Sandbox selects it is
     refused, naming the Sandbox. After step 4 it deletes.
  6. As a member of another organization: `cw --cloud policy ls` does not
     list it, and `cw --cloud create --policy walk-docs` is refused as not
     found.
  7. A server with the store switched off answers each command in the
     user's terms, not with an RPC error.
  8. `cw --local policy ls` never shows `walk-docs`: the same name in both
     stores is two policies.
- **Proof:**
  - steps 1 to 8 as written, with `--output json` where a step names it;
  - a destination the policy allows answers, and one it does not fails at
    once. This half is `hosted-enforcement`'s, once `cw-egress` enforces;
  - an edit reaches a running Sandbox with no restart and ends the
    connections the new revision refuses;
  - the status of `hosted-enforcement` shows the revision the Sandbox
    enforces;
  - another organization's member can neither read nor select the
    policy;
  - a Sandbox on `locked` stays reachable from outside: `cw shell`,
    `cw exec`, SSH, its published previews, its page in the dashboard and
    its Mesh network keep working. Every connection the workload opens is
    refused, including Codewire's own API, dashboard and previews (see
    `hosted-enforcement`).
- **Gotchas:** a hosted policy is stored on the platform, a local one on the
  host. The same name in both is two policies.
- **Observed:**
  - on a local Kind cluster, 2026-11-16 (#4000): steps 1 to 8 as they
    read then, with the "not enforced" line on every command that's meant
    to show it. That line did not yet depend on whether the deployment enforces
    policies; the rule of #3997 is not yet observed;
  - on Dev, 2026-11-23, Dev source 42306388f8, as the Dev smoke identity,
    with hosted egress and the store on (#4000 comment 135597, with every
    command and its output). The Sandbox `policy-walk` and the
    policy `walk-docs` were removed by name afterwards.
    - **Step 1:** `walk-docs` rev 1 allows `docs.rs:443`. The JSON carries
      its digest and its reference, `platform:id:…`.
    - **Step 2:** `cw info` read `NetworkPolicy: walk-docs · rev 1 ·
      enforces rev 1` and `Egress: enforced`.
    - **Enforcement, from inside the Sandbox:**
      - `https://docs.rs` answered 200;
      - `crates.io` and `example.com` didn't resolve (curl exit 6);
      - `docs.rs` on port 80 was refused at once (curl exit 7).
    - **Step 3:** `allow walk-docs crates.io:443` made rev 2, and
      `check` named the rule. `cw info` read `enforces rev 2` within about
      5 s, with no restart, and `https://crates.io` then answered while
      `example.com` stayed refused.
    - **Step 4:** `--policy locked` read `locked · enforced` within 3 s. The
      terminal kept working, and `docs.rs` and `crates.io` were then
      refused.
    - **Step 5:** deleting `walk-docs` while `policy-walk` selected it was
      refused, naming the Sandbox. After a move to `locked` it deleted.
    - **Step 8:** `cw --local policy ls` never showed `walk-docs`.
  - **Found on Dev:** the client still prints that hosted Sandboxes don't
    enforce network policies yet, on `policy create`, `allow`, `ls` and
    `check` (`"enforced": false, "enforcement": "not_available"`), and on
    create ("is not enforced yet: this environment's outbound connections
    are not restricted"). On Dev that is false; #3997's wording replaces it.
  - **Not walked on Dev:**
    - step 6 needs a member of another organization, and the walk has one
      identity;
    - step 7 needs the store off;
    - an edit ending an open connection the new revision refuses;
    - refusals in `cw policy log`, which wait for the audit log (#6189).

## `policy-dashboard`: an organization's policies in the dashboard

Issues: #5114 (the Network policies page), #5116 (Network access on a
Sandbox), #5117 (what was refused, with a one-step Allow). `SPEC.md`
"Networking and egress" defines it. The store and its rules are
`policy-hosted`'s; this step proves the dashboard shows and changes the same
policies.

- **Entry points:** Network policies in the organization's navigation;
  Network access on a Sandbox's page; the network policy field on the
  Sandbox create form.
- **States to exercise:**
  - an organization with no policies of its own: the built-ins `open`,
    `web` and `locked`, "No policies yet" and Create policy;
  - a deployment with hosted egress off, and one with it on;
  - a policy created from `locked` with two destinations, one a wildcard,
    then a destination added and one removed;
  - a protected range typed as a destination;
  - two browsers editing the same policy, the second saving after the first;
  - the "Used by" number on a policy that 12 Sandboxes select, opened by
    hover, by keyboard focus and by a tap;
  - a member who is not an owner or admin;
  - deleting a policy a Sandbox selects;
  - a deployment with the store switched off;
  - the list failing to load;
  - Network access on a running Sandbox, on a stopped one, and a policy
    changed there (#5116);
  - a refused destination allowed from its row (#5117).
- **Driving it:** on the retained Kind cluster (its overlay switches the store
  on), signed in as an organization owner, then as a member, in two browser
  windows:
  1. Open Network policies. It shows `open`, `web` and `locked` as built
     in, and "No policies yet". With hosted egress off it says outbound
     connections are not restricted on this deployment. With hosted egress
     on it says that UDP other than DNS is blocked, and nothing about
     policies not being enforced (#3997).
  2. Create policy `walk-dash` from `locked`, allowing `docs.rs` on 443 and
     `*.crates.io` on the default ports. Add `crates.io` on 443, then remove
     `docs.rs`. Type `10.0.0.0/8` as a destination.
  3. In the second window, add a destination to `walk-dash` and save. Then
     save a different one in the first window, which has not reloaded.
  4. Check `static.crates.io:443` and `pypi.org:443` with Check a
     destination.
  5. Create 12 Sandboxes with `cw --cloud create --policy walk-dash`, then
     hover, focus and tap the number under Used by.
  6. Delete `walk-dash`, then move the Sandboxes to `locked` with
     `cw update NAME --policy locked` and delete it again.
  7. Sign in as a member and open the page.
  8. Turn the store off on the deployment and open the page.
- **Proof:**
  - every revision and rule the page shows matches `cw --cloud policy ls
    --output json` at the same moment;
  - step 2 makes revisions 1 to 3 and refuses the range with "The range
    includes protected addresses", without making a revision;
  - in step 3 the first window's list updated without a reload when the
    second saved, and its own save says another revision was saved first and
    keeps the unsaved destination;
  - step 4 shows Allowed by `*.crates.io` and Refused with "name not
    allowed", as `cw --cloud policy check` does;
  - in step 5 the cell reads `12`, and hover, focus and tap each list 10
    Sandboxes by name, then "and 2 more", and a link to `walk-dash`'s page,
    which lists all 12;
  - step 6 is refused, naming the Sandboxes, and succeeds after the move;
  - a member reads every policy and sees no Create, edit or Delete;
  - a Sandbox that selects nothing shows `open (default)` under Network
    access, never `hosted-default`;
  - with the store off the page says network policies aren't available on
    this deployment, and no RPC error;
  - no page makes a request without a live event or a user action.
- **Gotchas:**
  - The page shows only the organization's store. A policy made with
    `cw --local policy` never appears, even under the same name.
  - With hosted egress off, every Sandbox reads as not enforced on this
    deployment. With it on, a Sandbox with no fresh report reads as
    unconfirmed. Neither is a failure of the page.
- **Observed:**
  - on a local Kind profile (`cw-netui`), 2026-11-17, the dashboard built
    from #5114's pull request (NP1), as the seeded owner and member:
    - step 1: the built-ins, "No policies yet", the not-enforced notice and
      the `cw` line under Create;
    - step 2: `10.0.0.0/8:443` refused with "the range includes protected
      addresses", keeping the input; `walk-dash` created at revision 1 and
      revision 2 after allowing `*.crates.io` with the default ports;
    - step 3: a save over a newer revision said revision 3 was saved first
      and kept the typed destination. The other window updating without a
      reload waits for the live event (#4762);
    - step 4: `static.crates.io:443` allowed "when the name answers public
      addresses", and `pypi.org:443` refused "(name not allowed)";
    - step 5: with 12 synthetic hosted environment rows seeded into the
      profile's database in place of real Sandboxes, the cell read `12`;
      hover and keyboard focus at 1280 and a tap at 390 each listed ten names
      and "and 2 more";
    - step 6: delete refused, naming the Sandboxes;
    - step 7: the member saw no Create, Allow, Remove or Delete;
  - on Dev, 2026-12-06, Dev source `273f744606` (`codewire/deploy`
    `8d098865e4`, promote-dev #98300, post-#7187), with `cw` v0.4.51, using
    synthetic Dev accounts (two Chromium contexts as the owner of the
    synthetic billing-rehearsal organization and one Chromium context as the
    non-admin member of the synthetic personal-walk organization; all scratch
    policies, Sandboxes and sessions removed and verified empty afterwards):
    - step 1: Network policies opened with `aria-current="page"`, `/_events/live`
      connected (`HTTP 200`), built-ins `open` and `locked` listed, "No
      policies yet" empty state shown, and zero not-enforced warning banners
      (hosted egress is on);
    - step 2: created `walk-dash-1796550394` from `locked` with `docs.rs:443`
      (rev 1), allowed `*.crates.io` on default ports `22, 80, 443` (rev 2),
      allowed `crates.io:443` (rev 3), removed `docs.rs` (rev 4), and submitted
      `10.0.0.0/8:443` which was refused (`HTTP 422`, `invalid allow target:
      the range includes protected addresses`), keeping `10.0.0.0/8` in the
      input and staying at rev 4;
    - step 4: checked `static.crates.io:443` (`Allowed by
      walk-dash-1796550394 rev 4, when the name answers public addresses`) and
      `pypi.org:443` (`Refused by walk-dash-1796550394 rev 4 (name not
      allowed)`), matching `cw --cloud policy ls --output json` and `cw
      --cloud policy check`;
    - step 3: with window 1 idle on the list page at rev 4, zero fragment
      requests occurred over a 3 s idle window; when window 2 allowed
      `github.com:443` (rev 5), window 1 updated live via SSE (`network_policy`
      -> `/_fragments/network-policies`) to rev 5 + `github.com (443)` in
      258 ms without reloading, matching `cw --cloud policy ls --output json`.
      On the detail page, window 1 stayed at rev 5 while window 2 saved
      `example.com:443` (rev 6); window 1's save of `rust-lang.org:443` was
      refused (`HTTP 422`, `Revision 6 was saved while you were editing, so
      your change is not saved yet. Review revision 6 and try again.`), keeping
      `rust-lang.org` in the input and leaving CLI at rev 6;
    - step 5: creating scratch Sandbox `walk-dash-sb-1796550394` with
      `--policy walk-dash-1796550394` updated window 1's `Used by` cell live
      from `0` to `1` without a reload; hover (1280), keyboard focus (1280) and
      tap (390) each opened the popover listing `walk-dash-sb-1796550394` (the
      12-Sandbox "and 2 more" overflow was not repeated on Dev beyond Kind);
    - step 6: deleting `walk-dash-1796550394` while attached was refused
      (`HTTP 422`, `walk-dash-1796550394 is selected by
      walk-dash-sb-1796550394; select another policy for them first`);
      `cw --cloud update walk-dash-sb-1796550394 --policy locked` updated
      window 1 live without a reload (`walk-dash-1796550394`: `1 -> 0`,
      `locked`: `0 -> 1`); deleting `walk-dash-1796550394` then succeeded
      (`Policy deleted.`) and updated window 1 live to "No policies yet"
      without a reload;
    - step 7: the non-admin member saw "Owners and admins change them.", the
      built-ins, zero not-enforced warnings, and no Create policy button or
      dialog;
    - cleanup: `cw --cloud rm walk-dash-sb-1796550394 -y` exited 0; post-walk
      `cw --cloud policy ls --output json` and `cw --cloud ls --output json`
      both returned `[]`, and every synthetic browser and CLI session ended.
  - not yet observed: step 8 (Dev and the Kind overlay switch the store on),
    Network access on a Sandbox (#5116), refusals (#5117) and Production;
  - not yet observed under #3997: step 1 with `web` listed and `open (default)`
    (#6226), and the not-enforced banner with hosted egress off on Dev. The
    2026-12-06 Dev walk confirmed the not-enforced banner stays hidden when
    hosted egress is on (#6843).

## `policy-protected`: addresses no policy can allow

Issues: #2537, #4000.

- **Entry points:** every policy, on every placement.
- **States to exercise:** a loopback address, a private address, a
  link-local and metadata address, the host's own address (local), another
  Sandbox's address and the cluster's service addresses (hosted), each tried
  under `open` and under a policy that names it.
- **Driving it:** on a local VM:

  ```sh
  cw --local policy check open 192.168.1.10:443
  cw --local exec --in egress-walk -- curl -sS -m 10 http://169.254.169.254/
  ```

  Hosted, from a scratch Sandbox on a deployment with hosted egress on:

  ```sh
  cw --cloud policy check open 169.254.169.254:80
  cw --cloud policy create walk-names --allow '169.254.169.254,192.168.1.10'
  cw --cloud exec --in egress-walk -- curl -sS -m 10 http://169.254.169.254/
  ```

  Also try another Sandbox's Pod address, and a name that answers only
  loopback (`localtest.me`) under a policy that allows it. Loopback inside a
  hosted VM is the guest's own, so `check` covers it.
- **Proof:** `check` prints `Refused: … (protected address)`; the `curl`
  fails at once; a policy cannot name a protected address (`policy create
  --allow` refuses it: `the range includes protected addresses`), and
  allowing a name that answers only protected addresses does not make it
  reachable.
- **Gotchas:** a user's own tailnet ([own-tailnet.md](own-tailnet.md)) reaches
  private addresses inside its tunnel. That is not a way round this step.
  `tailscaled` does send UDP to peers' advertised endpoints, private ones
  included. Each of those sends is refused, as every UDP send but DNS to the
  environment's resolver is, and recorded as `udp_not_carried`, on a local VM
  in `cw --local policy log` (not yet observed). A
  name that resolves only to protected addresses is refused as
  a name. Do not read that as a DNS outage. `policy check` reports such a
  name as `Allowed … when the name answers public addresses`: it judges the
  rule, not what the name resolves to.
- **Observed:** Linux local VM (x86_64, KVM), 2026-11-16, `cw` 0.1.0 built
  from 40a2877e7 with the runtime built from the same commit:
  - `policy check open` refused `192.168.1.10:443`, `127.0.0.1:443` and
    `169.254.169.254:80`, each with `(protected address)`;
  - from the VM under `open`, `169.254.169.254`, `192.168.1.10`, `10.0.0.1`
    and the host's own address (ports 80 and 22) were each refused within 3
    ms;
  - `policy create --allow '169.254.169.254,192.168.1.10'` was refused, so
    no policy named them;
  - a name that answers only loopback (`localtest.me`) failed in the VM as
    a lookup, under `open` and again from a VM whose policy allowed the name.
  - Dev, 2026-11-24, Dev source 7862128013, as the Dev smoke identity, with
    hosted egress and the store on (#4000 comment 137354, every command and
    its output):
    - `cw --cloud policy check open` refused `127.0.0.1:443`,
      `192.168.1.10:443`, `10.44.0.1:443`, `169.254.169.254:80` and
      `10.92.0.1:80`, each with `(protected address)`;
    - `policy create --allow '169.254.169.254,192.168.1.10'` was refused:
      `the range includes protected addresses`;
    - from the Sandbox under the default, another Sandbox's Pod address
      (ports 7777 and 22) and `169.254.169.254` were each refused within
      2 ms, and `localtest.me` didn't resolve;
    - under a policy allowing `localtest.me:80`, enforced at rev 1,
      `localtest.me` still got no answer, and the other Sandbox's address
      was still refused;
    - the same refusals held with hosted egress switched off and the broker
      settings kept (#6070's proof, #6070 comment 137297).
  - macOS local VM (Apple silicon, macOS 27.2.1), 2026-11-28, released `cw`
    v0.4.43 (runtime `5905b31b7a35`), in a throwaway `HOME`:
    - `policy check open` refused `192.168.1.10:443`, `127.0.0.1:443` and
      `169.254.169.254:80`, each with `(protected address)`;
    - `policy create --allow '169.254.169.254,192.168.1.10'` was refused
      (`the range includes protected addresses`);
    - from the VM under `open`, `169.254.169.254`, `192.168.1.10`, `10.0.0.1`
      and the host's own address (ports 80 and 22) were each refused within
      1 ms (`curl: (7)`);
    - `localtest.me` failed as a lookup (`curl: (6)`) under `open` and again
      from the VM after switching it to a policy allowing `localtest.me`
      (whose `policy check` printed `Allowed: localtest.me:80 … when the name
      answers public addresses`).

## `locked-refuses-managed-github`: a policy that does not allow GitHub refuses the managed credential

Issue: #4926. `docs/dev/LINUX-LOCAL-VMS.md`, "Network policies", states the
rule.

- **Entry points:** `git` and `gh` in a local VM whose profile has a GitHub
  connection, with interception off, so requests take the credential route on
  the host. With interception on, the same rule is part of the GitHub step
  of #3999.
- **States to exercise:**
  - `open`;
  - `locked`;
  - a stored policy that allows `github.com` and `api.github.com` on 443;
  - a stored policy that allows `github.com` only;
  - a change from `open` to `locked` and back while the VM runs;
  - a local VM on a platform profile.
- **Driving it:** with `OWNER/PRIVATE` a private repository the connection
  reaches, on the host and then in the VM:

  ```sh
  cw update team --policy locked
  git clone https://github.com/OWNER/PRIVATE.git    # in the VM
  gh api user                                       # in the VM
  cw update team --policy open
  git clone https://github.com/OWNER/PRIVATE.git    # in the VM
  ```

- **Proof:**
  - under `locked`, the clone and `gh api user` fail with a message that
    names the network policy and the two hosts to allow, and the credential
    broker's log shows the refusal and no lease;
  - with rules for both hosts, both work; with a rule for `github.com` only,
    both are refused;
  - after the change to `locked` on a running VM the next request is
    refused, and after the change back the next one works, with no restart;
  - under `open`, nothing differs from before the fix;
  - on a platform profile the results are the same.
- **Gotchas:**
  - Both hosts must be allowed. Git needs only `github.com`, but one answer
    for both keeps `git` and `gh` from disagreeing.
  - Only a rule that names the hosts counts. A rule for an address range
    that happens to hold GitHub's addresses does not, so the credential is
    refused.
  - The refusal is about the managed credential. Under a policy that allows
    GitHub, a user's own token goes through the VM's network as before.
  - Hosted Sandboxes do not apply network policies yet, so this step is local
    only.
- **Observed:**
  - **Linux local VM:** partly observed 2026-11-28 on an x86_64 KVM host with
    `cw 0.1.0` built from `main` at `f883f3a943`
    (`cw-local-credential-broker-smoke`, `local-broker-synthetic-smoke`
    feature) and the `v0.4.43` Linux local VM runtime (`a69838cd3530`), in an
    isolated throwaway `HOME` with `egress-intercept` set to `off` (loopback
    route), binding a synthetic GitHub credential (`synthetic-smoke`) and a
    generated SSH key in profile `gh-4926` on VM `gh-4926`:
    - Across all six live policy transitions on the running VM,
      `/proc/sys/kernel/random/boot_id` stayed
      `7503a236-9210-4b74-ad18-605560cbac4c` (`Generation: 1`, zero restarts).
    - Under initial `open`, `gh api user` exited `0`
      (`{"id":1,"login":"synthetic-smoke"}`); `git ls-remote` passed the
      policy check and reached the synthetic broker upstream (HTTP `502`
      because the synthetic transport does not mock `git-upload-pack`, not a
      `403` policy refusal).
    - After live `cw --local update gh-4926 --policy locked`, both
      `gh api user` (exit `1`, HTTP `403`) and `git ls-remote` (exit `128`,
      HTTP `403`) were refused before any lease with
      `network_policy_refuses_github`: *"This environment's network policy
      does not allow GitHub, so Codewire's GitHub connection is not used here.
      To use it, select a network policy that allows github.com and
      api.github.com on port 443."*
    - After live `cw --local update gh-4926 --policy gh-both`
      (`github.com:443` and `api.github.com:443`), `gh api user` exited `0`
      (`synthetic-smoke`) and `git ls-remote` passed the policy check again.
    - After live `cw --local update gh-4926 --policy gh-only`
      (`github.com:443` only), both `gh api user` and `git ls-remote` were
      refused HTTP `403` with the same `network_policy_refuses_github`
      message.
    - After live `cw --local policy allow gh-only api.github.com:443` (rev 2,
      `Enforced now in: gh-4926`), `gh api user` exited `0`
      (`synthetic-smoke`) and `git ls-remote` passed the policy check again.
    - After live `cw --local update gh-4926 --policy open`, `gh api user`
      exited `0` (`synthetic-smoke`), with `boot_id` unchanged.
    - Log check: `credentials-v1/logs/brokers.log` recorded six
      `broker_spawned` and `broker_ready` pairs (one per boot and live policy
      transition), confirming broker replacement on each switch; the broker's
      own refusal log line did not reach `brokers.log`, `supervisor.log` or
      `runner-*.log` (the local broker does not install a log subscriber to
      `brokers.log`).
    - All scratch VMs, policies and credentials were removed by exact name.
    - Not yet observed: a local VM on a platform profile, a real `git clone`
      against a live private GitHub repository, and macOS local VM.

## `egress-late-answer`: a late answer refuses only its own request

Issues: #4948, #4965.

- **Entry points:** every lookup and connection a local VM makes;
  `cw --local info` and `cw doctor` while the broker is late.
- **States to exercise:**
  - the egress broker paused for longer than the network worker's 8 s
    deadline while a lookup waits, then while a connection waits;
  - the broker resumed, then paused for good.
- **Driving it:** on the host, take the VM's ID from `cw --local info`, find
  its broker's process ID by its exact arguments, and pause and resume it:

  ```sh
  cw --local info egress-walk
  ps -axo pid=,args= | grep -F -- "__native-egress-broker --environment-id ID"
  kill -STOP PID
  cw --local exec --in egress-walk -- sh -c 'time getent hosts example.com'
  kill -CONT PID
  cw --local exec --in egress-walk -- getent hosts example.com
  cw --local exec --in egress-walk -- curl -sS -o /dev/null -w '%{http_code}\n' https://example.com/
  cw --local info egress-walk
  ```

  Then the same with `curl` in place of `getent` while the broker is paused.
- **Proof:**
  - while the broker is paused, each lookup and connection fails after the
    8 s deadline instead of hanging, and nothing is reached;
  - while the broker is paused, after the first refused request, `cw info`
    shows `Egress: unavailable for …`, naming the egress broker as past its
    deadline and `cw --local stop` then `cw --local start` as what restarts
    it. `cw doctor` names the VM the same way;
  - after `kill -CONT`, the next lookup answers, `curl` prints `200`, and
    `cw info` reads `running` with no egress line, with no restart;
  - paused for good, requests keep failing, the VM stays `running`, and the
    time in the egress line grows;
  - the same count feeds the refusal log (#3999).
- **Gotchas:** the guest's resolver retries a failed lookup, so `getent`'s
  total time is a multiple of the deadline.
- **Observed:** not yet observed.

## `refusal-log`: the owner sees what was refused, and why

Issues: #5058 (local), #4000 (hosted). `SPEC.md` "Networking and egress"
defines it; the reasons are those of "Refusals an agent or a person can read"
in `docs/dev/SECRETS-AND-CREDENTIALS.md`.

- **Entry points:** `cw --local policy log ENV`, with `--output json`; one
  line in `cw --local info ENV`. A hosted Sandbox's `cw --cloud policy log`
  is #4000's, with no command yet.
- **States to exercise:**
  - a running VM that refused nothing;
  - one refusal of each egress reason: a name not allowed, a port not
    allowed, an address not allowed, a protected address, a name that
    answers only protected addresses (refused at the lookup), an expired
    lease, a connection to an intercepted host whose front door is gone
    (`intercept_unavailable`), and UDP other than DNS to the environment's
    resolver: a lookup sent to another server and a datagram to a public
    address (`udp_not_carried`, not yet observed);
  - a VM in learn mode (#4015, once it exists), which shows only refusals;
  - a request refused on an intercepted host: no credential selected for
    the provider (the credential broker's), a path the route doesn't serve
    (the front door's own), and a request without the placeholder that the
    policy refuses (`name_not_allowed`);
  - the same destination refused many times, and more destinations than
    the log keeps;
  - a name the workload builds to carry a terminal escape sequence;
  - the one-step allow from the log's next step, under a policy of yours and
    under the built-in `locked`, and none under `web` or `open`;
  - a stopped VM, a restarted VM, and a supervisor older than the command.
- **Driving it:** on the host, with a released `cw` or one built from the
  source under test, and a throwaway `HOME`:

  ```sh
  cw --local policy create walk-log --allow example.com:443
  cw create --local --name walk-log --policy walk-log --yes
  cw --local policy log walk-log
  cw exec --in walk-log -- sh -c 'curl -sS -m 5 https://example.org/ ; curl -sS -m 5 http://example.com:8080/ ; curl -sS -m 5 http://169.254.169.254/ ; true'
  cw exec --in walk-log -- sh -c 'for i in 1 2 3 4 5; do curl -sS -m 5 http://example.com:8080/ ; done ; true'
  cw exec --in walk-log -- sh -c 'timeout 10 nslookup example.com 8.8.8.8 ; bash -c "echo stun > /dev/udp/1.1.1.1/3478" ; true'
  cw --local policy log walk-log
  cw --local policy log walk-log --output json
  cw --local info walk-log
  ```

  Then follow the log's `→` line and run the refused request again. For an
  intercepted host's rows, use a VM with interception on, as in
  `agent-claude`, and send a request without the placeholder and one to a
  path the route doesn't serve. Stop and start the VM and read the log again.
  The interception smoke (#5046) asserts an `intercept_unavailable` row and an
  intercepted host's row through `--output json`.
- **Proof:**
  - nothing refused: `Nothing refused since walk-log started.`, exit 0;
  - each refusal is one row, `DESTINATION PROTOCOL PORT REASON POLICY COUNT
    FIRST LAST`: the name, or the address where no name leads to it; a
    refused lookup reads `dns` with `-` for the port; the reason in words,
    the raw reason, so a protected address reads `protected address`; the
    policy it was last refused under as `cw info` names it (`walk-log · rev
    1`), or `-` for a reason on an intercepted host the policy didn't
    decide; relative times;
  - an intercepted host's row names the route's bound host, even when the
    request's `Host` header named another, and a path the route doesn't
    serve is a row with no path in it;
  - five refusals of one destination are one row with a count of 5 (6 with
    the first);
  - UDP other than DNS to the resolver (not yet observed): `nslookup` waits
    out its timeout with no answer, and the log has a `udp` row for
    `8.8.8.8` port 53 and one for `1.1.1.1` port 3478, each `UDP not
    carried`, with no `→` step, since no rule carries UDP. Recording them
    is best effort and never delays a connection: a datagram sent again
    while the broker is still recording the last one to the same
    destination is not counted, as a retransmitted connection attempt
    isn't, and neither is one sent while the broker is admitting a
    connection;
  - the rows are most recently seen first; at a terminal the table fits its
    width, the policy column giving way first and an address never cut, and
    piped it is whole;
  - the last line is one `→` step for the most recent refusal a rule can
    allow: `→ cw --local policy allow walk-log example.com:8080`, or under
    `locked` `→ cw --local policy create NAME --from locked --allow
    example.com:8080`. A protected or credential reason gets no `→` line,
    and neither does `web` or `open`: `create` can't start from either,
    and a policy from `locked` would drop the ports they allow;
  - after the allow, the same request is no longer refused, its row's count
    doesn't grow, and the log offers no `→` step for a row refused under an
    older revision of the policy;
  - JSON holds every row with its destination, address (`null` when none),
    port (`null` for `dns`), protocol (`tcp`, `udp` or `dns`),
    the raw reason code, `source` (`network` or `credentials`), the policy's
    name and revision, the first and last time in RFC 3339, and the count;
    beside the rows, `dropped`, the number of rows dropped since the VM
    started, and `rejected`, the number of the front door's reports or
    rows the runner rejected; and nothing on stdout but that;
  - `cw --local info walk-log` shows how many requests were refused since
    it started and when the last was, naming `cw --local policy log
    walk-log` in the same line;
  - no row or JSON value holds a path, a header, a body, a placeholder or a
    credential;
  - a lookup of a name holding an escape sequence (`printf` with `\033`
    inside the name) is refused by the guest's network stack before the
    broker sees it, so it leaves no row and the terminal is unchanged; the
    broker's own check, which keeps such a name as `(a name cw won't
    show)`, is proven by its tests;
  - past 1,000 rows (a loop over 1,100 refused names), the log keeps 1,000
    and says it dropped the least recently seen;
  - a stopped VM: `There's no refusal log while walk-log isn't running`
    with `→ cw --local start walk-log`, exit 1; after a start the log is
    empty;
  - an older supervisor: `your local VMs run on an older cw's supervisor,
    which has no refusal log`, naming `cw upgrade --vms`, as `cw ssh` does
    for its own feature.
- **Gotchas:**
  - a refused connection and an unreachable one look the same from inside
    the environment; only the log tells them apart;
  - the guest's resolver retries a refused lookup, so one `curl` can count
    more than once;
  - the log is in memory and lasts one run of the VM, so read it before a
    stop.
- **Observed:** Linux local VM, 2026-11-21, `cw` and the local runtime built
  from 385cf721d9 (c403fcf960 after a rebase onto main), in the local-smoke isolation (private `HOME` and Secret
  Service), VM and policy `walk-log` (`--allow example.com:443`, from
  `locked`), both removed afterwards:
  - before anything was sent: `Nothing refused since walk-log started.`;
  - after `curl` to `https://example.org/`, `http://example.com:8080/` five
    more times, and `http://169.254.169.254/`: three rows, most recently
    seen first; `example.com tcp 8080 port not allowed walk-log · rev 1`
    with a count of 6, `example.org dns - name not allowed` with 2 (the
    resolver's retry), `169.254.169.254 tcp 80 protected address` with 1;
    `→ cw --local policy allow walk-log example.com:8080`;
  - piped, the table was whole; at 70 and 60 columns only the policy column
    was cut, and the address stayed whole;
  - `--output json`: the three rows with `address` `null` and `port` `null`
    for the `dns` row, the raw reasons, `source` `network`, and `dropped` 0;
  - `cw --local info walk-log`: a `Refused:` line, `9 requests since the
    VM started, the last 1s ago`, naming `cw --local policy log walk-log`;
  - after the allow, the request was no longer refused (it timed out: nothing
    listens on example.com:8080), the row's count stayed 6, and no `→` step
    was offered;
  - stopped: `✗ There's no refusal log while walk-log isn't running` and
    `→ cw --local start walk-log`, exit 1; after a start, empty again.
  - Not walked here: an intercepted host's rows (slice 2), more than
    1,000 rows, an older supervisor, learn mode (#4015), and the interception
    smoke's assertion (#5046).
  - macOS 27.2.1 `arm64` (Apple silicon, Virtualization.framework), 2026-12-12,
    in an isolated scratch `HOME` (`local_credential_store = "file"`) with
    released `cw v0.4.80` (`212e0a8e0bdab0f4e0002f18f0cde89dd1ba829d`, signed
    macOS local VM runtime `7ef6661af8d5`), VM `walk-log` (ID
    `d4d2b52d-7800-4da8-8078-367491f83efe`) and policy `walk-log` (`--allow
    example.com:443`), both removed afterwards (fixing the v0.4.31 base
    failures recorded on #6205 where TCP rows arrived ~25 s late, 1,100 lookups
    left 1 row with `dropped: 0`, and post-update `locked` / `open` refusals
    were missing):
    - before anything was sent: `Nothing refused since walk-log started.`;
    - immediately (`0s` wait) after `curl` to `https://example.org/`, six times
      to `http://example.com:8080/`, and once to `http://169.254.169.254/`:
      `cw --local policy log walk-log` showed `169.254.169.254 tcp 80 protected
      address` (`count=1`, `0s ago`), `example.com tcp 8080 port not allowed`
      (`count=6`, `0s ago`), `example.org.localdomain` and `example.org`
      `dns - name not allowed` (`count=2` each, `0s ago`), and
      `→ cw --local policy allow walk-log example.com:8080`; `--output json`
      returned all four rows (`dropped: 0`, `rejected: 0`, `address`/`port`
      `null` on `dns` rows); and `cw --local info walk-log` immediately reported
      `Refused: 11 requests since the VM started, the last 0s ago; \`cw --local
      policy log walk-log\` lists them`;
    - after `cw --local policy allow walk-log example.com:8080` (`rev 2`), a
      repeat `curl` to `http://example.com:8080/` was not refused (`count`
      stayed `6`) and no `→` line was offered for the older revision;
    - after 1,100 distinct refused lookups (`n0.walk-overflow.example` through
      `n1099.walk-overflow.example`), `--output json` immediately returned
      `1,000` rows (`n1099` down to `n600`, most-recently-seen first) with
      `dropped: 1204` and `rejected: 0`, and text output printed `1204 rows
      seen least recently were dropped; the log keeps the 1,000 seen last.`; a
      `getent hosts` loop over 50 distinct names under `locked` likewise
      immediately recorded all 100 rows (`g49` down to `g0` and
      `.localdomain`);
    - live policy updates flushed and recorded post-update rows immediately:
      under `cw update --local walk-log --policy locked --yes`, `curl
      https://example.com/` immediately added `example.com` /
      `example.com.localdomain` `dns - name not allowed locked` (`0s ago`) with
      `→ cw --local policy create NAME --from locked --allow
      example.com.localdomain`; under `--policy web`, `curl
      https://example.com:8443/` and `bash -c 'echo stun >
      /dev/udp/1.1.1.1/3478'` immediately added `1.1.1.1 udp 3478 UDP not
      carried web` (`count=1`, `0s ago`) and `example.com tcp 8443 port not
      allowed web` (`count=1`, `0s ago`) with no `→` line; and under `--policy
      open`, `curl http://169.254.169.254/` immediately added `169.254.169.254
      tcp 80 protected address open` (`count=1`, `0s ago`) with no `→` line;
    - stopped (`cw --local stop walk-log`): `cw --local policy log walk-log`
      exited `1` with `✗ There's no refusal log while walk-log isn't running`
      and `→ cw --local start walk-log`; restarted (`cw --local start
      walk-log`), `cw --local policy log walk-log` printed `Nothing refused
      since walk-log started.`;
    - not walked on macOS here: an intercepted host's rows, an older supervisor,
      and learn mode (#4015).

## `operator-refusal-signal`: an operator is told when a Sandbox's egress is refused

Issue: #7479. `SPEC.md` "Boundary signals" defines it.

- **Entry points:** none for a user. The operator reads orchestration's
  metrics, its log, and the Sandbox Pod's log, through the deployment's own
  log and metrics pipeline.
- **States to exercise:**
  - a `standard` Sandbox that refused nothing;
  - a protected address refused through the daemon's stream: an ordinary
    `curl` from the workload to `169.254.169.254`;
  - a name refused by the Sandbox's policy (`name_not_allowed`), which is
    counted but writes no line;
  - a protected address refused at the Pod's own broker: the same dial,
    sent as root in the VM from the guest's `eth0` so it bypasses the
    daemon's stream;
  - a raw UDP datagram sent from the guest's `eth0` (`udp_not_carried` at
    the Pod's broker), and a packet sent out `eth0` with a spoofed source
    address (`spoofed_source` at the Pod's network worker);
  - the same raw dial repeated many times within 10 s;
  - an unbound warm member's report, which orchestration doesn't store.
- **Driving it:** on Dev, from a scratch Sandbox with the default policy:

  ```sh
  cw --cloud exec --in signal-walk -- curl -sS -m 5 http://169.254.169.254/
  cw --cloud exec --in signal-walk -- curl -sS -m 5 https://not-allowed.example/
  cw --cloud exec --in signal-walk -- docker run --rm --network host \
    curlimages/curl -sS -m 5 --interface eth0 http://169.254.169.254/
  ```

  Then run the raw dial in a loop of 100. Read
  `codewire_egress_refusals_total`, orchestration's log and the Sandbox
  Pod's log for the minute around each step.
- **Proof:**
  - the counter rose by the refused count under `protected_address` and
    `tcp` for the first step, and under `name_not_allowed` for the second;
  - orchestration wrote one `egress protected-address refusals stored`
    line for the first step, naming the environment, and none for the
    second;
  - the Pod's log has one `standard runtime: egress-refusal` line with
    `"reason":"protected_address"` and `"transport":"tcp"` for the raw
    dial, `"reason":"udp_not_carried"` and `"transport":"udp"` for the raw
    UDP datagram, `"reason":"spoofed_source"` for the spoofed packet, and
    for the loop at most one line per reason and transport in each 10 s,
    whose counts add up to 100;
  - no line or label carries `169.254.169.254`, a port, a name or any text
    the workload sent;
  - nothing was written for the Sandbox that refused nothing.
- **Gotchas:** the raw dial needs root in the VM, which privileged
  Docker-in-Docker gives. Without `--interface eth0` the dial takes the
  workload's ordinary route through the daemon's stream, and only the first
  proof moves. At VM start and checkpoint restore, the guest daemon's own
  lockdown self-check probes `eth0` once over TCP (`address_not_allowed`,
  `"count":1`) and once over UDP (`udp_not_carried`, `"count":1`) before
  serving; an idle Sandbox writes nothing thereafter.
- **Observed:** on Dev, 2026-12-11, Dev source b670c688db (#7479 comment
  162991):
  - `codewire_egress_refusals_total` rose to `1` under `protected_address` and
    `tcp` with one `egress protected-address refusals stored` `WARN` line for
    the metadata dial, and to `4` under `name_not_allowed` and `dns` with no
    line for `not-allowed.example`;
  - raw `eth0` probes wrote `standard runtime: egress-refusal` lines with
    `"count":1` for `protected_address`/`tcp`, `udp_not_carried`/`udp` and
    `spoofed_source`/`udp`, and the 100-dial loop within one 10 s interval
    wrote one line with `"count":100`;
  - no metric label or log line carried an address, port or hostname, operator
    alerts forwarded through Alertmanager to ntfy, and exact-name cleanup
    removed the scratch Sandbox and its Pod.

## `refusal-in-environment`: an agent finds out why a connection failed

Issue: #4015.

- **Entry points:** a command inside the environment that lists this
  environment's recent refusals (command to be named in #4015), and a managed
  note in the agents' instruction files telling them to run it after a
  connection error.
- **States to exercise:**
  - no refusals (an empty list reads as empty);
  - a refused name, then the list;
  - a refusal of a protected address;
  - an agent trying to change the policy or the list from inside;
  - a restored VM checkpoint.
- **Driving it:** no command yet (#4015).
- **Proof:**
  - after a refused connection, Claude Code finds the cause with the
    command, as its note tells it to;
  - a protected refusal reads as an ordinary "not allowed", so the list
    never reveals which names or addresses are protected;
  - nothing inside the environment can change the policy or the list;
  - after a restore, the list holds only the restored environment's own
    refusals.
- **Gotchas:** the owner's `cw policy log` shows the full reason. The two
  views differ on purpose.
- **Observed:** not yet observed.

## `refusal-readable`: a refused request says why, in words a person can read

Issues: #5057, #5058. The list is in `docs/dev/SECRETS-AND-CREDENTIALS.md`,
"Refusals an agent or a person can read".

- **Entry points:** an agent's request on an intercepted host, in a local VM
  with interception on, as in `agent-claude` and `agent-codex`.
- **States to exercise:**
  - answered: the credential revoked while the agent runs (`cw credentials
    --local revoke NAME`), its slot emptied (`cw credentials --local
    --profile P unset anthropic`), a credential needing reconnect, the
    placeholder sent beside an API key, a path the route doesn't serve, the
    broker unreachable for a moment;
  - refused at the connection: a host the policy refuses, a port it refuses,
    a protected address.
- **Driving it:** no command yet (#5057). Run `claude -p "hi"` and
  `codex exec 'Reply ok.'` in each state, and `curl -si` the same URLs to see
  the status, headers and body.
- **Proof:**
  - after the revoke, Claude Code shows "Codewire: the Anthropic credential
    this environment uses was revoked." and "Fix: in a local VM, run `cw
    credentials --local list` on the computer that runs it; in a hosted
    Sandbox, run `cw credentials --cloud list` wherever you're signed in to
    Codewire; then connect it again"; `curl` shows 403, `Codewire-Refusal: credential_revoked` and the
    same text. Record what Codex prints for the same refusal;
  - each other answered state reads as its row in the list, with its reason
    in the header;
  - no body names the credential, the profile, an id, an email or an account,
    and a canary sent in the request never comes back;
  - a refused host or port, and a protected address, get no answer from
    Codewire: the agent reports a failed connection, and the reason shows
    only in the guest's refusal list (#4015) and the owner's `cw policy log`
    (#5058), the protected one as plain `address_not_allowed`;
  - `cw policy log` names the same reason as the header for every answered
    refusal.
- **Hosted Sandbox:** the same list holds once #4001's switch is on, with the
  `--cloud` fix lines; not yet observed there either.
- **Observed:** not yet observed.

## `learn-mode`: record what an environment reaches, then lock it

Issue: #4015. **After launch.** Nothing here gates the launch walk.

- **Entry points:** a learn switch for an environment and `cw policy lock
  ENV` (#4015). No command yet.
- **States to exercise, when it is built:** a VM that learned during a
  package install; the proposed policy with known registries ticked and
  unknown hosts unticked; locking it.
- **Driving it:** no command yet (#4015).
- **Proof:** locking applies the proposed policy, and a host that was not
  ticked is refused afterwards.
- **Gotchas:** a compromised dependency's host appears in the proposal like
  any other. The proposal is a list to read, not a recommendation.
- **Observed:** not yet observed.

## `agent-vm-interception`: a local VM boots with interception on

Issue: #3999. Its pieces: the per-host switch, the certificate authority and
the placeholders in the VM's seed (#4809), the front door process and its
pairing (#4884), placeholder delivery (#4812, #4887). The local Claude
sign-in it uses is #4798, whose walk is the credentials journey that pull
request adds.

- **Entry points:** `cw create --local` or `cw start` as usual, for a VM
  with a selected credential: interception is on by default. Nothing inside
  the VM turns it on or off.
- **States to exercise:**
  - the switch on, with a Claude credential selected: an API key, and the
    owner's Claude sign-in;
  - the switch on with no agent credential selected;
  - an image that sets its own `NODE_EXTRA_CA_CERTS`;
  - an image with no system certificate bundle;
  - the credential profile changed, then a stop and start;
  - a VM checkpoint restored in place, and one restored after the switch
    changed;
  - a local VM whose credentials come from the platform rather than the
    local store;
  - a VM started while a credential authority older than boot secrets is
    still running;
  - the front door unable to start, and the credential broker never
    connecting to it.
- **Driving it:** no command yet (#3999). With the switch on and the VM
  started:

  ```sh
  cw --local exec --in egress-walk -- sh -c 'printenv NODE_EXTRA_CA_CERTS'
  cw --local exec --in egress-walk -- sh -c 'printenv REQUESTS_CA_BUNDLE'
  cw --local exec --in egress-walk -- sh -c 'env | grep -c -E "^(ANTHROPIC|OPENAI)_BASE_URL=" || true'
  cw --local exec --in egress-walk -- sh -c 'env | grep -E "^(SSL_CERT_FILE|CURL_CA_BUNDLE|GIT_SSL_CAINFO)=" || true'
  ```

- **Proof:**
  - the switch is read once at each boot; the boot's recorded state, the
    supervisor's log and `cw --local info` all say whether interception was
    on. With it on, `cw --local info` shows `placeholders only: agents never
    hold your tokens` on the line under its `Credentials` row, and so do the
    start and create results; `--output json` carries
    `"interception": {"state": "intercepted"}` (#4912). With the switch set
    to `off`, the line names the file that turned it off, and the JSON says
    `{"state": "off"}`;
  - **the guest trusts the boot's certificate authority, from the seed**
    (#4809, #4884, #7611). With the switch on, the boot's seed carries the
    authority's certificate, the guest publishes it as a read-only file,
    `NODE_EXTRA_CA_CERTS` names that file, and `REQUESTS_CA_BUNDLE` names the
    published trust bundle (`/run/codewire-host/ca-certificates.crt`) so Python
    `requests` / `certifi` workloads trust the front door without setting
    `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, or `GIT_SSL_CAINFO`. When a user adds or
    removes a CA via `update-ca-certificates` after boot, the daemon refreshes
    the published bundle so Python `requests` trusts both user-added CAs and
    the front door; an explicit image, project, or command `REQUESTS_CA_BUNDLE`
    is kept (not yet observed). The authority belongs to this boot alone, and
    its key exists only in the front door process's memory, never on a disk and
    never in the VM;
  - an image's own `NODE_EXTRA_CA_CERTS` is kept, and the boot log says
    Codewire set none. No other certificate variable is set, and the image's
    system bundle is not written or mounted over;
  - the VM holds a placeholder for each selected Claude credential (it
    begins `cwp1_`) in place of the token, and no base-URL variable. With an
    API key or a subscription token selected, the placeholder is the value
    of the one variable the agent reads; with a sign-in, it is the access
    token of Claude Code's login file;
  - the front door is running and connected to the credential broker before
    the VM reports started. If it cannot start, or the broker does not
    connect within the limit, the start fails with the reason; it never
    reports started with requests left hanging;
  - a create or start returns once the guest holds each agent login its
    profile delivers, waiting at most 10 s, so the first agent command run
    straight after it finds its login and never says `Not logged in`
    (#6123);
  - a VM whose credentials come from the platform, against an authority
    that does not join the platform's front-door session or predates boot
    secrets, is refused, never started without interception (#6280): the
    start fails with `platform_placeholders_unsupported` and the step to
    stop the local VMs so cw replaces the credential service, the
    supervisor's log has the skip and a `platform_seed_refused` line, and
    no VM starts, so no login file is written. Observed on macOS on
    2026-11-26 (before #6607 added the step) and on Linux on 2026-12-16
    with a walk-only stand-in for the older authority: `cw create --local`
    refused at `"Starting the VM"` with
    `create_platform_placeholders_unsupported` plus the plain-language
    reason and step to stop local VMs so cw replaces the credential
    service, `supervisor.log` recorded `egress_intercept generation=1
    skipped=platform_credentials` and `platform_seed_refused generation=1
    reason=platform_placeholders_unsupported status=none`, and
    `engine/vms` remained empty. Against a current authority it intercepts
    through the delegation, on Linux and macOS alike (#4909, #6191,
    `agent-vm-platform-profile`);
  - **only the boot's pairing secret pairs a credential broker with the
    front door** (#3999). The runner mints it for the boot and keeps it in
    memory; the credential authority hands it to each broker, successors
    included, on an inherited descriptor. It is never in the seed, a file, an
    argument, the environment or a log, and the daemon token, which the VM
    knows, is refused;
  - a VM started while a credential authority older than boot secrets runs
    starts without interception, as with the switch off, and the
    supervisor's log gives the reason
    (`skipped=authority_predates_boot_secrets`). `cw --local info` says no
    placeholders because the credential service running is from an earlier
    cw, and to stop the local VMs so cw replaces it, then start this one
    (`"reason": "credential_service_outdated"`). It never reports
    interception on when its broker could not pair;
  - **a restore with interception on at both ends is allowed, and the
    restored boot trusts its own new authority** (#4809, #4884). The trust
    files are replaced from the restored boot's seed before the workload
    thaws. The placeholders are unchanged, because they derive from the
    environment and its credential binding, not from a boot (#4812). An
    agent started after the restore works. An agent process that was already
    running at the checkpoint loaded the earlier authority when it started,
    so its next request to an intercepted host fails with a TLS error until
    that process is restarted;
  - a restore after the switch changed, on to off or off to on, is refused
    and says that a stop and start applies the switch (#4809);
  - after the profile changes and the VM is stopped and started, the VM
    holds the new credential's placeholder and the old one no longer works.
- **Gotchas:**
  - The placeholder is tied to the environment and to its credential
    profile's revision, not to a boot. A fork is another environment: it
    gets other placeholders, and its running agents must restart.
  - With the switch on and no agent credential selected, nothing is
    intercepted and the VM is as with the switch off, except that
    `cw --local info` shows `no placeholders: none are selected` under its
    `Credentials` row (`"reason": "no_credentials"`).
  - With the switch on and only a GitHub sign-in selected, a front door
    runs for GitHub's two hosts and `cw --local info` shows `intercepted`
    (#4001), on a local profile and, through the platform, on a platform
    profile. A boot whose GitHub selection gets no placeholder (no GitHub
    grant) runs no front door, and `cw --local info` shows `no placeholders:
    none of its credentials is intercepted yet`
    (`"reason": "nothing_to_intercept"`), never `intercepted` (#5670).
  - Known limit, tracked on #3999: a restore gives the VM a new certificate
    authority, and a running process cannot reload the one it trusts. Agents
    that were running at the checkpoint must be restarted after a restore
    before they reach an intercepted host again.
  - macOS: the front door confines itself with a Seatbelt profile that
    denies everything (no file, no new socket, no process), where Linux
    uses Landlock and seccomp (#4916). The walk is the same on both; a Mac
    boot with the switch on is not yet observed.
- **Observed:** partly. Linux local VM (x86_64, KVM), 2026-11-18, by the
  native local smoke's interception mode
  (`scripts/ci/verify/smoke-native-local-environment.sh
  --managed-credential-broker --egress-interception
  --egress-interception-renewals 2`, synthetic credentials and a synthetic
  provider), host `cw`, credential broker and guest runtime built from
  582326b40, which is `main` at aa729bf8d plus the smoke's own change; the
  run is recorded on #3999. An earlier run, 2026-11-16 at bb379db0e, saw
  the same. With the switch on and an Anthropic API key selected: the boot's
  recorded state
  and the supervisor's log say interception is on, and the runner's log
  records the front door paired; the guest trusts the boot's authority
  through `NODE_EXTRA_CA_CERTS` and holds only its placeholder; a request
  carrying the placeholder is served with the stored key, which comes back
  redacted; the placeholder beside another credential is refused; the key
  is in the memory of none of the runner, the packet worker, the egress
  broker and the front door; and after a stop and start the VM holds the
  same placeholder and is served again. Not yet observed: the owner's
  Claude sign-in, the other states above, and any run on macOS.

  What `cw` shows (#4912), Linux local VM (x86_64, KVM), 2026-11-20, by the
  same smoke with and without `--egress-interception`. The tree was `main`
  at 6557aa7e8 with #5512, the `smoke-credential-claude` step and this
  change on top; the host `cw`, the helpers and the workspace image were
  built from it. Both runs passed whole.
  - With the switch on, at each of the two boots: `cw --local info
    --output json` carried `"interception": {"state": "intercepted"}`, and
    the text had `placeholders only: agents never hold your tokens` under
    its `Credentials` row.
  - With the front door killed: `{"state": "lost"}` and `! agents can't
    reach their providers; restart the VM` under the row, with the VM
    still running.
  - With the switch off: `{"state": "off"}` and nothing under the row.
  - The other three states are proved by unit tests only: credentials from
    the platform, none selected, and an older credential service.

  The first agent command after a start (#6123), Linux local VM (x86_64,
  KVM), 2026-11-25. The host `cw` was the featured synthetic-sign-in build,
  and it and the guest runtime were built from `main` at 569a5c7a53. The
  walk used a scratch `HOME` and the file store, with synthetic Claude and
  Codex sign-ins in one local profile. The first command, run with no wait
  after `cw --local create` and after each of two `cw --local start`s (16 s
  each), found both Claude's and Codex's login files. `claude -p` never said
  `Not logged in`: it sent its signed-in requests, which the featured
  build's model fixture refused, since it serves only the smoke's own probe.

  The same on macOS (Apple silicon), 2026-11-25. The `cw` (featured build)
  and the guest runtime were built from `main` at 3e020c3405, with a scratch
  `HOME` and a throwaway keychain. In each of three stop and start cycles
  (7.6, 8.1 and 8.0 s), the first command found both login files, written
  before it began by the guest clock. `claude -p` never said `Not logged
  in`. It ended with the fixture's `API Error: 502 Codewire: Anthropic
  couldn't be reached; try again.`

## `agent-vm-platform-profile`: a local VM on a platform profile is intercepted through the delegation

Issue: #4909. The front door's session crosses the owner-local delegation
channel to the platform's broker, by the same mechanism as the hosted relay
(#4001). The rules are in `docs/dev/SECRETS-AND-CREDENTIALS.md`, "Front-door
session through a relay".

- **Entry points:** the per-host switch for local VMs, then `cw create
  --local` or `cw start` for a VM whose credential profile is a platform
  profile. Nothing inside the VM turns interception on.
- **States to exercise:**
  - a Claude sign-in and a Codex login, both from the platform profile;
  - an Anthropic API key and GitHub from the platform profile, whose
    placeholders the seed carries from the platform (#4001, #6270),
    and the profile changed while the VM runs, then the VM restarted;
  - a token forced to expire mid-session;
  - the platform credential revoked, then selected again;
  - a front door from another boot or VM asking for this VM's tokens;
  - the relay replaced by its successor (a new delegation epoch) while an
    agent session runs, with a request in flight and a long streamed
    response;
  - the front door killed while an agent runs;
  - an agent idle for more than two minutes, then a request;
  - the switch off.
- **Driving it:** on a Linux host with a `cw` built from #4909's change,
  signed in to Dev, with the switch on and the VM's credential profile on
  the platform: start the VM, then run a Claude Code prompt, `/usage` and
  the plan, and a Codex task.
- **Proof:**
  - the VM starts with interception on: its recorded state says so, and the
    supervisor's log has no `skipped=platform_credentials`;
  - a Claude Code prompt works, and `/usage` and the plan show; a Codex task
    works, including its account routing;
  - **no real token is found** in the VM's login files (they hold
    placeholders), on its disk, in the local relay's and front door's logs,
    or in the host's credential directories;
  - with an API key or GitHub selected, the seed's placeholder is the one
    the delegation's leases carry: a request with it is served, `git clone`
    and `gh api user` work. A profile change leaves the running VM's
    placeholder and its leases unchanged, and after a restart both use the
    new revision;
  - **the first login is already a placeholder:** the agent's login file,
    read before the front door has joined (before any agent request), holds
    the placeholder, never the sign-in's token;
  - after a forced expiry, the platform refreshes the token, and the agent's
    own refresh gets placeholders back;
  - after a revocation the agent fails; after the credential is selected
    again it recovers;
  - a front door from another boot or VM is refused this VM's tokens, and
    the refusal is shown;
  - **across a relay rotation** the successor pairs before the old relay
    ends: a request in flight on the old relay completes there, a request
    started after the successor paired is served by the successor, and no
    request fails in between. A streamed response long enough to span the
    successor's pairing, but shorter than the old relay's epoch, completes on
    the old relay unbroken;
  - **after an idle spell** of more than two minutes, when the platform has
    ended the joined stream, the next request is served, not failed: the
    relay joins again while it waits;
  - **a WebSocket upgrade** to an allowlisted intercepted provider endpoint
    (`chatgpt.com/backend-api/codex/responses`, `api.openai.com/v1/responses`,
    `api.openai.com/v1/realtime`, `api.anthropic.com/v1/...`,
    `generativelanguage.googleapis.com/ws/...`, Antigravity `/v1internal:...`,
    Amp `/api/...`, Kimi `/v1/...` or `/coding/v1/...`, Z.ai `/api/...`) or a
    host-bound credential/secret is carried through the front-door entry with
    credential swap and 30 s grant re-lease; any other path or token endpoint
    is refused before a lease;
  - **with the front door gone,** a request to an intercepted host is
    refused by the egress broker and counted, and nothing is dialled
    directly;
  - with the switch off, the VM behaves exactly as today: base-URL routes
    through the relay.
- **Gotchas:** the relay's per-id refusals (an unknown or finished id, a
  capability outside the pin) are unit-tested; the walk sees them only as an
  agent's request failing without the session ending.
- **Observed:** not yet observed.

## `agent-claude`: Claude Code with stock settings and no token inside

Issues: #3999 (local VMs), #4001 (hosted Sandboxes). The local Claude sign-in
is #4798.

- **Entry points:** the owner's Claude sign-in, connected with
  `cw credentials --local connect claude` for local VMs (#4798) or
  `cw credentials --cloud connect claude` for hosted Sandboxes, and selected
  in the environment's credential profile. Then `claude` inside the
  environment.
- **States to exercise:**
  - a model call (`claude -p`);
  - the header's plan label, `/status` and `/usage`;
  - a long session across a token refresh;
  - the credential revoked while the agent runs;
  - a stopped and started environment, and a restored VM checkpoint, with
    an agent started after the restore and one that was running at the
    checkpoint (see `agent-vm-interception` for the known limit);
  - a Sandbox or VM that another person can open a terminal in.
- **Driving it:** no command yet for turning interception on (#3999 for a
  local VM; #4001 for a hosted Sandbox). With it on:

  ```sh
  cw --local exec --in egress-walk -- sh -c 'env | grep -c -E "^(ANTHROPIC|OPENAI)_BASE_URL=" || true'
  cw --local exec --in egress-walk -- claude -p 'Reply with the single word ok.'
  ```

  Then, in a shell in the environment, start `claude` and run `/status` and
  `/usage`.
- **Proof:**
  - the first command prints `0`: neither `ANTHROPIC_BASE_URL` nor
    `OPENAI_BASE_URL` is set. With a sign-in, no Anthropic credential
    variable is set either, and `ANTHROPIC_API_KEY` is never set by
    Codewire;
  - the model call answers;
  - the header shows the plan's name (for example "Claude Max"), never
    "Claude API";
  - `/status` shows the owner's account and organization, and `/usage` shows
    the plan's usage;
  - the access token in Claude Code's login file is a Codewire placeholder
    (it begins `cwp1_`), and the real token appears nowhere in the
    environment: not on its disk, not in a VM checkpoint, a hosted volume or
    a snapshot, and not in the daemon's or the egress processes' logs;
  - the session keeps working past the real token's expiry;
  - the agent's own token refresh never reaches the provider with Codewire's
    values. Its `POST platform.claude.com/v1/oauth/token`, carrying
    Codewire's managed refresh token, is answered by Codewire. Afterwards
    the login file holds the same placeholder access token, a new managed
    refresh token and the sign-in's own scopes, and the broker sent no
    request carrying a Codewire value to the provider (#3999 plan change 7);
  - after `cw credentials revoke`, the next model call fails and none
    succeeds after it;
  - the other person with a terminal in the environment can run a model
    call, and it succeeds on the owner's plan. That person can read the
    placeholder and nothing more: the real token is in no file, variable or
    process they can reach. Both halves are recorded, so the consequence of
    sharing is observed and not only stated
    (`docs/dev/SECRETS-AND-CREDENTIALS.md`).
- **Gotchas:**
  - A header that reads "Claude API", or a `/usage` that is unavailable,
    means the agent is not on this path. Do not record the model call alone
    as this step.
  - With stock settings Claude Code sends the placeholder as a
    Bearer token, at every start, to six paths on `api.anthropic.com`:
    `/v1/messages`, `/api/oauth/profile`, `/api/claude_cli/bootstrap`,
    `/api/claude_code_penguin_mode`, `/api/eval/sdk-<id>` and
    `/api/event_logging/v2/batch`. The swap is by placeholder on any path
    of that host, as today's route already is, so each is served with the
    owner's credential as it would be with a real login. A 401 on one of
    them, followed by a token refresh at every start, means that path was
    not swapped: record it as a failure of this step. Observed against a
    stand-in on 2.1.308, the image's version, and on 2.1.325, the newest
    release on 2026-11-15; between them only a request that carries no
    credential changed (#4946).
  - A release that starts using a host Codewire does not bind sends the
    placeholder to the provider as it is. The user sees the agent's own
    401 and its request to sign in again. The fix is Codewire's, and until
    it ships the user can update or roll back the agent themselves. The
    compatibility test names the new host when it runs against that
    release; its scheduled run against the newest release is to come
    (#4946), read by the CI sweep and looked at within one working day.
  - An `invalid_grant` answer from the token endpoint makes Claude Code
    blank its own tokens (`accessToken` and `refreshToken` become empty,
    `expiresAt` 0) and stop with "OAuth session expired and could not be
    refreshed". A wrong `invalid_grant` therefore signs the user out inside
    the environment until the daemon next writes the login. A 503 leaves the
    file alone and the run continues. Observed on 2.1.308 against a fake
    endpoint, 2026-11-15 (#3999).
  - The placeholder is not a secret, and it belongs to one environment.
    Copied into another environment it is forwarded untouched and the
    provider rejects it.
  - The proof of "nowhere" needs a search of the disk, the checkpoint and
    the logs for the real token, done by its holder without printing it. No
    command yet; the tool is owned by #3999, whose done-when requires that
    no real token is found there.
- **Observed:** partly. A local VM on macOS 27.2.1 (Apple silicon), `cw`
  v0.4.24, interception switched on with `egress-intercept`, the owner's
  Claude sign-in connected with `connect claude` (2026-11-19, #3999):
  - neither base URL was set, and no `ANTHROPIC_*` variable was;
  - the access token in `~/.claude/.credentials.json` began `cwp1_`;
  - `claude -p` answered `ok`;
  - the header read the plan's name ("Claude Ultra"); `/status` showed
    "Claude Ultra account", the owner's organization and the front door's
    CA, and `/usage` showed the plan's weekly usage. Claude Code was 2.1.328,
    updated by itself from the image's 2.1.308.

  - Hosted Sandbox on Dev, 2026-11-29, Dev source `8c68d9ecd4`, `cw` v0.4.26,
    with an expired real Claude sign-in (`claude-login`, last refreshed
    2026-11-23) in a temporary scratch profile and Sandbox (cleaned up by exact
    id afterwards; #6197):
    - the credential service refreshed the sign-in server-side
      (`reserved`→`started`→`staged`→`committed`, `material_generation` 23→24,
      `revocation_generation` 24→25) and delivered `~/.claude/.credentials.json`
      with a 48-character `cwp1_` access token, 6 scopes, `max` subscription,
      and managed refresh marker, with `ANTHROPIC_AUTH_TOKEN` and
      `ANTHROPIC_BASE_URL` unset;
    - `claude -p` (Claude Code `2.1.332`) answered `WALKOK` (`exit=0`) with no
      restart and no sign-in prompt;
    - **finding (fixed in #6774 / `5f93780a58`):** probing
      `POST https://platform.claude.com/v1/oauth/token` on `8c68d9ecd4` dropped
      the TLS handshake (`http=000`, `openssl s_client` failed) because
      `front_door_hosts()` bound `platform.claude.com` for `v2:55` while
      `RouteHost::interceptable_when()` omitted `CLAUDE_TOKEN_HOST` from the
      issued interception leaves.
  - Hosted Sandbox on Dev, 2026-11-29, Dev source `5f93780a58` (`#6774`,
    `codewire/deploy` `9440a6c790`), `cw` v0.4.26, binding existing real Claude
    sign-in `claude-login` into a temporary scratch personal profile and Sandbox
    (`walk6774-20261129`, cleaned up by exact id afterwards; #6197):
    - `openssl s_client -connect platform.claude.com:443 -servername platform.claude.com`
      succeeded with `issuer=CN = Codewire hosted egress CA` and SAN
      `DNS:api.anthropic.com, DNS:api.github.com, DNS:github.com, DNS:platform.claude.com`;
    - `~/.claude/.credentials.json` held a 48-character `cwp1_` access token and
      66-character `codewire-managed-no-refr…` refresh marker; `claude -p`
      (Claude Code `2.1.332`) answered `WALKOK` (`exit=0`);
    - backdating `claudeAiOauth.expiresAt` from `1795978797000` to `1000` and
      running `claude -p` succeeded (`REFRESHOK`, `exit=0`) with no restart and
      no sign-in prompt, keeping the exact same `cwp1_` access token hash while
      updating `expiresAt` to `2111317553594`;
    - direct probes confirmed managed refresh `POST https://platform.claude.com/v1/oauth/token`
      (with `grant_type=refresh_token`, the managed marker, and `client_id`)
      answered `HTTP 200` with the same 48-character `cwp1_` access token, a
      rotated 66-character managed refresh marker, `expires_in=315360000`, and
      `token_type=Bearer`; omitting `client_id` returned `HTTP 400
      {"error":"invalid_request"}`; non-marker `POST /v1/oauth/token` and
      `GET /oauth/authorize` each returned `HTTP 403 {"error":"invalid_request"}`.

  Not yet observed: the search for the real token on a sign-in, `/status` and
  `/usage` on Dev, a local session across a token refresh, a revocation of a
  real sign-in while the agent runs, a restored checkpoint and a second
  person's terminal.

## `agent-codex`: Codex with stock settings and no token inside

Issues: #3999 (local VMs; changes 8 and 11), #4001 (hosted Sandboxes).

- **Entry points:**
  - the owner's ChatGPT sign-in, connected with `cw credentials --local connect
    codex` for local VMs or `--cloud` for hosted Sandboxes;
  - selected in the environment's credential profile's `codex` slot;
  - then `codex` inside the environment.
- **States to exercise:**
  - a model call (`codex exec`);
  - the TUI's `/status`: account, plan and limits;
  - an account whose `accounts/check` names a routed origin under
    `chatgpt.com`, and one naming an origin outside the list;
  - a token refresh the broker makes, and one Codex starts itself: with
    `last_refresh` in its `auth.json` more than eight days old, Codex
    refreshes at `auth.openai.com/oauth/token` with the managed marker
    before its next request, which the front door answers (#6197); the
    same refresh with the credential revoked; a request to its token
    endpoint without the marker; and one to another path of
    `auth.openai.com`;
  - the credential revoked while Codex runs;
  - a stopped and started environment, and a restored VM checkpoint.
- **Driving it:** with interception on:

  ```sh
  cw --local exec --in egress-walk -- sh -c 'env | grep -c -E "^OPENAI_BASE_URL=" || true; grep -c -E "^\[model_providers" "${CODEX_HOME:-$HOME/.codex}/config.toml" 2>/dev/null || true'
  cw --local exec --in egress-walk -- sh -c 'jq -r "[.auth_mode, (.tokens.access_token|startswith(\"cwp1_\")), .tokens.refresh_token] | @tsv" "${CODEX_HOME:-$HOME/.codex}/auth.json"'
  cw --local exec --in egress-walk -- sh -c 'codex exec --skip-git-repo-check "Reply with the single word ok." </dev/null'
  ```

  Then start `codex` in a shell in the environment and run `/status`.
- **Proof:**
  - the first command prints `0` twice: no `OPENAI_BASE_URL`, and no Codewire
    model provider;
  - the login file reads `chatgpt  true  <the managed marker>`. Its `id_token`
    decodes to only the allow-listed claims: `email`, the account id, plan
    type, user id and FedRAMP flag, the profile email, and `exp` 2099;
  - the model call answers;
  - `/status` shows the owner's account and plan, and limits once they load;
  - a swapped reply from `chatgpt.com` keeps the account id. Codex finds its
    workspace in `accounts/check` by that id, so `/status` and the model
    call working show it was not redacted on this path;
  - with a routed origin one label under `chatgpt.com`, in a local VM and in
    a hosted Sandbox (#6195), the model call reaches it through the front
    door with the credential's account id, never the one Codex sent, and
    nothing else is served on that name; a name more than one label under
    it is refused;
  - with an origin outside the list, the model call fails, the refusal log
    names the host once for the session, and no request carrying the
    placeholder leaves for that host;
  - the real access, refresh and ID tokens appear nowhere in the environment:
    not on its disk, not in a checkpoint, a hosted volume or a snapshot, and
    not in the daemon's or the egress processes' logs;
  - Codex keeps working past the real token's expiry;
  - Codex's own refresh is answered with the placeholder access token, the
    placeholder ID token and the managed marker, and nothing reaches
    OpenAI: the next model call answers, and `auth.json` holds the same
    placeholders with a new `last_refresh` (observed on Dev, 2026-11-29,
    #6197);
  - with the credential revoked, Codex's own refresh is answered
    `invalid_grant` and Codex asks to sign in again. Not yet observed
    (#6197);
  - another request to `auth.openai.com/oauth/token` carries nothing of
    Codewire's and follows the network policy: forwarded untouched where a
    rule allows the host, refused otherwise, and always refused on a hosted
    Sandbox (#5555). A request to any other path of the host is refused
    and never sent (hosted refusals observed on Dev, 2026-11-29, #6197;
    local VM not yet observed);
  - after `cw credentials revoke`, the next call fails and none succeeds after
    it.
- **Terminal UI:** `cw run codex --in ENV` (Codex's own terminal UI), local
  and cloud. Inside it, `ssh-add -l` lists the profile's key and
  `git ls-remote` of a private repository over SSH answers; Codex's
  `/status` shows its sandbox as full access, and it still asks before
  running a command (#4956). Full access means the agent can sign with the
  profile's SSH key through the agent, for example to push, and reach
  whatever the network policy allows; the key itself never enters the
  environment. With a delivered login, Codewire's `config.toml` holds only
  `sandbox_mode = "danger-full-access"`, so the provider check above still
  prints `0`.
- **Gotchas:**
  - In a local VM Codewire writes Codex's login into its own Codex home,
    not `~/.codex`; a hosted Sandbox uses `~/.codex`. Read the files where
    `CODEX_HOME` points, as the commands above do. A command that reads
    `~/.codex` in a local VM prints nothing and looks like a pass.
  - `CODEX_CA_CERTIFICATE` is set only with the Codex client selected and a CA
    in the seed, and never over an image's own value (logged when skipped). It
    names `/run/codewire-host/ca-certificates.crt`, the image's roots followed
    by the CA. A CA added after boot isn't trusted by Codex until a restart.
    Without it, Codex's model call fails with "workspace routing discovery
    failed" (#5447).
  - Every name under `chatgpt.com` on 443 is intercepted, because the egress
    broker sees only host and port, and only a name one label under it is
    served. Other traffic to those names follows the
    network policy: a placeholder on a path the route does not serve is
    refused, and a request without the placeholder passes untouched where a
    rule allows the host. Not yet true: today a path the route does not
    serve is refused whatever it carries (#4898), until the policy rule in
    `agent-own-key` is built.
  - `codex exec` reads more input from stdin while stdin is open, and
    `cw exec` leaves it open: without `</dev/null` it prints "Reading
    additional input from stdin..." and waits.
  - Codex tries a WebSocket for the model call first. Until changes 9 and 10 it
    falls back to HTTPS; a slow first answer is that fallback.
  - The placeholder belongs to one environment: copied elsewhere, it is
    forwarded untouched and rejected.
- **Observed:** partly. A local VM on macOS 27.2.1 (Apple silicon),
  interception on, the owner's ChatGPT sign-in:
  - `main` at 8f3a2d502 with #5455, 2026-11-19 (#5447): the first command
    printed `0` twice, `CODEX_CA_CERTIFICATE` named
    `/run/codewire-host/ca-certificates.crt`, the login file read `chatgpt
    true` and the managed marker, and the ID token held only `email`, `exp`
    (2099), and the account id, plan type and user id. `codex exec`
    (codex-cli 0.160.0) answered `ok` with nothing set by hand, and `/status`
    in `cw run codex` showed the account's plan, weekly limit and credits.
  - `cw` v0.4.24, 2026-11-19 (#3999): failure observed. `codex exec` failed
    with "workspace routing discovery failed": every request to
    `chatgpt.com` failed its TLS handshake, because Codewire did not set
    `CODEX_CA_CERTIFICATE` (#5447).

  - Hosted Sandbox on Dev, 2026-11-29, Dev source `8c68d9ecd4`, `cw` v0.4.26,
    with a real ChatGPT sign-in (`codex-signin`) in a temporary scratch profile
    and Sandbox (cleaned up by exact id afterwards; #6197):
    - `OPENAI_BASE_URL` was unset, `~/.codex/config.toml` held no
      `[model_providers]`, and `~/.codex/auth.json` held `mode=chatgpt`, a
      48-character `cwp1_` `access_token`, and
      `codewire-managed-no-refresh-token`;
    - `auth.openai.com` was intercepted under `CN = Codewire hosted egress CA`
      (and was ordinary egress under Let's Encrypt before Codex was selected);
    - `codex exec` (`codex-cli 0.160.0`) answered `ok` (`exit=0`);
    - backdating `last_refresh` in `~/.codex/auth.json` to
      `2026-11-01T00:00:00Z` (>8 days old) triggered Codex's own refresh at
      `POST https://auth.openai.com/oauth/token`, which the front door answered
      locally in `0.912 ms` (`status=200`, `cache=hit`, `provider_requests=0`),
      updating `last_refresh` to `2026-11-29T11:00:14.414479377Z` while keeping
      the same `cwp1_` placeholder and managed marker, and `codex exec` exited
      `0`;
    - direct probes on `auth.openai.com`: managed marker `POST /oauth/token`
      answered `200` with the same placeholder and placeholder `id_token`
      (`provider_requests=0`), a non-marker `POST /oauth/token` answered
      `403 {"error":"invalid_request"}` (`cache=bypass`,
      `provider_requests=0`), and `GET /authorize` answered
      `403 {"error":"invalid_request"}` (`cache=bypass`,
      `provider_requests=0`).

  Not yet observed: the routed origins, a broker-side Codex token refresh,
  Codex's own refresh with a revoked credential, `/status` on Dev, a
  revocation while Codex runs, a stop and start, a restored checkpoint, and
  the search for the real tokens. Offline evidence of the formats and paths is
  on #3999 (2026-11-15).

## `agent-codex-websocket`: Codex's socket across a refresh and a revocation

Issues: #3999 (changes 9 and 10), #8472 (hosted Sandboxes, platform-delegated
local VMs, and `api.openai.com` WebSocket endpoints).

- **Entry points:** none of its own. Codex opens the socket itself, for a
  model call, in a hosted Sandbox or a local VM set up as in `agent-codex` (or
  with an OpenAI API key against `wss://api.openai.com/v1/responses`).
- **States to exercise:**
  - a socket that stays open across a refresh;
  - a socket closed by revocation;
  - a reconnect after the close;
  - with the switch off, no socket goes through the front door.
- **Driving it:** with the interception switch on, Codex signed in with a
  ChatGPT account, the VM holding only the placeholder login, and the front
  door's credential session opened with `websocket.v1`:
  1. In the VM, run `codex` with a prompt that streams for over a minute. It
     opens `GET chatgpt.com/backend-api/codex/responses` with `Upgrade:
     websocket`.
  2. While it streams, make the broker refresh the sign-in. Driven through
     change 7's token endpoint; no command yet, #3999 change 7.
  3. Start a second long prompt, then revoke the Codex credential on the host.
     Use `cw credentials revoke`.
- **Proof:**
  - (1) The front door's upgrade count rises by one, and the broker logs one
    accepted socket for the `codex` slot.
  - (2) The same socket keeps carrying bytes after the refresh, so the stream
    didn't reconnect. The next new upgrade carries the refreshed token, shown
    by the provider's 101.
  - (3) The socket is reset within 30 s of the revocation, the broker logs the
    re-lease refusal, and Codex's reconnect isn't served with a real token.
  - Throughout, no real token is in the VM.
- **Gotchas:**
  - Codex falls back to HTTPS POST when the upgrade fails. A model call that
    still works isn't proof of the WebSocket; read the upgrade count.
  - The provider may close a socket itself when its token expires, which the
    design lists as not yet known. A close before the refresh step means repeat
    with a shorter prompt.
- **Observed:** not yet observed.

## `agent-claude-websocket`: Claude Code opens no WebSocket to its provider

Issue: #3999.

- **Entry points:** none of its own. This step records whether `claude`, in
  an environment set up as in `agent-claude`, upgrades any connection to its
  provider.
- **States to exercise:** print mode with a refresh that succeeds, an API
  401, a refused refresh and a refresh answered 503; interactive mode; a
  long session; the voice and remote features.
- **Driving it:** no command yet (#3999). A checked-in compatibility test
  that drives Claude Code against a stand-in token endpoint and API is to
  come with #4925. It takes the agent by path, so it runs against the
  image's version and against the newest release, which is the one an
  environment runs (#4946).
- **Proof:**
  - no request carries `Upgrade: websocket` to `api.anthropic.com`,
    `platform.claude.com` or `console.anthropic.com`. Model calls are `POST`
    requests to the messages API, answered as an event stream;
  - once it exists, the compatibility test fails, and names the host and
    path, if a release starts upgrading.
- **Gotchas:** the WebSocket proof of the front door is
  `agent-codex-websocket`. A release of Claude Code that starts upgrading
  needs its path added to the front door's list before it works, and an
  environment takes that release by itself.
- **Observed:** not yet observed. Offline evidence is on #3999
  (2026-11-15): against a stand-in, four `claude -p` runs of Claude Code
  2.1.308, one for each print-mode state, opened no WebSocket; nor did the
  same four of 2.1.325 (#4946).

## `agent-github`: Git and `gh` reach GitHub by its own names, with no token
inside

Issue: #3999. Hosted Sandboxes follow with #4001.

- **Entry points:** `git` and `gh` inside a local VM whose profile has a GitHub
  connection, with agent interception switched on. Hosted sandboxes follow with
  #4001.
- **States to exercise:**
  - an HTTPS remote, and an SSH-form remote on a profile without an SSH key and
    on one with a key;
  - a private clone, and a push larger than 4 MiB;
  - `gh api user` and `gh pr list`;
  - an anonymous clone of a public repository;
  - the user's own token, on a path the routes serve and on one they don't;
  - a placeholder-shaped value on a path the routes don't serve, Git LFS's
    batch request and `/repos/OWNER/REPO/releases/assets/1` among them;
  - an unauthenticated public release asset download from
    `https://github.com/koalaman/shellcheck/releases/download/…` and a
    read-only `gh api repos/koalaman/shellcheck/releases/tags/…` call (#7612);
  - a request body over 4 MiB to `api.github.com`, with the placeholder and
    with the user's own token;
  - a VM whose profile has no GitHub connection;
  - the `locked` network policy, and a policy with an allow rule for the
    two GitHub hosts;
  - the switch off, on the default policy and on `locked`.
- **Driving it:** in the VM, with `OWNER/PRIVATE` a private repository the
  connection can reach:

  ```sh
  git clone https://github.com/OWNER/PRIVATE.git && cd PRIVATE
  git remote -v
  head -c 6000000 /dev/urandom > blob && git add blob && git commit -qm walk && git push
  git clone git@github.com:OWNER/PRIVATE.git ../ssh-form && git -C ../ssh-form remote -v
  gh api user --jq .login
  gh pr list
  env -u GH_TOKEN git -c credential.helper= clone https://github.com/git/git.git ../public --depth 1
  curl -sS -o /dev/null -w '%{http_code}\n' -H "Authorization: token $OWN_TOKEN" https://api.github.com/user
  curl -sS -o /dev/null -w '%{http_code}\n' -H "Authorization: token $OWN_TOKEN" https://api.github.com/rate_limit
  curl -fsSL https://github.com/koalaman/shellcheck/releases/download/v0.11.0/shellcheck-v0.11.0.linux.x86_64.tar.xz -o /tmp/shellcheck.tar.xz
  gh api repos/koalaman/shellcheck/releases/tags/v0.11.0 --jq .tag_name
  curl -sS -w '\n%{http_code}\n' -H "Authorization: token $GH_TOKEN" https://api.github.com/rate_limit
  git lfs install --local && git lfs track '*.bin' && head -c 100 /dev/urandom > a.bin \
    && git add .gitattributes a.bin && git commit -qm lfs && git push
  ```

  `curl` here needs `--cacert /run/codewire-host/ca-certificates.crt`, the
  bundle Git's `http.https://github.com/.sslCAInfo` names; the walk says so
  where it uses it.
- **Proof:**
  - `git remote -v` prints the HTTPS remote exactly as it was written. For
    the SSH-form clone it prints the SSH form on a profile with a key, and
    `https://github.com/OWNER/PRIVATE.git` on one without; in both,
    `git config remote.origin.url` is the URL as written;
  - the private clone and the 6 MB push succeed, and the pushed commit is on
    GitHub when read from outside the VM;
  - the SSH-form clone works: over HTTPS with the managed credential on a
    profile without a key, over SSH with the profile's key on one with a key;
  - `gh api user` prints the connected account's login;
  - `printenv CARGO_NET_GIT_FETCH_WITH_CLI` prints `true` while GitHub's hosts
    are bound (unless the image or project set it), so `cargo` fetches
    `https://github.com/` Git dependencies via the `git` CLI instead of
    embedded `libgit2` (not yet observed on a fresh rollout; observed failing
    without it and passing with it on Production `v0.4.68`);
  - an unauthenticated `curl -fsSL` download of a public release asset
    (`https://github.com/koalaman/shellcheck/releases/download/v0.11.0/shellcheck-v0.11.0.linux.x86_64.tar.xz`)
    receives GitHub's `302` through the front door with zero lease and zero
    credential injected, then fetches the asset directly from
    `release-assets.githubusercontent.com` / `objects.githubusercontent.com`
    through the environment's own egress; `gh api repos/koalaman/shellcheck/releases/tags/v0.11.0`
    returns the release metadata JSON (`200`), while release asset download
    API paths (`/repos/…/releases/assets/{id}`), release writes, and any
    placeholder on `/releases/download/…` stay refused `403 placeholder_outside_route`,
    and any foreign credential or cookie on `/releases/download/…` stays
    refused `403 selected_credential_only` in a hosted Sandbox (#7612;
    not yet observed on Dev/Production or a local VM; base symptom observed
    on Production `v0.4.68` where unauthenticated `curl` returned `403
    selected_credential_only` and `gh api …/releases/tags/v0.11.0` returned
    `403 placeholder_outside_route`);
  - the anonymous clone succeeds, and the credential broker's log shows no
    lease for it;
  - the user's own token gets GitHub's own answer on both paths (200), with no
    lease;
  - the placeholder on `/rate_limit` answers 403 with the refusal's code and no
    lease, and the LFS push fails with the same refusal;
  - a body over 4 MiB to `api.github.com` is answered 413 with the placeholder,
    and is delivered whole with the user's own token;
  - a search of the VM's disk, its processes' environments and its Git
    configuration for the real token finds nothing; they hold only the
    placeholder;
  - in a VM with no GitHub connection the two hosts are not intercepted: the
    certificate `github.com` presents is GitHub's own;
  - on `locked`, or any policy with no rule that allows the two hosts,
    nothing reaches GitHub from the VM: a request without the placeholder is
    refused, and so is the managed credential's own clone, with a message
    that names the network policy. Both are counted as refused
    destinations. The grant cannot limit the credential to the
    environment's own repositories, so it is not served at all there;
  - with an allow rule for the two hosts, the private clone and push work
    with the managed credential, and the user's own token is forwarded;
  - with the switch off, on a policy that allows the two hosts, clone and
    push work through the loopback rewrite, as before;
  - with the switch off on `locked`, the same rule holds: nothing reaches
    GitHub without a rule that allows it, the managed credential included
    (#4926; the step is `locked-refuses-managed-github`).
- **Gotchas:**
  - Git trusts the boot's CA through `http.https://github.com/.sslCAInfo`,
    which names the bundle made at boot from the image's roots plus the CA and
    applies to `https://github.com/` only. OpenSSL, `curl`, Python, Go (`gh`,
    `agy`), and Rust CLIs using `openssl-probe` / `rustls-native-certs`
    (`fj`) trust it through a single-path `SSL_CERT_DIR`
    (`/run/codewire-host/egress-ca.d` locally;
    `/codewire/run/egress-trust/ca.d` hosted) that merges the front-door CA
    (`<hash>.0`) with live symlinks to `/etc/ssl/certs` (including
    `ca-certificates.crt -> /etc/ssl/certs/ca-certificates.crt`) (#7610).
    Nothing sets `SSL_CERT_FILE` or mounts over `/etc/ssl/certs`, so a root
    added to the image's store with `update-ca-certificates` after boot is
    still trusted. Single-path `SSL_CERT_DIR` end-to-end verification with
    `fj` (and `curl`/`go`/`python`/`gh`) against an intercepted host and a
    host-bound credential endpoint on Dev/Production and a local VM is **not
    yet observed**.
  - An `SSL_CERT_DIR` that the image or project already sets is kept. `gh`
    then fails its TLS check against GitHub until that directory includes
    the CA; the boot log names the variable. A `GIT_SSL_CAINFO` the image or
    project sets does the same to Git, and the boot log names it too.
  - In a hosted Sandbox, a Git request without a credential is answered with
    GitHub's own 401 challenge, so Git asks its helper and an anonymous clone
    of a public repository uses the GitHub connection. Locally it reaches
    GitHub as it is, when the policy allows GitHub's hosts.
  - A Sandbox with a GitHub connection whose daemon predates the GitHub
    placeholder refuses the credential epoch that carries it, so every
    agent credential stops working there, not only GitHub: Git, `gh`,
    Claude and Codex all fail until the Sandbox is recreated with a current
    daemon. It does not keep the loopback route.
  - The placeholder works only for Git's fetch and push requests and for the
    API operations the GitHub route grants. Anywhere else on the two hosts it
    is refused, whoever's placeholder it looks like. Git LFS is one such case.
  - On a profile without an SSH key, `git remote -v` and
    `git remote get-url` print an SSH-form or `git://` remote as
    `https://github.com/…`: Git shows a URL after its `insteadOf` rewrite.
    The stored URL does not change. A tool that compares the printed remote
    with one read elsewhere sees a different string for those forms.
  - A VM restored from a checkpoint keeps the bindings of the boot it was
    captured from.
- **Observed:** partly, read only. A local VM on macOS 27.2.1 (Apple
  silicon), `cw` v0.4.24, interception on, the owner's GitHub connection
  (2026-11-19, #3999): `gh auth token` began `codewire`, a placeholder;
  `gh api user` named the owner's account; a private repository cloned over
  HTTPS and `gh pr list` listed its pull requests. The push, the SSH-form
  clone and the other states are not yet observed.

## `no-token-at-rest`: no credential value is left on a disk, in a checkpoint or in a log

Issues: #3999 (local VMs, #4897), #4001 (hosted Sandboxes), #6194 (the
shape scan).

Two scans, each run where the walk's credentials are bound under
interception, with the same findings format: a finding names a shape or a
value, a form, a file and an offset, never the bytes.

- **The canary scan** (`scripts/ci/verify/scan-credential-canaries.py`,
  #4897) looks for synthetic values it is given, in every form a program
  might store them in. It proves the local smoke's own values never land.
- **The shape scan** (`scripts/ci/verify/scan-token-shapes.py`, #6194)
  looks for any value in a real provider's shape, so it needs no
  value and works with a real sign-in. It is run in every interception walk,
  local and hosted, by whoever walks `agent-claude`, `agent-codex`,
  `agent-github` and `agent-own-key` with real credentials.

The shape scan:

- **Shapes:** a closed table in the script, each a provider's fixed prefix
  and the length and alphabet of what follows. It covers every credential
  form a walk binds, refresh tokens included:
  - Anthropic API keys and Claude sign-in access and refresh tokens
    (`sk-ant-` forms);
  - OpenAI keys (`sk-proj-`, `sk-svcacct-`, `sk-admin-`, and the older
    `sk-` form);
  - GitHub tokens (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`);
  - Google, GitLab, Slack, AWS access key IDs, Stripe and Hugging Face keys;
  - **signed JWTs**, whose header names an algorithm other than `none`: one
    whose `iss` is in the script's closed list of exact issuer URLs (the
    providers' sign-in servers, such as `https://auth.openai.com` for
    Codex's ChatGPT ID and access tokens; reported as `jwt-openai` or
    `jwt-google` by issuer) is a finding, and so is one whose
    header or payload doesn't decode or has no `iss` ("unreadable JWT").
    A JWT with another issuer is not a credential here; Codewire's own
    workload identity tokens are proved by their own journeys. A JWT whose
    header says `none` is unsigned and not a credential only when its third
    segment is empty or exactly `codewire-placeholder`; any other third
    segment is a finding;
  - **a refresh token of no fixed shape,** such as Codex's ChatGPT refresh
    token: a JSON `"refresh_token"` field, or a TOML, YAML or env-style
    `refresh_token =`, `refresh_token:` or `REFRESH_TOKEN=` line, whose
    value is a token's (20 or more of `A-Za-z0-9._~+/=-`, with a letter and
    a digit) and not a Codewire placeholder refresh token
    (`codewire-managed-no-refresh-token`, alone or with its `-` and nonce),
    is a finding, in every form below. An empty string, `null`, or code
    that names a token (`refresh_token = data.get(...)`) is not.
- **Placeholders pass.** A match whose part after the provider prefix is a
  whole placeholder, `cwp1_` and 43 base64url characters, is counted by
  shape and is not a finding; so is a bare `cwp1_` placeholder. Codex's
  delivered login keeps an unsigned JWT shape (`alg` `none`), which is not
  a finding. Anything else in a provider's shape is a finding. There is no
  other allow-list: a listed direct delivery exception is a finding
  wherever interception is on, because interception replaces it.
- **A baseline for what an image ships.** Software in an image carries
  values in a provider's shape, such as a public API key inside a package,
  or a provider's token format in a CLI's tests, and every scan finds them.
  A baseline excuses only content proven to be the image's:
  - The walk takes the baseline in the same run, before any credential is
    bound: `--write-baseline FILE --image DIGEST`, where DIGEST is the
    released image's digest. Its first line names that digest and the
    scanner's SHA-256 (this script and the canary scanner it loads). The
    lines after it are the findings in image content, and the SHA-256 of
    each file of image content holding one.
  - `--baseline FILE --image DIGEST` refuses, with exit 2, a file for
    another image or scanner, and one listing a control or a finding
    outside image content.
  - **Image content** is:
    - in a disk the walk declares as `--image-disk PATH:DIR`, a file under
      DIR read through the disk's filesystem. For a local VM, PATH is the
      root disk and DIR is `/lower`, the image under the guest's overlay;
      the overlay's `/upper`, where the guest writes, never is;
    - a raw finding in that disk whose block `debugfs` maps to such a file
      (`icheck`, then `ncheck`). A block that maps to no file, or that
      can't be mapped, fails closed: it is not image content;
    - in `--image-blobs DIR`, a file directly in DIR whose name is the
      SHA-256 of its bytes, which the scan checks, read raw or
      decompressed.
  - The baseline names a declared image disk by the ext4 filesystem UUID
    the scan reads from it with `debugfs`, never from an argument, so a copy
    of the same disk at another path, such as a checkpoint's root, matches
    it. Each copy is still declared with its own `--image-disk PATH:DIR`;
    an undeclared disk with the same UUID excuses nothing. A disk whose UUID
    can't be read is named by its path.
  - A finding is excused only at the same shape, form, path, offset and
    length as in the baseline, and only in image content. Nothing else is
    ever excused: the state disk, the overlay's upper layer, processes,
    streams, memory images and checkpoints, logs, and the host's cw
    directories.
  - A shape the walk binds (`anthropic`, `openai`, `openai-legacy`,
    `github`, `github-pat`, `refresh-token-field` and `jwt-openai`, cut or
    whole) is excused only when its file's SHA-256 also equals the
    baseline's for that file (a blob's name is its SHA-256), so a guest
    that rewrites the image's files in place as root is still caught. Each
    such excusal prints as `baseline-image<TAB>SHAPE<TAB>PATH<TAB>COUNT`,
    and the walk lists them in its record. Any other excused finding is
    counted as `baseline<TAB>SHAPE<TAB>COUNT`.
- **Forms:** raw, UTF-16LE, JSON-escaped (`\u00XX` escapes inside a value),
  and inside base64:
  - a run of 40 or more base64 characters, standard or URL-safe, padding
    optional, and runs broken only by `\r?\n` (MIME-wrapped) joined first;
  - each run decoded at all three byte alignments, in both alphabets, and
    the decoded bytes scanned once more in every form above, not decoded
    again.
- **Compressed files** are read decompressed: gzip, zstd and xz (rotated
  logs), and journald files through `journalctl --file`, whose large
  fields are compressed. A compressed file the scan can't read fails the
  scan (exit 2); none is skipped.
- **Where a value may be split:** a disk is read raw and through its
  filesystem, so a file's bytes are whole in the second. A memory image or
  a raw disk keeps a value in pages or blocks that need not be adjacent, so
  a provider prefix followed by at least 16 of its shape's characters,
  ending at a 4 KiB boundary, is a finding of its own, "cut at a page end",
  in the raw and the UTF-16LE (32 bytes) forms. Every 4 KiB boundary also
  covers 16 KiB and 64 KiB pages. A cut whose part after the prefix starts
  with `cwp1_` is a cut placeholder and is counted.
- **Reading:** the canary scan's walk: links not followed, only allocated
  ranges, a directory it can't list fails the scan, ext4 images read
  through `debugfs -c`, and `--scanned FILE` lists every file read with
  its size.
- **Where what it reads goes.** The debugfs spill and every buffer of a
  streamed log hold real values, so they go in a new 0700 directory on
  tmpfs (`$XDG_RUNTIME_DIR`), never on a persistent disk, removed by exact
  path on every exit, failure included. The scanner sets `RLIMIT_CORE` to
  0, so a crash leaves no core dump.
- **Never a value.** A finding is `SHAPE<TAB>FORM<TAB>PATH<TAB>OFFSET<TAB>LENGTH`.
  No byte of the match is printed, hashed, logged or kept past the check
  that classifies it, the provider prefix included; placeholders are
  counted, never listed. Every error is caught at the boundary and names
  only the path, the offset and the error's class, never bytes or their
  repr, and no traceback reaches the output. Exit 0 means nothing but
  placeholders and controls, 1 a finding or a missing control, and 2 that
  the scan itself failed.
- **Controls:** the walk makes one random value in each shape it binds and
  passes them on stdin (`NAME<TAB>VALUE`, never argv), and plants them where
  the scan must find them: a file in the guest's home, a guest process's
  memory (local), a line the walk writes to a scanned log, and the host's
  cw state directory. A match equal to a control is reported as that
  control, by name. A control that is not found fails the scan, so a clean
  result means each medium was read.
- **In a hosted Sandbox** the walk copies the scanner in, checks its
  SHA-256 before running it, and runs it as root, so every process's
  environment and command line can be read; one that can't fails the scan,
  as an unlistable directory does. The Sandbox is a fresh one for the walk,
  and its controls are random and used once.

- **Entry points:** none for a user. A scan run by whoever walks this file,
  over what a local VM, a hosted Sandbox and the host write.
- **States to exercise:**
  - a local VM's disks, a VM checkpoint, and the supervisor's, the
    runner's and the brokers' logs (the front door's once it writes one,
    #4884), after an agent has run;
  - the host's cw config, data, state and cache directories and the local
    runtime's directory, with the same credentials bound;
  - a hosted Sandbox with interception on, after an agent has run: its
    filesystem, every process's environment and command line, and its
    session logs, scanned inside the Sandbox; and the workspace daemon's
    and the front door's logs on Dev, streamed from the cluster into the
    scan on the walker's host, never written to its disk or printed;
  - for the canary scan, synthetic values planted in the credential store,
    and controls planted where a scan must find them;
  - on macOS, disks and logs only: a Mac VM checkpoint (#4654) is not
    scanned yet.
- **Driving it:** the canary scan runs in the managed native smoke,
  `smoke-native-local-environment.sh --managed-credential-broker` (#4897).
  The shape scan, with the controls on stdin:
  `scan-token-shapes.py [--debugfs DEBUGFS] [--spill-parent DIR]
  [--processes] [--exclude PATH]... [--image DIGEST [--image-disk PATH:DIR]...
  [--image-blobs DIR]... [--write-baseline FILE | --baseline FILE]]
  [--scanned FILE] PATH...`. A log streamed from elsewhere is a PATH such as
  `<(kubectl logs …)`. The shape scan has been walked with synthetic
  credentials below; real sign-in walks have not run it yet. Searching for a
  real token
  means reading it, so the scan never shows what it read, and for a real
  sign-in
  `agent-claude` also checks the other side: the login file holds a
  `cwp1_` placeholder.
- **Proof:**
  - each synthetic value is found nowhere: not raw, not split across a block
    or page, not as base64, hex or UTF-16, and not through an ext4 image's
    filesystem;
  - the shape scan finds nothing but placeholders in every place listed,
    and counts at least one placeholder for each credential the walk bound;
  - three controls written into the guest's home are found on its state
    disk, raw and through the filesystem: plain, base64-only, and one cut
    inside a scan window and split across non-adjacent blocks, found only
    through its other window;
  - a control held only in a guest process's memory is found in the
    checkpoint's memory, by both scans;
  - each shape-scan control is found where it was planted;
  - each log was read and is not empty;
  - no run prints a value: the walk's own output is searched for every
    control and comes back clean.
- **Gotchas:**
  - A run needs about 40 GB free: a checkpoint holds all of the guest's
    memory.
  - Both local and hosted placements deliver placeholder-only login files for
    Claude Code and Codex (#4002; no direct-delivery exception remains), so any
    real provider token shape in a guest disk, checkpoint, volume or log is a
    finding.
- **Observed:**
  - **Linux local VM:** partly observed 2026-11-28 on an x86_64 KVM host with
    released `cw v0.4.43` (Linux local VM runtime `a69838cd3530`, default
    workspace image `sha256:60cbebbf2629...`),
    in an isolated throwaway `HOME` with a private Secret Service:
    - Created VM `shape-6194` with no credential profile, stopped it, and
      wrote the image baseline with
      `scripts/ci/verify/scan-token-shapes.py --write-baseline` across
      `root.raw:/lower` and OCI `engine/content/blobs` (`495 s`, `96,884`
      files, `82` baseline lines, scanner hash `f423be8c9751...`).
    - Bound synthetic Anthropic and OpenAI API keys in profile `shape-6194`,
      updated and started `shape-6194` (`cw --local info` showed
      `placeholders only: agents never hold your tokens`), and exercised both
      intercepted routes inside the VM (`https://api.anthropic.com/v1/models`
      and `$OPENAI_BASE_URL/models`, both returning HTTP `401`).
    - Planted four random controls: guest home file plain and base64
      (`ctrl-guest-home`), live guest process memory (`ctrl-ckpt-mem`), host
      state directory (`ctrl-host-state`), and host logs directory
      (`ctrl-log`). Created VM checkpoint `ckpt-6194` (`4.0 GiB` memory, 2
      disks, `10.8 GiB` total) and stopped `shape-6194`.
    - Ran `scan-token-shapes.py` with `--debugfs /usr/bin/debugfs`, `--image`,
      `--baseline`, `--image-disk` for both the VM `root.raw:/lower` and the
      checkpoint `root.raw:/lower`, and `--image-blobs` across `.codewire`,
      `.config`, `.local/state` and `.cache/codewire` (excluding only
      `.local/share/keyrings`). Exited `0` in `833 s` across `193,772` files
      with `0` unexcused findings:
      - All four controls were caught at every planted medium:
        `ctrl-ckpt-mem` (14 hits in `vmm/memory-ranges`), `ctrl-guest-home`
        (plain and base64 in VM `state.raw` raw and filesystem, checkpoint
        `state.raw` raw and filesystem, and `vmm/memory-ranges`),
        `ctrl-host-state` (in `native-v1/`) and `ctrl-log` (in
        `native-v1/logs/`).
      - Counted `placeholder cwp1 32` and `baseline aws-access-key-id 12`.
      - Bound-shape `baseline-image` excusals in unchanged `/lower` files
        (identical across VM `root.raw` and checkpoint `root.raw`) and
        verified OCI blobs: `github` in `/lower/usr/local/bin/gh` (4 each),
        `/lower/opt/codewire/agents/npm/lib/node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex`
        (2 each),
        `/lower/opt/codewire/agents/pipx/venvs/aider-chat/lib/python3.12/site-packages/scipy/optimize/_highspy/_core.cpython-312-x86_64-linux-gnu.so`
        (4 plus 1 `cut:github` each), and blobs `1c772f4a6d80...` (3) and
        `93ecadfb44b6...` (2); `openai` in that `codex` binary (4 each) and
        blob `1c772f4a6d80...` (2); `google-api-key` in
        `/lower/etc/chromium.d/apikeys` (2 each) and blob `5402f9f775ad...`
        (1); `refresh-token-field` in
        `/lower/opt/codewire/agents/npm/lib/node_modules/@google/gemini-cli/bundle/chunk-{2DHAEQE2,72GZSNV7,MLY4WQFO}.js`
        (8 each, 24 per disk) and blob `1c772f4a6d80...` (12).
    - Walk output leak check came back clean (zero control or synthetic
      credential bytes printed); checkpoint, VM, profile and credentials were
      removed by exact name.
  - **Linux local VM (post-#4002/#7272):** partly observed 2026-12-08 on an
    x86_64 KVM host with released `cw v0.4.63` (`838cb532fb`, Linux local VM
    runtime `27636f0244d4`, default workspace image
    `sha256:91fdebc1914f8cf0e5aa67020a91c585d4ef07b6d4721e1dcaa745ffb292c816`),
    in an isolated throwaway `HOME` with a private Secret Service:
    - Wrote the image baseline from clean VM `base-4002` with
      `scripts/ci/verify/scan-token-shapes.py --write-baseline` across
      `image.raw:/lower` and OCI `engine/content/blobs` (`534 s`, `100,138`
      files, `77` baseline lines, scanner hash `f423be8c9751...`).
    - Wrote `off` to the retired `egress-intercept` state-root file (#7272),
      enrolled synthetic Anthropic and OpenAI API keys in local profile
      `walk-4002`, and created VM `walk-4002`. Interception stayed
      unconditionally on (`supervisor.log` logged `event=egress_intercept
      generation=1` and `generation=2` with no `skipped` or `switch=off`, and
      `cw --local create`/`start` showed `placeholders only: agents never hold
      your tokens`).
    - Inside `walk-4002` (`cw run`), verified
      `NODE_EXTRA_CA_CERTS=/run/codewire-host/egress-ca.pem`,
      `ANTHROPIC_AUTH_TOKEN` (`sk-ant-oat01-cwp1_…`, `ANTHROPIC_BASE_URL` and
      `ANTHROPIC_API_KEY` unset), `OPENAI_API_KEY` (`cwp1_…`, `OPENAI_BASE_URL`
      unset), `0` canaries in env, and TLS front-door swaps on
      `https://api.anthropic.com/v1/models` (`401 authentication_error`) and
      `https://api.openai.com/v1/models` (`401 invalid_api_key`, echoing the
      last 4 characters of the synthetic OpenAI key).
    - Planted synthetic user-owned `~/.claude/.credentials.json` and
      `~/.codex/auth.json` (non-Codewire refresh tokens), stopped and started
      `walk-4002`, and confirmed both files survived untouched (identical
      SHA-256 before and after), then deleted them before checkpointing.
    - Planted four random controls (`ctrl_guest` plain and base64 in guest
      home, `ctrl_mem` in live guest process env, `ctrl_state` in host state,
      `ctrl_log` in host logs), created VM checkpoint `ckpt-4002` (`4.0 GiB`
      memory, `3` disks, `4.6 GiB`, pause `326 ms`, state `ready`), and stopped
      `walk-4002`.
    - `scan-credential-canaries.py` (`--debugfs /usr/bin/debugfs`) exited `0`
      in `290 s`: `0` Anthropic canary hits, `0` OpenAI canary hits, and all
      four controls caught (`ctrl_guest` 20, `ctrl_mem` 2, `ctrl_state` 2,
      `ctrl_log` 2).
    - `scan-token-shapes.py` (`--debugfs /usr/bin/debugfs`, `--baseline`,
      `--image-disk` for `image.raw` plus VM and checkpoint `root.raw:/lower`,
      `--image-blobs`) scanned `100,283` files in `504 s`, counted
      `placeholder anthropic 29` and `placeholder cwp1 48`, caught all four
      controls across VM `state.raw`, checkpoint `state.raw`,
      `vmm/memory-ranges` and host state/logs, and found `0` real or synthetic
      bound provider tokens. It exited `1` solely on two `refresh-token-field`
      hits (length `38`) in freed `state.raw` blocks left by the earlier
      deleted synthetic `user-owned-refresh-{1,2}` preservation-test JSON and
      two control-shaped fragments (`len=96` base64 and `len=53` raw) in
      checkpoint `vmm/memory-ranges`.
    - `scripts/ci/verify/workspace-agents.sh` also passed on the same host
      (loopback-only namespace): `claude 2.1.332`, `codex 0.172.0`,
      `gemini 0.62.0`, `kimi 2.1.1`, and `pi 1.0.0` started at their pinned
      versions, `claude-login-compat.py` passed 10/10 cases, and
      `codex-login-compat.py` passed 4/4 cases.
  - **Dev hosted Sandbox:** partly observed 2026-11-28 on Dev (source
    `af17223b15` / `f883f3a943`) with released `cw v0.4.43` under a synthetic
    personal-walk identity:
    - Bound synthetic Anthropic and OpenAI API keys in profile
      `shape-6194-212425` and created Sandbox `shape-6194-212425`, exercising
      both routes inside the Sandbox (`https://api.anthropic.com/v1/models`
      with `ANTHROPIC_AUTH_TOKEN` `cwp1_` placeholder and
      `$OPENAI_BASE_URL/models`, both returning HTTP `401`).
    - Copied `scan-token-shapes.py` and `scan-credential-canaries.py` into
      `/workspace/.scan-6194/` and verified their SHA-256 checksums inside
      the Sandbox.
    - Findings from the walk:
      - Running `scan-token-shapes.py --processes` as root inside the hosted
        Sandbox exited `2` (`cannot read it; run the scan as root` on
        cross-UID `/proc/<pid>/environ`) because hosted Sandboxes drop
        `CAP_SYS_PTRACE` (`CapEff: 00000000a80425fb`).
      - Scanning `/etc` inside the running Sandbox without an image baseline
        reports Debian's shipped `/etc/chromium.d/apikeys` (`google-api-key`,
        offset `114`, length `39`).
    - Running `scan-token-shapes.py` as root over `/home`, `/workspace`,
      `/run`, `/tmp`, `/var/log` and `/etc` (excluding `/workspace/.scan-6194`
      and `/etc/chromium.d/apikeys`) exited `0` across `4,840` files, caught
      both planted controls (`ctrl-anth-home` in
      `/home/codewire/.walk-6194-control.txt` and `ctrl-oai-log` in
      `/tmp/walk-6194-session.log`) and found `0` real tokens.
    - Streaming all readable `uid=1000` and `uid=0` `/proc/*/environ` and
      `/proc/*/cmdline` entries into `scan-token-shapes.py` exited `0`,
      counted `placeholder cwp1 3`, caught `ctrl-anth-home` and found `0`
      real tokens.
    - Streaming Dev cluster logs (`codewire-egress` `egress` container,
      `codewire-credential-service` and the Sandbox pod; `68,924` bytes) via
      process substitution into `scan-token-shapes.py` on the walker's host
      exited `0`, caught `ctrl-stream-log` at offset `68924` and found `0`
      real tokens.
    - Walk output leak check came back clean; Sandbox, profile and
      credentials were removed by exact name.
  - **Dev hosted Sandbox (post-#4002/#7272/#7296):** partly observed 2026-12-08
    on Dev (source `77066b9dfb`, `codewire/deploy` `edf9feea`) with released
    `cw v0.4.63` (`838cb532fb`) under the synthetic personal-walk identity:
    - `scripts/runtime/dev/hosted-interception-gate.sh` (run
      `20261208t113037z-3fb4ce`, Sandbox `ca9d6dd1-70dd-46d5-aace-8722346a927d`)
      passed: `ca_certs=1`, `node_extra_ca_named=1`, `system_store_http=000`,
      `front_door_ready_after_s=0`; `ANTHROPIC_AUTH_TOKEN` prefixed placeholder
      (`sk-ant-oat01-cwp1_…`, `ANTHROPIC_BASE_URL` unset) swapped to `401
      authentication_error` (`placeholder_rid=420daab9-bf71-455a-b4e2-8e9c3b5a031f`),
      made-up key refused `403 selected_credential_only`; `OPENAI_API_KEY`
      placeholder (`cwp1_…`, `OPENAI_BASE_URL` unset) swapped at the
      `api.openai.com` TLS front door to `401 invalid_api_key` echoing the
      gate's synthetic key tail (`openai_rid=8eb8ad6c-d912-4940-9092-6f39b4a8da88`),
      made-up key refused `403 selected_credential_only`; `claude -p` reported
      `0` TLS errors; root canary scan exited `0` with `canary_found=0` and
      controls caught in `file=2`, `environ=2`, `cmdline=2`.
    - Complementary Dev synthetic walk (run `20261208t113403z-9972ba`, Sandbox
      `5a023aef-012d-4e56-97ae-e9be4a93a76a`) verified the same Anthropic and
      OpenAI placeholder projections under both `cw exec` and `cw run`,
      confirmed synthetic user-owned `~/.claude/.credentials.json` and
      `~/.codex/auth.json` survived `cw --cloud stop` + `cw --cloud start`
      untouched (identical SHA-256 before and after), and ran
      `scan-token-shapes.py` as root over `/home`, `/workspace`, `/codewire`,
      `/var/log`, `/tmp` and readable `/proc/[0-9]*/{environ,cmdline}`: exited
      `0` in `12 s` across `4,593` files with `0` unexcused findings, counting
      `placeholder anthropic 1` and `placeholder cwp1 1` and catching all three
      planted controls (`ctrl_file`, `ctrl_env`, `ctrl_cmd`).
    - All temporary Sandboxes, profiles and synthetic credentials were removed
      by exact ID and the CLI sign-in ended cleanly.
  - Not yet observed: real provider sign-ins (`agent-claude`, `agent-codex`,
    `agent-github`) on local VM or Dev, macOS local VM, and Production.

## `agent-own-key`: a process with its own key is left alone

Issues: #3999, #4001.

- **Entry points:** any program in the environment that calls an intercepted
  host with a key of the user's own.
- **States to exercise:**
  - a request carrying the user's own API key;
  - one carrying no credential;
  - one carrying the placeholder together with another credential header;
  - each of the first two on a policy that allows the host by rule, and on
    `locked` or another policy that does not;
  - the placeholder on a path the route does not serve, on `locked` and on
    a policy that allows the host;
  - **an assigned agent under `locked`** (#5215): `claude -p` with the
    selected credential, and `curl` to the provider's host with another key,
    and to another host;
  - **a hosted Sandbox with interception on** (#5555): the user's own key
    and a request with no credential, under `open` and under `locked`;
  - **a host nothing selected names** (#5215), on a local VM and in a
    hosted Sandbox with interception on, while another provider's
    credential is selected: the user's own key to it under `open` and under
    `locked`;
  - **a selection change** (#5215): on a running environment, select a
    credential for that provider, then unselect it;
  - a policy edit on a running local VM that adds, then removes, a rule
    allowing the provider's host.
- **Driving it:** no command yet (#3999, #4001). For the `locked` state:
  `cw --local update NAME --policy locked`, then in the VM
  `claude -p 'Reply with ok.'`,
  `curl -sS -H "x-api-key: $OTHER_PROVIDER_KEY" https://api.anthropic.com/v1/messages`
  and `curl -sS https://example.com/`.
- **Proof:**
  - where the network policy allows the host, the user's own key reaches
    the provider unchanged, and the assigned credential is not used for
    that request;
  - where the policy allows the host, a request with no credential is
    forwarded as sent and gets the provider's own 401;
  - where the policy does not allow the host, both are refused before
    anything is sent, and the refusal log counts them like any name the
    policy refuses. Only a request carrying this environment's placeholder
    on a path its route serves is served there. Selecting a credential
    never widens a network policy;
  - the placeholder on a path the route does not serve is refused before
    any lease, and counted, on `locked` and on every other policy;
  - the placeholder beside another credential header is refused by Codewire
    before it reaches the provider, with an error that says to send one
    credential;
  - **under `locked`, the assigned agent answers** (#5215): `claude -p`
    with the selected credential prints its answer, and `example.com` is
    refused. `cw --local policy list` says `locked  built-in · nothing,
    except the model providers of credentials you selected`, and `cw info`
    says the same under its network policy line. The `curl` with another
    key, and one with no credential, are refused `name_not_allowed` before
    anything is sent (#5215, #5555);
  - **in a hosted Sandbox with interception on** (#5555), on a host a
    selected credential names, the user's own key and a request with no
    credential are both refused `selected_credential_only` with nothing
    sent, under every policy, and the placeholder is served. For an OpenAI
    API key, whose key is served only by `OPENAI_BASE_URL`'s loopback route,
    `api.openai.com` refuses every request through the front door
    `selected_credential_only`, the `codewire-managed` stand-in included
    (#5215). In a local VM the stand-in, a Codewire value, is refused
    `selected_credential_only` with nothing sent, and the user's own key or
    a request with no credential follows the network policy: forwarded
    untouched where it allows `api.openai.com`, `name_not_allowed` where it
    doesn't;
  - **on a host nothing selected names** (#5215), nothing is bound: inside
    the environment the host's certificate is not issued by the front door's
    CA, and its chain verifies against the public roots with that CA left
    out (the guest trusts the CA, so a request that merely succeeds proves
    nothing), and a hosted assignment's interception bindings do not name
    it. The user's own key
    reaches the provider untouched where the network policy allows its host,
    and is refused by the network policy, never `selected_credential_only`,
    where it does not. The selected provider beside it is still served
    through the front door;
  - **after a selection change** (#5215), the change restarts the local VM
    or replaces the hosted Pod. Once a credential is selected, its hosts
    are proxied and the own key on them is refused as above; once it is
    unselected, they are no longer bound and the own key follows the
    policy again. No host is ever bound while nothing selected names it;
  - after a policy edit, the next request follows the new policy: allowed
    once a rule allows the host, refused once it is removed.
- **Gotchas:**
  - Only a request carrying this environment's placeholder is swapped. The
    reply to any other request is passed back as the provider sent it.
  - Locally, a request without a Codewire value on a proxied host follows
    the network policy instead of being refused, because it leaves from the
    user's own machine under their own policy. Hosted, it would leave from
    the platform's side, past the Sandbox's policy, so it is refused (#5555).
  - A deny rule on an intercepted host refuses everything to it, the
    placeholder's own requests included. A policy that merely does not
    list the host still serves the placeholder's requests.
    `policy-deny` (#5456) walks denying `api.anthropic.com` under a policy
    derived from `locked` so `claude -p` is refused in one VM without revoking
    the credential.
- **Observed:**
  - **Linux local VM (2026-11-21, main `e62d4d033`, #5215):** with
    interception on, a private keyring, and one synthetic Anthropic API key
    selected. Under `locked`: the placeholder's request reached Anthropic
    (Anthropic's own 401 for the synthetic key); `curl` to
    `api.anthropic.com` with another key and with no credential got 403
    `Codewire-Refusal: name_not_allowed` in 16 and 13 ms; `example.com` did
    not resolve. Under a policy allowing `api.anthropic.com:443`, all three
    Anthropic requests were forwarded and got Anthropic's own 401.
  - **Dev & Linux local VM selection/unselected-host walks (2026-11-25,
    source `2974028837`, recorded on #5215):** with synthetic Anthropic and
    OpenAI API keys (under `with-dev-personal-walk.sh` on Dev and
    `local-smoke-isolation.sh` on Linux KVM). On both surfaces, with only
    Anthropic selected, `api.anthropic.com` served a front-door CA leaf
    (placeholder swapped to Anthropic's 401; placeholder beside `x-api-key`
    got `400 credential_conflict` locally; own key and no credential got
    `403 selected_credential_only` on Dev and followed policy locally),
    while unselected `api.openai.com` served a public CA leaf (`Google Trust
    Services WE1`), reached OpenAI untouched under `open` (401
    `invalid_api_key`), and never connected under `locked`. After selecting
    OpenAI and updating the environment, `api.openai.com` moved to the front
    door's CA; after unselecting and updating again, it returned to the
    public CA. Base symptom observed on `2974028837` before `#6478`/`#6481`:
    while OpenAI was selected, requests to `https://api.openai.com/v1/...`
    got a bare `403 denied` on both Dev and local VM.
  - **Dev post-#6478 walk (2026-12-06, Dev source `132d0f4a20`,
    `codewire/deploy` `2bfc93b5`, `cw v0.4.51`, #5215):** scratch Sandbox
    `543d9f34-a679-474f-98f9-c1cba28932aa` under the synthetic personal-walk
    identity with synthetic Anthropic and OpenAI API keys in one personal
    profile (`OPENAI_API_KEY=codewire-managed`, `OPENAI_BASE_URL` set,
    `ANTHROPIC_AUTH_TOKEN` `cwp1_` placeholder, zero canary leakage). Both
    `api.openai.com:443` and `api.anthropic.com:443` served leaves from
    `Codewire hosted egress CA`. On `api.openai.com`, `GET /v1/models` and
    `POST /v1/chat/completions` with the stand-in, `GET /v1/models` with a
    synthetic user-own key, and `GET /v1/models` with no credential all
    returned `403 Codewire-Refusal: selected_credential_only` (replacing the
    bare `403 denied` symptom from `2974028837`), while
    `$OPENAI_BASE_URL/models` with the stand-in swapped the synthetic key
    and received OpenAI's own `401 invalid_request_error`. On
    `api.anthropic.com/v1/messages`, the placeholder swapped (`401
    authentication_error`), and user's own key / no credential both returned
    `403 selected_credential_only`. Sandbox, profile, and both synthetic
    credentials were deleted by exact ID and confirmed absent from fresh
    listings.
  - **Linux local VM post-#6481 walk (2026-12-06, x86_64 KVM, released
    `cw v0.4.51` / `6b480610b3`, runtime `270310f57e2e`, isolated via
    `local-smoke-isolation.sh`, `event=egress_intercept generation=1
    switch=on`, #5215):** synthetic Anthropic (`walk-a`) and OpenAI
    (`walk-o`) API keys in local profile `walk`. `api.openai.com:443` served
    a leaf from `Codewire environment egress CA` (`OPENAI_API_KEY` stand-in
    and `OPENAI_BASE_URL` set, zero canary leakage).
    - Under `open`: the `codewire-managed` stand-in was refused `403
      Codewire-Refusal: selected_credential_only` across `Authorization:
      Bearer`, `Authorization: bearer`, `x-api-key`, and `api-key` headers
      (replacing the bare `403 denied` symptom from `2974028837`); user's
      own key and no credential were forwarded untouched to OpenAI (`401
      invalid_request_error`); `$OPENAI_BASE_URL/models` with the stand-in
      swapped the synthetic key (`401 invalid_request_error`).
    - Under `locked` (`cw --local update ... --policy locked --yes`):
      `cw policy --local list` printed `locked  built-in · nothing, except
      the model providers of credentials you selected`; `cw --local info`
      printed `Network policy: locked` followed by `selected model
      credentials still reach their providers`; on `api.openai.com`, the
      stand-in returned `403 selected_credential_only`, and own key / no
      credential returned `403 Codewire-Refusal: name_not_allowed`.
    - Live policy edit on the running VM beyond built-ins (`cw policy
      --local create walk-custom --from locked` and `cw --local update ...
      --policy walk-custom --yes`): at `rev 1` (allows nothing), stand-in
      returned `403 selected_credential_only` and own key / no credential
      returned `403 name_not_allowed`; after live `cw policy --local allow
      walk-custom api.openai.com:443` (`rev 2`, `Enforced now in:
      walk5215-vm`), stand-in stayed `403 selected_credential_only` while
      own key and no credential were forwarded untouched to OpenAI (`401
      invalid_request_error`); after live `cw policy --local rm walk-custom
      api.openai.com` (`rev 3`, `Enforced now in: walk5215-vm`), own key and
      no credential returned to `403 name_not_allowed`. VM, scope, and
      isolated root were removed cleanly afterward.
  - **Not yet observed:** `claude -p` under `locked` (needs the owner's real
    Claude sign-in), a placeholder on a path its route does not serve,
    routed `*.chatgpt.com` with a real ChatGPT sign-in, macOS local VM, and
    Production.

## `agent-fail-closed`: losing the front door never opens a direct path

Issues: #3999, #4001.

- **Entry points:** none for a user. An operator ends the environment's front
  door process, or the credential broker.
- **States to exercise:** the front door killed while an agent runs; the
  credential broker killed; the credential broker's routine renewal, every
  600 seconds; either one missing when the environment starts.
- **Driving it:** no command yet (#3999, #4001).
- **Proof:**
  - after the front door ends, or while no credential broker is paired with
    it, a request to an intercepted host fails at once, and no connection
    leaves for that host from the egress broker;
  - other destinations keep following the network policy;
  - **a credential broker replaced by its successor keeps interception**
    (#3999, #4884): the successor pairs again with the same front door, a
    request in flight on the predecessor is answered, and later requests are
    served with the same placeholder and the same authority. A broker the
    authority restarts after a crash pairs the same way. Only the runner's
    end, or the front door's exit, ends interception for the boot, and the
    runner's log records the front door's exit; a stop and start restores
    it;
  - a credential broker that finds no front door to pair with refuses to
    deliver a login rather than hand the VM the real one;
  - an environment whose front door cannot start does not start with
    interception half on: it reports the failure, and a stop and start
    restores it;
  - **a start that fails because the front door stopped says so** (#3999,
    #4916). When the front door ends, or refuses the sockets it was sent,
    before the VM reports started, the start's error reads "The
    environment's interception front door stopped while it started
    (STAGE)" and says to start the environment again; the environment's
    error code is `front_door_STAGE`, and the start fails as soon as the
    front door has stopped. It is not reported as the guest shutting down,
    which only follows from it. `received_dead` is the stage
    for a socket that reached the front door already at end of file: on
    macOS a socket can die in flight under load. The runner's log has the
    same stage on its `front_door_pairing` line, and for a later credential
    broker's socket the front door does not take, `outcome=front_door_dropped`
    with the stage, after which the next broker pairs;
  - **a front door that ended is shown** (#5216, the `lost` state of
    #4912). Once it has ended without a stop being asked for,
    `cw --local info NAME` shows, under its `Credentials` row,
    `! agents can't reach their providers; restart the VM`,
    then `→ cw --local restart NAME` (`->` where `cw` draws ASCII, such
    as under `TERM=dumb`), and `--output json` carries
    `"interception": {"state": "lost"}`. `cw doctor` names the VM with the
    same step. A front door the runner stops, for a stop or a restart, is
    not shown.
- **Gotchas:**
  - a request that hangs is a failure of this step, even though nothing
    leaked;
  - SIGTERM ends the front door at once: it has no handler, and nothing it
    inherits blocks or ignores the signal
    (`sigterm_ends_a_serving_front_door_at_once`). The 20 s the 2026-11-17
    walk saw after a SIGTERM was not reproduced (#5216).
- **Observed:** partly, in the same run as `agent-vm-interception` (Linux
  local VM, 2026-11-18, source 582326b40, recorded on #3999). With the
  front door killed, a
  request to the intercepted host ended at once with a closed connection
  while the VM kept running, and a stop and start restored it. The request
  was served after each of two routine renewals of the credential broker,
  each successor recorded as paired with the same front door. Not yet
  observed: that no connection leaves the egress broker for that host (the
  run shows the guest's request ended at once, not the broker's refusal
  record, #5058); other destinations still following the policy; the
  credential broker killed; either one missing when the environment
  starts.

  Also observed, on a macOS local VM (v0.4.24, 2026-11-19, #5216): SIGTERM
  to the front door by its PID ended it within 2 s, and the VM stayed
  running. `curl` to the intercepted host then failed in 50 ms (exit 7,
  connection refused), but `claude -p` printed nothing until a 120 s cap
  ended it: Claude Code retries a refused connection silently. The
  connection fails at once; the agent does not, which is why the ended
  front door must show in `cw --local info` and `cw doctor`.

  The ended front door shown (#5216), on a Linux local VM (x86_64, KVM),
  2026-11-19: host `cw` built from main 911a51f01, with the guest runtime
  of main 8f3a2d502 (no guest change between the two), a synthetic
  Anthropic API key and the switch on. Before, `cw --local info` had no
  such line and `cw doctor` said `local VM egress ok`. SIGTERM to the
  front door by its PID ended it within 0.1 s (`event=front_door_exited
  signal=15`) and the VM kept running. Then `cw --local info lp-walk`
  showed `Credentials: ! agents can't reach their providers; restart the
  VM` and the restart line, `--output json` carried `"interception":
  {"state": "lost"}`, and `cw doctor`'s `local VM egress` check warned
  "agents can't reach their providers in lp-walk", naming
  `cw --local restart NAME`. `curl` from the VM to the intercepted host
  failed in 26 ms (exit 7). `cw --local restart lp-walk` took 15 s, after
  which neither line showed and a new front door was paired. Under
  `TERM=dumb` that build's restart line drew `→` where the rest of `cw`
  drew `->`; the line now takes `cw`'s own glyphs.

## `agent-switch-off`: retired (#4002, #7272)

Issue: #3999; retired by #4002 (#7272).

The temporary local `egress-intercept` rollback file in the local VM state root
was retired in #7272 (`For #4002`). Local VM interception is now unconditionally
on for every boot that can intercept; any pre-cutover `egress-intercept` file
left on disk is ignored and never disables interception or re-enables direct
delivery. Hosted Sandboxes likewise have no interception switch (#7250).

## `local-vm-disk-cleared`: a boot that intercepts after one that didn't starts with no earlier sign-in on the disk

Issue: #6277.

- **Entry points:** `cw --local start` of a VM whose last boot didn't
  intercept: the switch was `off`, the boot skipped interception, or the VM
  was made by a `cw` before interception was on by default (v0.4.31 and
  earlier). `cw checkpoint ls`, `inspect` and `restore`, and
  `cw create --local --checkpoint`, for its checkpoints.
- **States to exercise:**
  - a VM on a local profile with Claude and Codex sign-ins, booted with the
    switch off, then stopped, switched on and started;
  - a VM created on v0.4.31 with sign-ins, then started on this build;
  - a clearing that fails: the start is refused; then the same start with
    `--start-with-uncleared-disk` on a local profile, and the override
    refused on a platform profile;
  - checkpoints taken before this build, with interception on and off, one
    taken after a start with the override, and one taken after the clearing;
  - this build's `cw` against an older supervisor (protocol 26) that still
    serves a running VM: a start of another VM with a profile.
- **Driving it:** on Linux and on a Mac, with synthetic canary sign-ins
  only. Boot with the switch off, so the canary logins are delivered and
  rewritten at least once, and stop. Then switch on, start, take a
  checkpoint, and stop. Scan the stopped state disk and the checkpoint's
  disk with the canary scan and the shape scan (`no-token-at-rest`).
- **Proof:**
  - the start after the switch is turned back on logs `egress_intercept
    switch=on` with no `skipped`, then `state_disk_clear outcome=cleared`,
    before the runner starts;
  - neither scan finds a canary or a provider shape in the stopped state
    disk or in the new checkpoint's disk, read with and without a journal
    replay;
  - the next start logs no clearing, because the marker is there;
  - an upgraded VM's first start on this build clears its disk the same way;
  - a failed clearing refuses the start with `state_disk_not_cleared` and
    the three ways out, pointing to `logs/supervisor.log`, whose
    `state_disk_clear outcome=failed` line names the step. The override
    starts a local-profile VM,
    is logged as `outcome=overridden`, and clears again at the next start.
    A platform-profile VM refuses the override;
  - `cw checkpoint ls` flags the checkpoints taken without interception,
    before this build, or after the override start, and not the one taken
    after the clearing; restoring or forking a flagged one with interception
    on is refused by name;
  - through the older supervisor, the start is refused, naming its protocol
    and the way out (stop its VMs so `cw` replaces it); with the override
    it starts with a note, and a platform-profile VM refuses the override;
  - the time the clearing took on a state disk with 20 GiB in use is
    recorded.
- **Gotchas:** clearing changes only the VM's own image. A checkpoint that
  shares its blocks keeps its own copy, and host blocks freed by the
  punching are protected only by host disk encryption. On an upgrade, while
  the previous install's supervisor still runs a VM, `cw` refuses every
  change to local VMs first (`Your local VMs … still run on the cw you
  updated from`), so the protocol-26 refusal isn't what a user sees there.
  No released build's checkpoint reaches `checkpoint_disk_uncleared`: one
  from v0.4.31 is `unrestorable` under this build's guest runtime.
- **Observed:** Linux (x86_64, KVM), 2026-11-25. The `cw` (the featured
  synthetic-sign-in build) and the guest runtime came from `main` at
  a76dad14ba. The walk used a scratch `HOME` and synthetic Claude and Codex
  sign-ins. Every disk scan ran in a scanner VM, never on the host (#6277).
  - Off, then on: the start logged `egress_intercept switch=on`, then
    `state_disk_clear outcome=cleared removed_logins=2`, and both login files
    held placeholders. The next start logged no clearing.
  - The raw-byte canary scan found 2 matches each in the state disk before
    the clear and in the checkpoint taken with interception off, and 0 in
    the state disk after the clear and in the checkpoint taken after it.
    The shape scan didn't run: the scanner guest has no tmpfs large enough
    to spill to.
  - `cw checkpoint ls` showed the two checkpoints as `uncleared` and
    `ready`. Restoring or forking the first was refused with
    `restore_interception_switched_on`, with or without the override.
  - With 13 GiB in use on a 20 GiB state disk, the clearing took about
    334 ms, and the start 14.5 s.
  - A clearing made to fail, by zeroing the stopped disk's superblock,
    refused the start with `start_state_disk_not_cleared` and logged
    `outcome=failed step=check`. The override was logged as
    `outcome=overridden`, and after the superblock was restored the next
    start cleared again. On a platform profile, as the Dev personal-walk
    identity, the override was refused and nothing was logged as
    overridden.
  - A VM made by v0.4.31 cleared on its first start on this build
    (`removed_logins=0`, with an API key), and not on the next.
  - The walk found that `cw` printed only the code for a failed clearing.
    #6435 adds the ways out and the supervisor-log step, and #6451 keeps
    only the latest failure.

  macOS (Apple silicon), 2026-11-25, `cw` (featured build) and guest
  runtime from `main` at c6470caabd. Off, then on, gave the same log lines
  (`removed_logins=2`), placeholders and flags. The canary scan, in a
  scanner VM, found 2 matches before the clear and 1 in the interception-off
  checkpoint, taken before Claude's login had arrived, and none after the clear, in the checkpoint taken after it or
  in either Docker disk. The clearing took 1.2 s with 0.3 GiB in use. The
  failure, override, upgrade and platform states weren't walked on macOS.

## `agent-hosted`: a hosted Sandbox's front door serves that Sandbox alone

Issue: #4001. This step adds what only the hosted placement has to prove;
`agent-claude`, `agent-codex`, `agent-own-key` and `agent-fail-closed` are
walked on a hosted Sandbox as well. The spec is "Hosted interception" in
[SECRETS-AND-CREDENTIALS.md](../dev/SECRETS-AND-CREDENTIALS.md).

**Done when** (owner, 2026-11-19, #4001): every connected agent credential
goes through the proxy in a cloud Sandbox on Dev, with the switch on, and no
real token is inside the Sandbox. Each row below is walked on Dev:

| Credential | Walked by | Proof inside the Sandbox |
| --- | --- | --- |
| Claude sign-in | a `claude -p` turn, then `/usage` and the plan display | the turn answers, `/usage` and the plan show; the login file's access token is a `sk-ant-oat01-cwp1_…` placeholder (#5159; not yet observed) |
| Claude subscription token | a `claude -p` turn, under `cw run` and under `cw exec` | `CLAUDE_CODE_OAUTH_TOKEN` is a `sk-ant-oat01-cwp1_…` placeholder in both (#6179, #5159; synthetic placeholder shape verified on Dev `224d1a029f` under `cw exec` and `cw run`, 2026-12-06; live `claude -p` turn with a real token not yet observed) |
| Anthropic API key | a `claude -p` turn | `ANTHROPIC_AUTH_TOKEN` is a `sk-ant-oat01-cwp1_…` placeholder and `ANTHROPIC_API_KEY` is unset (#5159; synthetic placeholder shape and front-door swap verified on Dev `224d1a029f` by `promote-dev` `99548` `hosted-interception-gate.sh`, 2026-12-06; live `claude -p` turn with a real key not yet observed) |
| Codex sign-in | a `codex exec` task, with account routing | `~/.codex/auth.json` holds placeholders in Codex's JWT shape |
| OpenAI API key | a `codex exec` task on the key | `OPENAI_API_KEY` holds this Sandbox's `cwp1_…` placeholder, `OPENAI_BASE_URL` is unset, and `api.openai.com` goes through the TLS front door (#4002, #7272, #7296; synthetic placeholder shape under `cw exec` and `cw run`, `OPENAI_BASE_URL` unset, TLS front-door swap with synthetic key tail echo, and `403 selected_credential_only` refusal for a made-up key verified on Dev `77066b9dfb`, `codewire/deploy` `edf9feea`, via `hosted-interception-gate.sh` and synthetic walk on 2026-12-08; live `codex exec` turn with a real key not yet observed) |
| GitHub | `git clone` and `git push` over HTTPS, and `gh api user` | `git credential fill` and `gh auth token` give a placeholder or nothing; until GitHub's hosts are intercepted (#4001, after #5463), Git and `gh` use today's loopback route, which holds no token in the Sandbox either |

For each, the Sandbox's volume, environment, login files and process
arguments hold no real token, and direct delivery is retired (#4002).
Synthetic API-key and token-shape checks observed on Dev `77066b9dfb`
(2026-12-08); live real-token agent turns not yet observed.

- **Entry points:** none for a user. Interception is a deployment setting
  for hosted Sandboxes (#4001).
- **States to exercise:**
  - each credential in the table above, one Sandbox per credential form or
    one Sandbox selecting them all;
  - the switch off: the same Sandbox behaves exactly as today;
  - the switch on with a placeholder key the credential service cannot
    read;
  - the switch on with an epoch's Open that carries no placeholders (a
    credential service that predates them);
  - an epoch renewed while an agent runs, and a rebind to another Anthropic
    credential while one runs;
  - two Sandboxes of different users on one node, each with a Claude
    credential;
  - one Sandbox's front door session opened with another Sandbox's token;
  - a Claude turn with interception on, and the same turn on today's relay
    path;
  - the same Claude credential under `cw run`, under `cw exec`, in a
    `cw shell` and over SSH (#6179);
  - `cw-egress`'s logs and configuration after a session;
  - a `cw-egress` rollout, and a `cw-egress` restart, under a running
    Sandbox that has made intercepted calls;
  - a Sandbox claimed from the warm pool;
  - an intercepted request made at once after `cw create` (#6267);
  - the Sandbox's trust before any agent runs: a new intercepted Sandbox,
    one not intercepted, an image that sets its own
    `NODE_EXTRA_CA_CERTS`, and an image with no system bundle (#6072);
  - the credential service unreachable for longer than a certificate's
    life;
  - a Sandbox's leaves (`SECRETS-AND-CREDENTIALS.md`, "Hosted interception
    leaves"): before its bind, after it, across a `cw-egress` restart and a
    move to another node, and with the credential service stopped;
  - a front-door session ended by `cw-egress`'s token expiry, and reopened;
  - orchestration refusing the session: hosted interception off there, or the
    Pod denied;
  - bindings no front door can serve: an exact name on a port other than
    443, and a suffix other than the Codex slot's `chatgpt.com`;
  - the Codex slot, with an account whose `accounts/check` names a routed
    origin one label under `chatgpt.com`, and requests to names under it
    that are not one label (#6195);
  - a credential added to a running Sandbox, changing its bound hosts;
  - a Sandbox destroyed after its first intercepted call.
- **Driving it:** no command yet (#4001).
- **Proof:**
  - before the owner walks (#4001's switch-on gate): in a Sandbox whose
    profile selects a credential that is not the owner's (a synthetic one on
    Kind, or Dev's test identity, #6074), the front door has its leaves and
    one agent request to an intercepted host is answered through it, under
    the Sandbox's CA. A CA installed and named is not enough: the leaves come
    from orchestration through the Pod's relay epoch, and without them every
    intercepted handshake is dropped;
  - each row of the table above holds;
  - `cw run`, `cw exec`, `cw shell` and SSH each name the same Anthropic
    placeholder, and a `claude -p` turn answers from each; before #6179,
    `cw exec` named none and Claude Code said it was not logged in. The
    same placeholder in all four was observed on Dev, 2026-11-25, with a
    synthetic Claude token: each leg's turn went through the front door,
    which named its request ids, and got the provider's 401. A turn that
    answers waits for #4001's owner walk;
  - a Sandbox's front door delivers no real Claude or Codex login: an epoch
    that serves the front door delivers placeholder logins or none;
  - with the switch off, the Sandbox's logins, variables and requests are
    exactly today's;
  - with an unreadable placeholder key the epoch's admission is refused, so
    no Open reaches the Sandbox and its agents fail with a refusal;
  - with the switch on and no placeholders in the epoch's Open, the Sandbox
    projects no agent credential and its agents fail with a refusal, never
    through the loopback routes; the daemon's logs hold no placeholder;
  - a renewed epoch keeps the agent's placeholder and its turns go on; after
    a rebind to another credential a new agent gets the new placeholder,
    and one started before it is answered 403 `selected_credential_only`,
    from at most 60 seconds after the rebind until it restarts;
  - a front door session for one Sandbox is refused another Sandbox's
    token, and no request of one Sandbox is ever served with the other's
    credential;
  - a Claude turn's time to its first token and its streaming rate through
    hosted interception are recorded beside the same turn on today's relay
    path, on the same Dev node;
  - the real token appears nowhere in `cw-egress`'s logs or configuration,
    beside the check inside the Sandbox that `agent-claude` makes;
  - an intercepted connection opened after a `cw-egress` rollout, and
    after a `cw-egress` restart, is served under the same CA the Sandbox
    installed at its start. The Sandbox installs nothing new, and a
    process that was already running keeps working;
  - an intercepted request made at once after `cw create` is answered on
    its first try, and the time from the bind to the first served handshake
    is recorded (#6267; observed on Dev, 2026-11-24: 8.85 s). `cw create`
    returns only after the front door's first leaves are in, so a request
    from outside the Sandbox never meets the handshake's wait for them;
  - a Sandbox claimed from the warm pool gets its CA at the claim, since a
    member's daemon starts its egress only once bound. Its first egress
    session carries the CA its trust record names, and it serves
    intercepted hosts under that CA, with its binding, trust record, CA row
    and installed CA in agreement (#6200; observed on Dev at 694706e718,
    2026-11-24, #6200 comment 139927);
  - a new intercepted Sandbox has its CA at
    `/codewire/run/egress-trust/ca.pem` before anything runs, with the
    same digest as the certificate its binding stores. A session, `cw exec`
    and SSH all name it as `NODE_EXTRA_CA_CERTS`, name the bundle beside it as
    `REQUESTS_CA_BUNDLE` (#7611), and name that bundle as `CODEX_CA_CERTIFICATE`
    while Codex is selected. Node and Python `requests` (`uv run --with
    requests python3 -c "import requests; requests.get(...)"`) reach an
    intercepted or host-bound host with no extra flags, and that host's issuer
    is the Sandbox's CA (Python `requests` + post-boot `update-ca-certificates`
    + explicit `REQUESTS_CA_BUNDLE` override not yet observed). When
    `certutil` (`libnss3-tools`) is present in the image, the hosted daemon
    also installs the CA into `$HOME/.pki/nssdb` (`C,,`) so Chromium verifies
    intercepted hosts such as `https://github.com` without
    `ERR_CERT_AUTHORITY_INVALID` (#7894; post-rollout Dev observation not yet
    observed). A Sandbox that
    is not intercepted has a comment there and names nothing. An image's or
    project's own `NODE_EXTRA_CA_CERTS` or `REQUESTS_CA_BUNDLE` is kept (#6072,
    #7611);
  - no CA key is on a node: `cw-egress` holds only certificates for the
    hosts the Sandbox's credentials bind, each valid for at most an hour;
  - with the credential service unreachable past a certificate's life,
    an intercepted host fails closed, its refusals are recorded as
    `intercept_unavailable`, and the Sandbox's status shows it.
    Its other egress is unaffected, and interception returns by itself
    when the service does;
  - an unbound Sandbox's front door has its CA but no leaf; once bound, its
    leaves name exactly its binding's hosts and end within an hour;
  - the CA certificate's digest inside the Sandbox is the same before and
    after a move to another node;
  - a canary leaf key is found in no log of `cw-egress`, orchestration or
    the credential service;
  - a front-door session that ends at `cw-egress`'s token expiry is
    reopened within seconds, and the next intercepted request is served;
  - while orchestration refuses the session, every intercepted request fails
    closed and the Sandbox's other egress works; once it accepts, they are
    served again without a restart;
  - an exact name the front door can't serve is refused on its bound port
    as `intercept_unavailable` and never dialled, while other egress works;
    a suffix binding other than the Codex slot's `chatgpt.com` leaves the
    Sandbox with no egress through `cw-egress`;
  - with Codex selected, the Sandbox's leaf names `chatgpt.com` and
    `*.chatgpt.com`, and a Sandbox without Codex gets no wildcard. Codex's
    model call to its routed origin one label under `chatgpt.com` is
    answered through the front door, and the provider receives the
    credential's `chatgpt-account-id`, never the one the agent sent.
    `a.b.chatgpt.com` and a Host with a trailing dot are refused at the
    front door, and `xchatgpt.com` and `chatgpt.com.example` are never
    intercepted; none of them gets the credential (#6195);
  - after a change to the bound hosts, the new set is intercepted and a
    host no longer bound is ordinary egress again;
  - once a Sandbox is destroyed, its environment's placeholder key row is
    gone, and every other environment's key is unchanged;
  - with the Codex slot selected, `auth.openai.com` is bound and has a leaf
    beside `chatgpt.com`; Codex's own refresh there is answered as in
    `agent-codex`, and a request there without the managed marker is
    refused 403 `invalid_request` with nothing sent. Without the Codex slot
    it is ordinary egress (observed on Dev, 2026-11-29, #6197).
- **Gotchas:**
  - Hosted interception is always on, and its off switch is never used
    (#6201), so no state here flips it.
  - The search for the real token is done by its holder, without
    printing it; the tool is owned by #3999.
  - A host bound as a suffix is served for names one label under it. A
    deeper name fails its handshake on a hosted Sandbox; a local VM
    completes the handshake and then refuses it (#6195). No real routed
    origin has been observed yet; the first `agent-codex` run records its
    depth (#4947).
- **Observed:** partly, on Dev, 2026-11-29, Dev source `8c68d9ecd4` (`services`
  `sha256:93ab20ee…`, `cw-egress` `sha256:102313b8…`), `cw` v0.4.26, using one
  temporary scratch Sandbox (`walk6197-20261129t105503z-f347be`), scratch
  non-default personal profiles, and two synthetic canary-marked Anthropic API
  keys (all scratch objects deleted by exact id afterwards; full request ids
  and timing lines on #6197):
  - **Swap, `cw update` reselect, and mid-run revoke (`curl` and Claude Code
    `2.1.332`):**
    - initial key A placeholder (`cwp1_`, 48 chars, no canary, `ANTHROPIC_API_KEY`
      and `ANTHROPIC_BASE_URL` unset) swapped to Anthropic (`401
      authentication_error`, `provider_requests=1`, `cache=miss`), and
      `claude -p` showed Anthropic's 401 ("Not logged in · Please run /login");
    - after moving the Sandbox onto a second scratch profile selecting key B via
      `cw --cloud update … --profile platform:id:… --yes` (managed restart),
      A's kept placeholder was refused `403 selected_credential_only`
      (`provider_requests=0`) via both `curl` and `claude -p`, while a new
      process got a distinct 48-char `cwp1_` placeholder swapped to key B
      (`401 authentication_error`, `provider_requests=1`, `cache=hit`);
    - revoking key B mid-run immediately answered `403 credential_revoked`
      (`cache=bypass`, `provider_requests=0`) via both `curl` and `claude -p`.
  - **Real server-side Claude sign-in refresh:** binding expired real sign-in
    `claude-login` (last refreshed 2026-11-23) triggered a serialized broker
    refresh (`reserved`→`started`→`staged`→`committed`, `material_generation`
    23→24, `revocation_generation` 24→25) and delivered a 48-char `cwp1_`
    placeholder login into `~/.claude/.credentials.json`; `claude -p` answered
    `WALKOK` (`exit=0`) with no restart and no sign-in prompt.
  - **Codex's own refresh at `auth.openai.com` (#6197):** without the Codex
    slot, `auth.openai.com` was ordinary egress (Let's Encrypt); with
    `codex-signin` selected, `interception leaves issued` signed
    `auth.openai.com` beside `chatgpt.com` and `*.chatgpt.com` (`CN = Codewire
    hosted egress CA`). Backdating `last_refresh` in `~/.codex/auth.json` to
    `2026-11-01T00:00:00Z` made `codex exec` (`codex-cli 0.160.0`) refresh
    against `POST https://auth.openai.com/oauth/token`, answered locally in
    `0.912 ms` (`status=200`, `cache=hit`, `provider_requests=0`) with the same
    `cwp1_` placeholder and a fresh `last_refresh`, and `codex exec` answered
    `ok`. Direct probes confirmed managed marker `POST /oauth/token` answered
    `200` (`provider_requests=0`), while non-marker `POST /oauth/token` and
    `GET /authorize` each answered `403 {"error":"invalid_request"}`
    (`cache=bypass`, `provider_requests=0`).
  - **Findings on Dev `8c68d9ecd4`:**
    1. **Live personal profile edit (`#6745` `f883f3a943`) fails 503 while a
       bound Sandbox is running:** `cw credentials --cloud --profile id:… set
       anthropic id:…` returned `Access profile service unavailable` (`HTTP 503`)
       because PostgreSQL trigger `public.codewire_workspace_binding_immutable()`
       rejected `sync_live_workspace_binding`'s `UPDATE
       sandbox_workspace_bindings SET managed_credential_clients = $2,
       projection_selection_sha256 = $3 …` with `SQLSTATE 23514` (`"workspace
       binding is immutable except its release"`), rolling back the profile edit.
    2. **`platform.claude.com` omitted from hosted interception leaves:** with
       `claude-login` selected (`managed_credential_clients = v2:55`,
       `ANTHROPIC_SIGN_IN_BIT` set), `front_door_hosts()` bound
       `platform.claude.com` in `cw-egress`, but
       `RouteHost::interceptable_when()` (`crates/codewire-credential-broker/src/network.rs`)
       omitted `CLAUDE_TOKEN_HOST` from the signed leaf hosts, so direct TLS
       connections to `platform.claude.com:443` (Claude Code's own managed
       refresh endpoint) dropped the handshake (`http=000`).
  - **Re-walk on Dev `5f93780a58` (`#6774`, `codewire/deploy` `9440a6c790`,
    2026-11-29, `cw` v0.4.26; temporary scratch Sandbox `walk6774-20261129`,
    scratch profile `walk6774-profile`, and two synthetic Anthropic keys all
    deleted by exact id afterwards):**
    1. **Claude's own managed refresh at `platform.claude.com:443` passed
       (#6197):** binding existing real sign-in `claude-login` into the scratch
       profile produced an interception leaf signed by `Codewire hosted egress
       CA` with `DNS:platform.claude.com` in SAN; `claude -p` (`2.1.332`)
       answered `WALKOK`, backdating `claudeAiOauth.expiresAt` to `1000`
       refreshed cleanly (`REFRESHOK`, `expiresAt=2111317553594`, same `cwp1_`
       placeholder hash, no sign-in prompt or restart), direct managed
       `POST /v1/oauth/token` with `client_id` returned `200` (`expires_in=315360000`,
       rotated marker), and non-marker `POST /v1/oauth/token` and
       `GET /oauth/authorize` each returned `403 {"error":"invalid_request"}`.
    2. **Live personal profile hot-sync (#6736) — trigger 503 fixed, new
       post-edit launch denial observed:** `cw credentials --cloud --profile
       id:… set anthropic id:…` while `walk6774-20261129` was running now
       succeeded (`exit 0`, no HTTP 503) and advanced `profile_revision`
       (`1→2`, Sandbox stayed `running`, `operation_generation=1`), **but**
       immediately afterwards (and still 8+ minutes later with no restart)
       every `cw --cloud exec` and `cw --cloud run` into that running Sandbox
       failed with `environment launch denied or expired`. Stopping and
       starting the Sandbox (`cw --cloud stop` + `start`) restored `cw --cloud
       exec` immediately, and a second live edit (`2→3`) reproduced
       `environment launch denied or expired` again.
  - **Joined front-door 120 s idle end (#4963, Dev source `609828ede5`,
    `codewire/deploy` `71fe9bd6892c`, 2026-12-01):** two independent scratch
    hosted Sandboxes (`9602dcab-011f-4fa4-9b6c-97c771566a4b` and
    `313dc2bf-3115-47db-987e-45db323dedf5`) created under the synthetic Dev
    personal-walk identity with synthetic Anthropic (front door) and OpenAI
    (loopback) canary keys each served an initial `api.anthropic.com/v1/models`
    probe through `/codewire/run/egress-trust/ca.pem` (`HTTP 401`,
    `authentication_error`, `codewire-refusal=none`, `placeholder=reused`),
    sat completely idle for 135 s (`> 120 s` `FRONT_DOOR_IDLE`; in run 2,
    hitting the idle end ~19 s prior to epoch 1's expiry) with zero
    `front-door credential session ended` warnings in `codewire-credential-service`
    and zero non-clean `a front-door session ended` errors in `codewire-egress`,
    and then served a second intercepted probe cleanly on a fresh joined
    front-door stream (`HTTP 401`, `authentication_error`,
    `codewire-refusal=none`) while the loopback OpenAI route stayed healthy
    (`HTTP 401`, `invalid_api_key`). Every scratch Sandbox, profile, and
    synthetic credential was deleted by exact ID afterwards (#4963).
  - **Anthropic placeholder prefix (`sk-ant-oat01-cwp1_…`, #5159, Dev source
    `224d1a029f`, `codewire/deploy` `acfb4936`, `promote-dev` `99548`,
    2026-12-06):**
    - **Anthropic API key:** `promote-dev` run `99548` job `751228`
      (`scripts/runtime/dev/hosted-interception-gate.sh`) verified
      `ANTHROPIC_AUTH_TOKEN` matching `^sk-ant-oat01-cwp1_[A-Za-z0-9_-]{43}$`
      (`key_is_placeholder=1`, `key_is_canary=0`), `placeholder_http=401`
      (`authentication_error`), `madeup_http=403` (`selected_credential_only`),
      and `claude_tls_errors=0`.
    - **Claude subscription token (`claude-token`):** walked via
      `scripts/runtime/dev/with-dev-personal-walk.sh` with a synthetic
      `claude-token` bound to a scratch profile; inside the Dev Sandbox,
      `CLAUDE_CODE_OAUTH_TOKEN` matched
      `^sk-ant-oat01-cwp1_[A-Za-z0-9_-]{43}$` (`len=61`, `ANTHROPIC_API_KEY`
      unset, zero canary bytes) under both `cw --cloud exec` and `cw --cloud
      run`. Scratch Sandbox, profile, and credential were deleted afterwards.
    - **Not yet observed:** real Claude sign-in (`claude -p` turn and `/usage`
      with a live provider token).
  - **Not yet observed:** live personal profile hot-sync succeeding without
    restart (#6736), `/usage` and plan display on Dev, GitHub push, OpenAI API
    key, routed Codex origins, multi-user isolation, `cw-egress` rollout
    mid-session, and the remaining fault states above.

## `hosted-enforcement`: a hosted Sandbox proves its egress is enforced

Issue: #4000.

- **Entry points:** the environment's network policy status, in `cw info`,
  the dashboard (Sandbox workspace banner, Sandbox details card and Sandboxes
  list) and the API; no user action starts the checks.
- **States to exercise:**
  - a Sandbox on a deployment with hosted egress off;
  - with hosted egress on, a stopped Sandbox;
  - a running Sandbox on its selected revision;
  - a running Sandbox just moved to a new revision;
  - a Sandbox whose lockdown is not applied when it starts;
  - a Sandbox claimed from the warm pool;
  - a Sandbox whose egress process on its node dies, or whose node's
    `cw-egress` restarts;
  - the control plane unavailable while a Sandbox runs;
  - a user connecting to a Sandbox whose egress goes through the broker;
  - a workload on `locked` calling the platform's own API;
  - a Sandbox whose configuration lacks one of the daemon's in-cluster
    addresses, or has one that is not an IP address and port;
  - a deployment whose DERP relay's certificate comes from its own
    authority, with that authority's bundle mounted into the Sandbox; a
    Sandbox with no bundle mounted, in which a file has been put at the
    bundle's path;
  - a Sandbox whose egress routing is changed after it starts: one of its
    rules removed, the default route moved off the egress path, or IPv6
    turned back on by a privileged container;
  - a Sandbox started on a VM runtime whose containers have no TUN device
    of their own, and one where a symbolic link or another device was left
    at the TUN device's path before its egress setup ran;
  - a new `cw-egress` version rolled out while one Sandbox has nothing
    open, a second is in the middle of a long download, and a third has an
    open terminal or SSH session;
  - a Sandbox created, and one started, while that rollout is under way;
  - a workload connection that carries nothing either way for 10 minutes,
    then data, on Kata and on a broker-mode standard Pod; and one whose
    Sandbox stops while it is open;
  - a new `cw-egress` version that never becomes ready;
  - a Sandbox whose daemon speaks a version of the egress stream that its
    node's `cw-egress` does not accept, as when a release reaches the
    daemon before `cw-egress`;
  - an environment made while hosted egress was off, left running when the
    switch went on, then repaired, then stopped and started; a second one
    whose running Pod is deleted, so the controller rebuilds it;
  - with the switch on, a confidential environment created, one created
    from a snapshot, and a stopped one started and then removed; the same
    with the switch off.
- **Driving it:** no command yet (#4000).
- **Proof:**
  - the status reads `NOT_ENFORCED` for the first state, and `cw info`
    says "Network policy NAME isn't enforced on this deployment: outbound
    connections are not restricted."; `UNCONFIRMED` for the second (once past
    initial creation and the 30-second post-bind confirmation grace), and
    `cw info` says "We can't confirm network policy NAME is applied to this
    environment right now." (#3997, which splits today's `NOT_ENFORCED` in
    two); `ENFORCED` with the enforced revision for a running Sandbox on its
    selected revision; `ENFORCING` until the new revision takes over for
    one just moved, or during initial creation / within 30 seconds of a fresh
    warm-pool bind while the first post-bind enforcement report is in flight,
    so a healthy `cw create --cloud --policy NAME` never prints a false
    unconfirmed warning (not yet observed);
  - at every start the Sandbox tries one direct connection and one lookup
    at the cluster's DNS, around its egress path. Both must fail. If either
    succeeds the Sandbox does not become ready, its status reads
    `FAILED_CLOSED`, and an operator alert fires. A check that gives no
    result in its time, or a Sandbox whose stream drops before the result,
    reads `FAILED_CLOSED` the same way;
  - each self-check also reads the Sandbox's egress routing back. A missing
    rule, a default route that does not go into the egress path, or IPv6
    turned on fails it with the reason `routing`, and the Sandbox reads
    `FAILED_CLOSED` as for a probe that connected;
  - IPv6 is off in the Sandbox from its start. Turned back on by a
    privileged container, its packets are still dropped on the host side,
    and the next self-check fails with `routing`;
  - a broker-mode Sandbox on a VM runtime starts although its containers
    come with no `/dev/net/tun`: its egress setup makes the device itself,
    in a memory-backed volume only that setup and the workspace container
    mount, owned by the workspace user alone, and the daemon attaches to
    the TUN through it (not yet observed);
  - a symbolic link or a device other than the TUN left at that path is
    removed and replaced, never followed or opened, and a device that still
    isn't the TUN when opened fails the Sandbox's start (not yet observed);
  - on a test cluster with the Sandbox's lockdown left out, the same
    self-check reports that its direct connection got through and the
    Sandbox reads `FAILED_CLOSED`. Without this nothing shows the check
    can fail;
  - a workload on `locked` calling Codewire's own API, dashboard or preview
    hosts is refused at once and counted in the refusal log, while the
    daemon's own paths (`cw shell`, `cw exec`, SSH and Mesh) keep working.
    `cw` run inside that Sandbox reports in one line that the sandbox's
    network policy doesn't allow Codewire's API and prints a `→` next step
    naming the server host, without a bare connection error or timeout.
    Under a policy made from `locked` that allows the server host, the same
    `cw` command succeeds (#5565; observed on Dev 2026-12-06, below; SSH and
    Mesh from outside not walked in that run);
  - a Sandbox whose lockdown is not applied when it starts reads
    `FAILED_CLOSED` with `failure_code` `lockdown_not_applied`, in the API
    and in `cw info`: at once when it is bound at admission, and once the
    bind grace has passed for a claimed warm member. Orchestration's log line
    and counter name the exact refusal, `policy_missing` when the policy is
    absent. It still reads so after its stream has ended. Applying the
    lockdown and starting the Sandbox again clears it (#5068; not yet
    observed);
  - an environment made before hosted egress, with the switch on: while it
    runs, nothing stops or restarts it for its egress, and its repair fails
    with the reason that it must be stopped and started. Its start then
    moves it to hosted egress: its Sandbox's pod template becomes what a
    create renders for it, in one change made while it has no Pod, and its
    workspace keeps its files. The new Pod passes the self-check and the
    lockdown check, reaches an allowed host through `cw-egress`, and is
    refused a host its policy doesn't allow. A Pod the controller rebuilt
    from a Sandbox not yet moved is refused its bind, so its daemon never
    serves (not yet observed);
  - an environment in broker mode while the switch is turned off and on
    again, with the broker settings kept: it keeps its egress the whole
    time. Its own `NetworkPolicy` reads the same before, during and after.
    A restart while the switch is off comes back broker-mode, passes the
    self-check and reaches an allowed host through `cw-egress`. Turning the
    switch back on refuses nothing. A new create while the switch is off is
    direct. Observed on Dev, 2026-11-24, in #6070's proof (#6070 comment
    137297): two of the owner's broker Sandboxes and a scratch one kept
    identical policies and their egress through the switch-off and back,
    the scratch one restarted while off came back broker with egress, a
    create while off was direct, and switching back on logged no
    `policy_differs`. With the broker settings removed instead, the broker
    environment is refused with a named reason and is never given direct
    egress (not yet observed);
  - an environment in broker mode running across an orchestration release
    that changes what its policy renders (the gateway, the UDP relay, the
    server namespace or the key broker): it keeps its egress, its first
    admission after the rollout is accepted with no `policy_differs`, and
    its `NetworkPolicy` reads as the new release renders it (not yet
    observed);
  - with the switch on, a confidential create, a confidential create from a
    snapshot, and a stopped confidential environment's start each fail at
    once with "Confidential sandboxes are unavailable on this deployment
    while its network change completes." No environment is recorded for
    the creates, and no Sandbox or Pod is made or changed for any of them;
    the stopped one's removal works. With the switch off the create and
    the start go on as before, and the create from a snapshot is refused
    with its own reason (not yet observed);
  - a claimed warm Sandbox enforces the claimer's policy before the user can
    run anything in it; a claim that cannot confirm that within its limit
    fails, and never hands over an unrestricted Sandbox;
  - while its egress path is down the Sandbox reaches nothing, by any
    route; while running without a fresh report (`UNCONFIRMED`) `cw info`
    shows `Egress: unavailable (enforcement unconfirmed)` with the unconfirmed
    notice, and the dashboard shows a warning banner on the Sandbox page, a
    warning status line on the Sandboxes list and the `Egress` row in Sandbox
    details; on an egress refusal (`FAILED_CLOSED`), `cw info` shows
    `Egress: blocked: …` with the enforcement notice, and the dashboard shows
    a danger banner, a danger status line on the Sandboxes list and the
    `Egress` row in Sandbox details (#6111; partly observed on Dev
    2026-12-16, below); when the path
    is back it reconnects by itself and its status reads `ENFORCED` again;
  - a running Sandbox keeps its egress on its last policy through a
    control-plane outage; one started or reconnecting during the outage has
    no egress until it ends;
  - the Sandbox Pod's own egress policy names only peers inside the
    cluster, each by selector and port: the egress process on its node, the
    binding, the UDP relay, the key broker for a confidential Sandbox, the
    platform's public gateway and the DERP relay. It has no address range
    and no rule for port 53, and the policy's test fails on any peer or port
    outside that list;
  - the daemon reaches the control plane, the tailnet coordinator, Mesh
    (when the Sandbox has a Mesh URL) and the DERP relay with cluster DNS
    closed, at the addresses in its configuration: the Sandbox connects,
    and its terminal and SSH work. The control plane is reached through the
    gateway's own listener, never behind it, and none of these goes through
    the egress broker;
  - with one of those addresses missing, or not an IP address and port, the
    daemon refuses to start and names the variable. It never resolves the
    URL's host instead;
  - where the relay's certificate chains to the deployment's own authority,
    the platform mounts that authority's bundle read-only into the Sandbox
    and the daemon reaches the relay. Dev and Production mount none, and
    the relay verifies against the public roots alone;
  - the daemon reads the bundle only from a read-only mount of its own. A
    file at the bundle's path in a Sandbox with nothing mounted there is not
    read, whoever owns it: the daemon's log says it ignored the path, the
    daemon starts, and a relay that needs the bundle is refused as
    unverified. A bundle on the platform's mount that is malformed,
    writable, wrongly owned or reached through a link out of the mount
    stops the daemon's start (#5523; not yet observed);
  - a user's connection to the Sandbox uses a direct path the client
    starts, through the Sandbox's VIP, or the UDP relay. The Sandbox never
    starts one: its own direct probes are dropped by the lockdown;
  - in a `cw-egress` rollout (#4000, item 5) the Sandbox with nothing open
    moves to the new version at once, and a connection it opens seconds
    later succeeds: nothing of its own is reset;
  - the long download carries on through the old version. Thirty minutes
    after the old version was told to stop, the download is reset once, and
    the Sandbox's egress works on the new version afterwards. No connection
    is reset twice;
  - the old `cw-egress` Pod exits as soon as its last Sandbox has moved, and
    no later than 30 s after the deadline; it does not sit terminating for
    the whole 30 minutes when nothing is left on it;
  - the open terminal or SSH session carries on through its Sandbox's move
    without a drop: it rides the daemon's path to the platform, which does
    not pass through `cw-egress`;
  - the Sandbox created and the one started during the rollout run on the
    new version from their first connection;
  - a version that never becomes ready moves no Sandbox, and no Sandbox
    loses its egress;
  - a daemon whose stream version `cw-egress` does not accept gets no
    egress stream. `cw-egress` answers with the versions it accepts and
    nothing else, before it reads the Sandbox's token, and the daemon's log
    names both ranges.
    Only an update cures it, so the daemon tries again after 30 s and then
    every 60 s, never every few seconds. A daemon that was already serving
    shows the refusal in its health as `egress_version_unsupported`, with
    both ranges, for as long as it lasts; one that has not yet passed its
    first self-check serves nothing, so its log is where it reads. Once
    `cw-egress` accepts the daemon's version, the next try connects and the
    health line clears (not yet observed);
  - through every move the status reads `ENFORCED`, never `UNCONFIRMED`,
    `NOT_ENFORCED` or `FAILED_CLOSED`, the refusal log keeps its counts,
    and `cw-egress`'s log names the Sandboxes that moved idle and those cut
    at the deadline, with a count of each;
  - a connection silent both ways for longer than 120 s stays open and
    carries data again: the egress netstack sends it a keep-alive every
    30 s, which a live guest answers. A connection whose guest answers
    nothing for 120 s is aborted, and one whose Sandbox stops ends with it
    (#6399).
- **Gotchas:**
  - With hosted egress on, `UNCONFIRMED` on a running Sandbox is a finding,
    not a default. `NOT_ENFORCED` means the deployment has hosted egress
    off.
  - Under `locked`, a workload in a hosted Sandbox cannot reach Codewire's
    own API, sign-in, dashboard or preview hosts — only the daemon's own
    control-plane paths (the binding, `cw-egress`, the in-cluster daemon
    gateway and the relay) stay up so the Sandbox stays reachable from
    outside with `cw shell`, `cw exec`, SSH and its Mesh network. A user who
    wants `cw` or a workload inside the Sandbox to reach Codewire's API
    creates a policy from `locked` and allows Codewire's hosts (#5565).
  - A status whose latest report is older than 15 minutes (three of
    cw-egress's 5-minute refreshes) reads `UNCONFIRMED`; do not trust a
    cached `ENFORCED`.
  - Connections to the platform's in-cluster address (the daemon's, and a
    workload's that uses the same address) do not pass through `cw-egress`:
    they do not count as open, and a move does not reset them. A Sandbox
    whose only connections are those is idle and moves at once. A
    connection to the platform's public name is an ordinary destination: the
    policy judges it, and it counts as open.
  - A Sandbox between versions has no egress through `cw-egress` for a
    few seconds; its path to the platform's own services is unaffected. A
    new connection made then is delayed, not refused; record the gap.
  - The deadline takes 30 minutes to reach. A walk that shortens it says so,
    and does not count as an observation of the deadline.
- **Observed:**
  - on Dev, 2026-11-23, Dev source 42306388f8, through `policy-hosted`'s
    walk, as the Dev smoke identity (#4000 comment 135597):
    - **The command is `cw info ENV`.** It showed `NetworkPolicy: NAME ·
      rev N · enforces rev N` and `Egress: enforced` for a running Sandbox
      on its selected revision. It showed `enforces rev 2` about 5 s after
      an edit, and `locked · enforced` about 3 s after a move.
    - **The Sandbox saw:** allowed hosts answered, a name the policy
      doesn't allow got no answer, and a disallowed port was refused at
      once.
    - **What doesn't show the decisions yet:** cw-egress logs no admission
      or refusal lines at info level, and `cw policy log` shows no hosted
      refusals until #6144.
    - **Every other state above:** not yet observed.
  - on Dev, 2026-11-24, Dev source d9abce139c (#4000 comment 138001,
    section 2): a Sandbox whose lockdown is not applied. A scratch
    NetworkPolicy allowing all egress and selecting only that Sandbox's Pod
    (#4964) made its next admission fail closed. `cw info` read `no egress:
    enforcement failed` and `Egress: blocked: the platform's egress lockdown
    is not in place`, and the daemon didn't serve. Orchestration logged
    `policy_differs`, naming the scratch policy, with `self_check_failed`.
    With the policy deleted, the same Pod's next admission passed: `Egress:
    enforced`, with no restart.
  - on Dev, 2026-11-25, Dev source d91b9b7f69, as the Dev smoke identity,
    from a broker-mode commodity (Kata) Sandbox on `open` (#6399 comment
    143869):
    - **A silent connection lives.** A connection to a public MySQL server
      carried nothing either way for 610 s, then answered a query.
    - **A stopped Sandbox's connection ends.** Polled from a second
      Sandbox every 5 s, the server dropped it within 6 s of the stop.
    - **Not yet observed:** the same on a broker-mode standard Pod, and a
      guest present but answering nothing, which a Sandbox can't produce:
      it has no network-admin capability, even through sudo.
  - on Dev, 2026-12-06, Dev source `0b06869b4d` (`cw-egress` ON, promoted via
    codewire/deploy `b70785d8`), with `cw` built at `434fbf03fb` on the host
    and in-sandbox `cw v0.0.0-main.364623533c94`, via
    `scripts/runtime/dev/with-dev-personal-walk.sh` (member role) and
    `scripts/runtime/dev/with-dev-smoke-auth.sh` (org owner role), for #5565:
    - **Locked Sandbox & enforcement:** `cw --cloud create --no-file --name
      w5565-20261206090526 --policy locked --ttl 30m` created Sandbox
      `4d7c8358-c495-4be2-801f-a7be7b6414b5` in 419 ms; within 1 s
      `cw --cloud info` read `NetworkPolicy: locked · enforced` and
      `Egress: enforced` (`/etc/resolv.conf` had `nameserver 192.0.2.1`,
      `CODEWIRE_SANDBOX_SERVER_URL=https://codewire-dev.sh`). An earlier
      personal-walk Sandbox `w5565-20261206090136`
      (`175fa2f2-014d-4167-85dc-049440bcdadd`) showed the same `locked`
      refusal behavior and confirmed a plain org member is refused
      `cw --cloud policy create`.
    - **Inside `locked` Sandbox:** `cw ls` (`rc=1`, 8 ms) and
      `cw --cloud ls` (`rc=1`, 8 ms) failed immediately without timing out,
      printing `! Cloud environments could not be listed: this sandbox's
      network policy doesn't allow Codewire's API, so cw can't reach it from
      inside` and `→ allow codewire-dev.sh in a policy, or run cw from your
      own machine`. Single-RPC commands `cw whoami` (`rc=1`, 7 ms),
      `cw --cloud policy ls` (`rc=1`, 7 ms) and unauthenticated `cw login`
      (`rc=1`, 8 ms) printed `✗ This sandbox's network policy doesn't allow
      Codewire's API, so cw can't reach it from inside` with the same `→`
      next step. Direct `curl` to `https://codewire-dev.sh/` (6 ms) and
      `https://walk5565-probe.cwpreview.sh/` (47 ms) failed immediately with
      `rc=6` (`Could not resolve host`).
    - **Refusal log:** `cw --cloud policy log w5565-20261206090526` (text
      and `--output json`) counted `codewire-dev.sh` (`dns`,
      `name_not_allowed`, `locked`, count 12) and
      `walk5565-probe.cwpreview.sh` (`dns`, `name_not_allowed`, `locked`,
      count 2) and printed `-> cw --cloud policy create NAME --from locked
      --allow codewire-dev.sh`; `cw --cloud info` showed `Refused: 14
      requests in the last 7 days`.
    - **Daemon paths (outside -> in):** `cw --cloud exec` and
      `cw --cloud shell` (PTY) succeeded both while `locked` and after
      switching policies. (SSH and Mesh from outside were not walked in this
      run.)
    - **Custom policy allowing `codewire-dev.sh`:** created policy
      `w5565-allow-dev-20261206090526`
      (`122b220d-86c3-459d-bb51-e927c52016d2`, rev 1) with `cw --cloud
      policy create ... --from locked --allow codewire-dev.sh` and applied
      it via `cw --cloud update w5565-20261206090526 --policy
      w5565-allow-dev-20261206090526`. Within 1 s `cw --cloud info` showed
      `NetworkPolicy: w5565-allow-dev-20261206090526 · rev 1 · enforces rev
      1` and `Egress: enforced`. Inside the Sandbox, `cw ls` (`rc=0`,
      1484 ms), `cw --cloud ls` (`rc=0`, 1543 ms) and `cw whoami` (`rc=0`,
      187 ms) succeeded and listed `w5565-20261206090526`, while `curl
      https://walk5565-probe.cwpreview.sh/` stayed refused immediately
      (`rc=6`, 46 ms). All scratch Sandboxes and custom policies were
      removed and verified absent.
  - on Dev, 2026-12-16, Dev source `eaee81ed6c` (`codewire/deploy` `eeb2aa3c`,
    including #7966 / `8082e0f0c2`), with `cw` built from `eaee81ed6c` via
    `scripts/runtime/dev/with-dev-personal-walk.sh --browser-sessions 1`, for
    #6111:
    - **Baseline (`ENFORCED`):** scratch Sandbox `w6111-20261216104250`
      (`ce141524-41b0-4ffe-b97c-f3a1a99a5330`, `--policy web --ttl 30m`)
      showed `NetworkPolicy: web · enforced` and `Egress: enforced` in `cw
      --cloud info`, and `<dt>Egress</dt><dd
      data-sandbox-egress-status>Enforced</dd>` with `data-kind="none"` on the
      live Dev dashboard Sandbox page.
    - **Stopped (`UNCONFIRMED`):** after `cw --cloud stop`, `cw --cloud info`
      showed `NetworkPolicy: web · unconfirmed`, `Egress: unconfirmed`, and
      `Notice: We can't confirm network policy web is applied to this
      environment right now.`; the live Dev dashboard Sandbox details showed
      `<dt>Egress</dt><dd data-sandbox-egress-status>Unconfirmed</dd>` with no
      outage banner.
    - **Isolated egress refusal (`FAILED_CLOSED` / `lockdown_not_applied`):**
      applied a scratch `NetworkPolicy`
      (`walk-6111-lockdown-probe-20261216104250`) in `dev-sandboxes` selecting
      only `codewire.sh/environment-id: ce141524-41b0-4ffe-b97c-f3a1a99a5330`,
      `codewire.sh/type: workspace` (zero impact on other Sandboxes or shared
      nodes), then started the Sandbox. Within 10 s `cw --cloud info` showed
      `State: starting`, `NetworkPolicy: web · no egress: enforcement failed`,
      `Egress: blocked: the platform's egress lockdown is not in place`, and
      `Notice: Network policy web couldn't be confirmed as enforced: this
      environment's outbound connections are refused until it is.` (and JSON
      `egress_enforcement="failed_closed"`,
      `egress_failure="lockdown_not_applied"`). The live Dev dashboard Sandbox
      details showed `<dt>Egress</dt><dd data-sandbox-egress-status>Blocked:
      platform egress lockdown is not in place</dd>`. Because a start-time
      lockdown refusal keeps the Sandbox in `starting`, the workspace banner
      stayed on `data-kind="setup"` rather than the `running`-only danger
      banner (covered by SSR/unit tests for running `FAILED_CLOSED`).
    - **Recovery & cleanup:** deleting
      `walk-6111-lockdown-probe-20261216104250` returned the Sandbox to
      `State: running` and `Egress: enforced` within 4 s in both `cw --cloud
      info` and the live Dev dashboard (`<dt>Egress</dt><dd
      data-sandbox-egress-status>Enforced</dd>`). Running `UNCONFIRMED`
      (`cw-egress` down/disconnected on a node) was not forced on shared Dev
      nodes and is verified by CLI and dashboard unit/SSR tests. The scratch
      `NetworkPolicy` and scratch Sandbox were deleted by exact name and
      verified absent.

## `opt-in-outbound-udp`: a policy opts into outbound UDP with flow limits and UDP 443 protection

Issue: #6844. Code: `crates/codewire-egress-policy`,
`crates/codewire-egress-broker`, `crates/codewire-egress-worker`,
`crates/codewire-egress-node`, `crates/codewire-cli`,
`crates/codewire-dashboard-core`, `crates/codewire-dashboard-web`,
`packages/codewire-design`. User docs:
`apps/docs/zola/content/secrets/egress.md`.

- **Starts from:** a hosted Sandbox or local VM under default `open`, `web`, or
  `locked`, and a custom network policy with explicit `udp` allow rules created
  via `cw policy create --allow udp:HOST:PORT` or the dashboard Network
  policies UI (`Protocol: UDP (opt-in)` with explicit ports).
- **Steps:**
  1. Under `open`, `web`, and `locked`, send a non-DNS UDP datagram (for
     example to a public STUN port). Confirm it receives no reply and is
     recorded as refused (`udp_not_carried`).
  2. Create or edit a custom policy in the dashboard Network policies UI (or
     via `cw policy create` / `cw policy allow`) selecting **UDP (opt-in)**
     with an explicit port. Confirm submitting a UDP rule without a port is
     refused inline, saving renders `UDP port <PORT>` on the detail page and
     `udp:<HOST> (<PORT>)` in the list, and checking `udp:<HOST>:443` surfaces
     the credential-intercepted UDP 443 runtime note.
  3. Attach the UDP-enabled policy to a Sandbox or local VM. Send a UDP
     datagram to the allowed public destination and port and confirm the
     bidirectional exchange succeeds and is recorded in the audit log.
  4. Under the same UDP-enabled policy, send UDP to a protected address
     (RFC1918, loopback, link-local, metadata, cluster Service/Pod CIDR, or
     `CODEWIRE_EGRESS_REFUSED_ADDRESSES`). Confirm it is refused identically to
     TCP (`protected_address`).
  5. With a model provider or host-bound secret credential selected (binding
     interception on port 443), send UDP 443 (QUIC) to the intercepted host
     under a policy that allows UDP on 443. Confirm UDP 443 is refused
     (`udp_not_carried`) and an HTTP/3-capable client cleanly falls back to
     intercepted TCP HTTPS without sending `cwp1_` placeholders over QUIC.
  6. Open more concurrent UDP flows than the per-Sandbox NAT/conntrack limit
     and exceed the per-Sandbox packet/byte rate limit. Confirm excess flows
     and datagrams are dropped without affecting TCP or DNS, and that new flows
     succeed again once idle flows expire or tokens refill.
- **Proof:** non-DNS UDP stays closed on built-in policies; opt-in UDP rules
  are editable and checkable in CLI and dashboard with explicit ports and the
  intercepted-host UDP 443 note; runtime enforces protected addresses,
  intercepted-host UDP 443 protection, bounded per-Sandbox conntrack/rate
  limits, and audit/refusal logging.
- **Observed:** not yet observed.

## `policy-deny`: stop a selected credential's provider in one local VM

Issue: #5456. Code: `crates/codewire-egress-policy`,
`crates/codewire-egress-broker`, `crates/codewire-local-vmm`,
`crates/codewire-cli`. User docs: `apps/docs/zola/content/secrets/egress.md`,
`docs/dev/LINUX-LOCAL-VMS.md`.

- **Entry points:** `cw --local policy deny POLICY HOST[:PORT]`;
  `cw --local policy rm POLICY HOST`; `cw --local policy check POLICY HOST[:PORT]`;
  `cw --local update ENV --policy POLICY`.
- **States to exercise:**
  - a local policy derived from `locked` with a deny rule on `api.anthropic.com`;
  - `cw --local policy check` against the denied host and port;
  - a running local VM with a selected Claude credential moved onto the policy,
    and a live `deny` / `rm` edit while the VM runs;
  - a second VM using the same credential profile that is not on the deny policy.
- **Driving it:**

  ```sh
  cw --local policy create no-claude
  cw --local policy deny no-claude api.anthropic.com
  cw --local policy check no-claude api.anthropic.com:443
  cw --local update egress-walk --policy no-claude
  cw --local exec --in egress-walk -- claude -p 'Reply with ok.'
  cw --local policy rm no-claude api.anthropic.com
  cw --local exec --in egress-walk -- claude -p 'Reply with ok.'
  ```

- **Proof:**
  - `cw --local policy deny` appends a new revision, prints `Denies:
    api.anthropic.com (22, 80, 443)`, and names any running VMs enforcing it;
  - `cw --local policy check no-claude api.anthropic.com:443` prints
    `Refused: api.anthropic.com:443 by no-claude rev 2 (name not allowed;
    matched deny rule api.anthropic.com (22, 80, 443))`;
  - under `locked` with a deny on `api.anthropic.com`, `claude -p` in the VM
    is refused immediately (even for placeholder requests on the intercepted
    host), while another VM with the same credential still reaches Anthropic;
  - `cw --local policy rm no-claude api.anthropic.com` removes the deny rule in
    a new revision and `claude -p` works again without restarting the VM.
- **Observed:** not yet observed.

## `cred-profile-live-change`: switch a running sandbox's credential profile without a restart

Issue: #5798. Spec: `docs/dev/SECRETS-AND-CREDENTIALS.md` ("What applies when"
and "When the set is decided"). Code:
`crates/codewire-orchestration/src/api/environment_sources.rs`,
`crates/codewire-egress-node/src/supervisor/pod.rs`,
`crates/codewire-daemon/src/credential_bridge/hotsync.rs`,
`crates/codewire-cli/src/commands/environment/sources.rs`.

- **Entry points:** `cw --cloud update ENV --profile OTHER` (and
  `cw --local update ENV --profile OTHER` once the local VM slice lands);
  `cw info ENV`; `cw exec --in ENV`.
- **States to exercise:**
  - a running hosted Sandbox created with profile A (e.g., Anthropic key)
    switched to profile B (e.g., OpenAI key, no Anthropic);
  - a running hosted Sandbox switched to a profile that adds a credential slot;
  - an open HTTPS connection to a host removed by the new profile;
  - a running process holding the old profile's `cwp1_` placeholder vs a newly
    launched `cw exec` shell;
  - a running Sandbox whose profile switch cannot apply live (e.g., changing
    `--secrets` at the same time, or clearing the profile with no secrets)
    falling back to the restart path.
- **Driving it:**

  ```sh
  cw --cloud create --name live-switch-walk --profile profile-a -y
  cw --cloud exec --in live-switch-walk -- cat /proc/sys/kernel/random/boot_id
  # Hold an open TLS connection to api.anthropic.com while switching to profile-b (OpenAI only)
  cw --cloud update live-switch-walk --profile profile-b -y
  cw --cloud exec --in live-switch-walk -- cat /proc/sys/kernel/random/boot_id
  cw --cloud exec --in live-switch-walk -- env | grep -E 'OPENAI_API_KEY|ANTHROPIC_AUTH_TOKEN'
  ```

- **Proof:**
  - `cw update` previews and reports that the change applied without a restart,
    and notes that already-running programs keep what they read until they
    restart;
  - the Sandbox's `boot_id`, uptime, Pod UID, and `operation_generation` are
    unchanged throughout;
  - a newly selected host (`api.openai.com`) is proxied from the next
    connection and new shells receive its `cwp1_` placeholder;
  - a host removed by the new profile (`api.anthropic.com`) stops being
    proxied, its open front-door connection is closed, its old placeholder is
    never swapped again, and the next connection to it is ordinary traffic
    under the network policy.
- **Observed:** not yet observed.
