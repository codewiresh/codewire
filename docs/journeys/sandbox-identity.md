# Sandbox identity

A hosted sandbox proves which organization's sandbox it is to a verifier that
organization trusts: a Kubernetes cluster, an OpenBao or Vault server, or a
cloud's workload-identity federation. Codewire publishes one OIDC issuer per
organization, `{issuer base}/orgs/<org id>`, and a sandbox asks for a short-lived
token (10 minutes, one audience) that the verifier checks through OIDC
discovery. The work is #4661; the configuration is in
[CONFIGURATION.md](../CONFIGURATION.md#sandbox-identity). The format is in
[README.md](README.md).

## Where it stands

Updated 2026-11-29. Dev serves the issuer at `https://identity.codewire-dev.sh`,
from its own signing key in OpenBao (#4662), and runs groups, audiences,
minting and the token files (#4663, #4664). Dev signs with its key version 2. Production serves
nothing yet (#4667), and no release has these. The contract is
[dev/SANDBOX-IDENTITY.md](../dev/SANDBOX-IDENTITY.md).

| ID | Slice | Dev | Production |
| --- | --- | --- | --- |
| `identity-groups` | #4664 | observed (2026-11-24) | not yet observed |
| `identity-per-org-issuer` | #4664 | observed (2026-11-24) | not yet observed |
| `identity-audiences` | #4663 | observed (2026-11-24) | not yet observed |
| `identity-groups-stay-put` | #4663 | not yet observed | not yet observed |
| `identity-changes-apply` | #4663, #4664 | partly observed (2026-11-24) | not yet observed |
| `identity-limits` | #4664 | partly observed (2026-11-24) | not yet observed |
| `identity-discovery` | #4662 | observed (2026-11-23) | not yet observed |
| `identity-custody` | #4662 | observed; a drifted key by test (2026-11-23) | not yet observed |
| `identity-own-openbao` | #4666 | observed (2026-11-24) | not yet built |
| `identity-rotation` | #4662 | not yet observed | not yet observed |
| `identity-audit` | #4663, #4664 | observed (2026-11-24) | not yet observed |
| `identity-files` | #4664 | observed, except the dashboard's files view (2026-11-25) | not yet observed |
| `identity-local-vm` | #6755 | partly observed on Linux local VM against Dev (`e48b1efaf2` / Dev `d7c330824f`, 2026-11-29: offline exit 2, signed-in ES256 mint, `--file` projection, unregistered audience refusal, org kill switch/resume; macOS, half-life file deletion on stop, OpenBao role, and DB row not walked) | not yet observed |
| `identity-jit-groups` | #7467 | observed (2026-12-14, Dev `f77e46c2dc`; non-admin refusal via DB test) | not yet observed |

## Before the walk

- The issuer serves only where `CODEWIRE_IDENTITY_ENABLED=true` and its
  signing key exists. On Dev neither is set up yet (#4662).
- `ISSUER_BASE` below is the environment's `CODEWIRE_IDENTITY_ISSUER_BASE`.
  `ORG` is the ID of an organization the walker belongs to, as `cw org
  current` prints it under `ID:`.
- Steps 1 to 6 and 11 need a scratch Kind cluster whose API server trusts
  `$ISSUER_BASE/orgs/$ORG` through structured authentication, with
  `claimMappings.groups` from `groups` and the audience `https://k8s.walk.example`
  registered for `ORG` (`cw identity audience add https://k8s.walk.example`).
  `KIND` below is that cluster's API URL, reachable from the Sandbox. Kind
  runs inside the Sandbox itself, but a Sandbox has no `/dev/kmsg`, which the
  kubelet opens at start: mount an empty file there through the node's
  `extraMounts`.
- Run the steps from inside a cloud Sandbox (`cw ssh NAME`) unless a step
  says otherwise. An admin of `ORG` sets groups; `MEMBER` is a member who is
  not an admin.
- A new signing key signs nothing for 24 hours. On a fresh environment, create
  the key a day ahead.

## 1. `identity-groups`: a group reaches what it was granted, and nothing else

- **Entry points:** `cw identity groups set`, `cw identity token`, and the
  scratch cluster's RBAC.
- **States to exercise:** a Sandbox in `data-readers`, and one in no group.
- **Driving it:**
  1. As the admin: `cw identity groups set A data-readers`, and nothing on `B`.
     The command names who can run code in `A` and so use the group.
  2. On the scratch cluster, bind `get pods` in namespace `data` to the group
     `$ORG:data-readers`.
  3. In `A`: `kubectl --server "$KIND" --token "$(cw identity token --resource
     https://k8s.walk.example)" get pods -n data` lists the Pods.
  4. In `B`, the same command is Forbidden. `B`'s token carries only
     `$ORG:all`.
- **Proof:** the decoded `groups` claim of each token, and each command's
  result.
- **Observed:** on Dev on 2026-11-24 (#4664), with Kind inside `A`. `A`'s
  token carries `$ORG:all` and `$ORG:data-readers`, and lists the Pods. `B`'s
  carries only `$ORG:all`; it authenticates, and the same command is
  Forbidden.

## 2. `identity-per-org-issuer`: another organization's token is refused

- **Entry points:** a second organization `ORG2` with the same audience
  registered and a group of the same name.
- **Driving it:**
  1. In `ORG2`, register `https://k8s.walk.example` and put a Sandbox in
     `data-readers`.
  2. Its token is refused at authentication (401): its `iss` is
     `$ISSUER_BASE/orgs/$ORG2`, which the cluster doesn't trust.
  3. Remove the cluster's `org_id` claim rule and repeat: still 401.
- **Proof:** the two `iss` values, and the 401.
- **Observed:** on Dev on 2026-11-24 (#4664), the other way round: the
  cluster trusted another organization's issuer, and `A`'s token was refused
  with 401, with the `org_id` rule and without it. Trusting `ORG` again, the
  same token authenticated.

## 3. `identity-audiences`: only canonical, registered audiences

- **Driving it:**
  1. `cw identity token --resource https://unregistered.example` exits non-zero
     with `invalid_target`.
  2. `cw identity audience add` refuses each of
     `https://api.$DOMAIN`, `https://x.$DOMAIN/`,
     `https://kubernetes.default.svc`, `https://10.0.0.1`,
     `http://k8s.walk.example` and `https://k8s.walk.example/?a=1`, naming the
     rule each breaks.
  3. `cw identity token --resource HTTPS://K8S.WALK.EXAMPLE:443` succeeds, and
     its `aud` is `https://k8s.walk.example`.
- **Proof:** each refusal's text, and the decoded `aud`.
- **Observed:** partly, on Dev on 2026-11-24 (#4664). Driving 1 exits 1 with
  `invalid_target`. Driving 2 refuses all six, naming the rule: "can't be
  codewire-dev.sh or a host under it" for both deployment hosts, "the
  in-cluster Kubernetes API", "an IP address", "uses https" and "has no
  query". Driving 3 gives `aud` `https://k8s.walk.example`.

## 4. `identity-groups-stay-put`: groups don't spread

- **Driving it:**
  1. `MEMBER` forks `A`; the fork has no groups, and step 1's command is
     Forbidden from it. The admin's fork of `A` keeps `data-readers`.
  2. Granting `operator` on `A` as `MEMBER` is refused; as the admin it works.
  3. Moving `A` to another organization clears its groups. Hosted Sandboxes
     can't move between organizations yet, so this waits until that's built.
  4. Presets have no groups field in the protocol, the API or `cw`, so there
     is nothing to refuse until presets can carry groups.
- **Proof:** `cw identity groups` on each Sandbox, and each refusal.
- **Observed:** not yet observed.

## 5. `identity-changes-apply`: a change takes effect within 10 minutes

- **Driving it:**
  1. The admin removes `A`'s group. `A`'s daemon keeps the token it has until
     half its lifetime, so `cw identity token` in `A` carries only `$ORG:all`
     within 5 minutes. Step 1's command is Forbidden with the new token, and
     with the old one once it expires, within 10 minutes.
  2. `cw identity stop A`: `A`'s daemon serves the token it has until half its
     lifetime; then the request fails with `identity_stopped`.
     `cw identity resume A` restores it.
  3. Stop `A`; once it is stopped, orchestration issues no token for it.
  4. On Dev, set `CODEWIRE_IDENTITY_MINTING=off`: every Sandbox's request fails
     with `identity_unavailable`. Set it back.
- **Proof:** each refusal, with its time against the last token's `exp`.
- **Observed:** partly, on Dev on 2026-11-24 (#4664).
  - Driving 1: after the group was cleared, `A` was served its cached token
    until half its lifetime. The renewed token carried only `$ORG:all`, and
    step 1's command was Forbidden. The old token listed the Pods until its
    `exp`, then got 401.
  - Driving 2: after the stop, `A` was served its cached token until half its
    lifetime, then got `identity_stopped`. After the resume, a fresh token.
  - Driving 3: no mint row for `A` while it was stopped, and a fresh token
    after it started.
  - Driving 4 needs a change to Dev's orchestration environment, and waits.

## 6. `identity-limits`: a flood stays in its own Sandbox

- **Driving it:**
  1. In `A`, call the RPC directly in a loop faster than 30 a minute: past the
     burst of 10, calls get `resource_exhausted`.
  2. Meanwhile, `B`'s binding stays healthy, and its own token requests succeed.
  3. With several Sandboxes in one organization, the organization's total stays
     under its limit.
- **Proof:** the counts of granted and refused calls, and `B`'s health.
- **Observed:** partly, on Dev on 2026-11-24 (#4664). 30 concurrent requests
  in `A`: 13 passed the limit and 17 got `resource_exhausted`. During a
  40-request flood in `A` (28 refused), all 8 of `B`'s requests passed the
  limit. Driving 3 isn't practical to drive from one walker.

## 7. `identity-discovery`: each organization's issuer, and nothing else

- **Entry points:** the issuer host through the TLS-terminating edge, as any
  verifier fetches it.
- **States to exercise:**
  - an existing organization;
  - an unknown one;
  - a deleted one;
  - an upper-case spelling of a real ID;
  - forged forwarding headers;
  - every other path, method and query string.
- **Driving it:**
  1. `curl -sS -D- "$ISSUER_BASE/orgs/$ORG/.well-known/openid-configuration"`
     answers 200 with `Cache-Control: public, max-age=300`, and `issuer` is
     exactly `$ISSUER_BASE/orgs/$ORG`.
  2. Repeat it with `-H 'X-Forwarded-Host: attacker.example' -H
     'Forwarded: host=attacker.example'`. The body is byte-identical.
  3. `curl -sS "$ISSUER_BASE/orgs/$ORG/jwks.json"` lists only keys with
     `kty: EC`, `crv: P-256`, `alg: ES256`, `use: sig` and a `kid`, and is
     never empty.
  4. Each of these answers 404 with `Cache-Control: no-store` and no
     `Location`, and no body contains the requested ID:
     - an unknown org ID, and `$ORG` in upper case;
     - `$ISSUER_BASE/orgs/$ORG/jwks.json/`;
     - `$ISSUER_BASE/.well-known/openid-configuration`;
     - a `POST` to the JWKS path.
  5. `curl -sS -D- "$ISSUER_BASE/orgs/$ORG/jwks.json?x=1"` answers 404
     `no-store`. The edge's cache key includes the query string, so the
     request reaches the listener, which refuses any query string.
  6. Send 150 requests at once for an unknown org ID from one client. Some
     get 429: the documents route allows 30 a second per client on each of
     the gateway's two proxies, so 30 in a second is not enough to see it. A
     canonical document fetched right after still answers, from the edge's
     cache. A request from a second client address in the same second,
     such as from inside a Dev sandbox, still gets its normal answer: each
     client has its own budget.
     The gateway's access log names the route for each request: a document
     fetch is served by `codewire-identity-documents`, and anything else by
     `codewire-identity`.
  7. Create a throwaway organization with `cw org create`, fetch its
     discovery document (200), delete it with `cw org delete`, and fetch it
     again once the deletion finishes, after the five-minute cache: 404
     `no-store`.
- **Proof:** the `issuer` string compared byte for byte, and the status and
  `Cache-Control` of each refusal.
- **Covered by tests, not walkable through the edge:**
  - a forged `Host` header, because the edge routes on it;
  - an organization caught mid-deletion;
  - an unreadable key set.
  The listener's own tests and the database test cover them.
- **Gotchas:**
  - The edge may cache a success for five minutes. Compare a refusal only on
    a path no one has fetched successfully.
  - Tokens never carrying `jku` or `x5u` waits for minting (#4664).
- **Observed:** partly, on Dev on 2026-11-22 from a workstation, with an
  existing organization (#4662):
  - 1: 200, `Cache-Control: public, max-age=300`, with `issuer` and
    `jwks_uri` byte-exact;
  - 2: the forged headers left the body byte-identical;
  - 3: one key, `sandbox-identity-1`, with `kty: EC`, `crv: P-256`,
    `alg: ES256`, `use: sig` and a `kid`;
  - 4 and 5: an unknown ID, the ID in upper case, a trailing slash, the bare
    `.well-known`, a `POST` and `?x=1` were each 404 `no-store`, with no
    `Location` and no ID in the body;
  - 6: 150 parallel requests drew 102 answers of 429, and a canonical
    document right after answered 200.

  The rest on 2026-11-23:
  - 6, second client: a Dev Sandbox of the smoke organization asked for an
    unknown organization's document five times a second while this
    workstation sent 150 at once. The workstation drew 67 answers of 429.
    All 60 of the Sandbox's requests answered 404, two of them inside the
    flood's second.
  - 7: as a signed-in test account, because an API key can't create an
    organization. The throwaway organization's document answered 200, with
    `public, max-age=300` and the exact `issuer`. After `cw org delete`
    finished and five minutes passed, it answered 404 `no-store`, with no
    `Location` and no ID in the body.

## 8. `identity-custody`: the signing key never leaves OpenBao

- **Entry points:** OpenBao, as the signer role and as the rotator role.
- **States to exercise:**
  - an export or backup call;
  - a sign call with the rotator role;
  - the rotator setting `exportable`;
  - a policy without the deny rules;
  - a key whose pinned configuration has drifted.
- **Driving it:** the infrastructure repository's custody walk helper, run
  under the owner's approval (#4662), in a window announced first because
  its alerts page:
  - One Job per role, each running as that role's own service account, logs
    in from a Pod-bound token that never leaves the cluster.
  - Each Job makes its role's refused calls and reports their status.
  - Each role reads the key's config before and after its calls.
  - The policy check runs against a fixture policy that lacks the deny
    rules.
  - It names each alert and where it lands.

  A drifted key is never made on Dev. The orchestration test
  `identity::rotate::openbao_tests`, ignored by default, runs the rotation
  job's own code against a throwaway OpenBao dev server on loopback instead:
  it logs in under the rotator's production policy and drifts each pinned
  setting on a fresh key.
- **Proof:**
  - each call above is refused with 403;
  - the policy check fails the fixture;
  - each refused call raises its alert;
  - `codewire-orchestration identity rotate` fails, and changes nothing, on a
    drifted key.
- **Gotchas:** never drift a real key. `exportable` and
  `allow_plaintext_backup` can't be turned off again, and the test drifts
  only throwaway keys.
- **Observed:** partly, on Dev on 2026-11-22 (#4662). No helper exists yet, so
  OpenBao's own engine is the evidence, not live refused calls:
  - the key's custody pins read back exact (`exportable=false`,
    `plaintext_backup=false`, `deletion_allowed=false`);
  - the capability audit found no violations and no unreviewed holder of
    either role's policy across 119 policies;
  - the deny-rule read-back found the block on all 117 other policies.

  Then, live, on Dev on 2026-11-23 at 16:15Z with the custody walk:
  - The signer's export, backup, rotate and config write, and the rotator's
    sign, export, backup and two config writes, each answered 403
    `permission denied`: 4 of 4 and 5 of 5.
  - Both roles read the key's config before and after, and all four reads
    were identical, with the custody pins exact.
  - The policy check failed the fixture without the deny rules and passed
    the control.
  - All 13 expected alert series fired at 16:15:55Z:
    `SandboxIdentityKeyExfiltrationAttempt` and
    `SandboxIdentityKeyConfigDenied` (critical), and
    `SandboxIdentityKeyUnexpectedCaller` (warning). Three pages reached the
    on-call channel within 30 seconds, matched to the alerts by time.

  Then, by test, on 2026-11-23 (#4662), against an OpenBao 2.5.4 dev server:
  - With every pin intact, the job raised both minimums to 3 and rotated
    to version 4 under the rotator's policy.
  - With `auto_rotate_period`, `exportable`, `allow_plaintext_backup` or
    `deletion_allowed` drifted, each on its own key, the job failed with
    its drift error, and each key read back identical before and after.

## 10. `identity-rotation`: rotating the key fails no request

- **Entry points:**
  - the daily rotation job, `codewire-orchestration identity rotate`;
  - a rotation by hand under the rotator role.
- **States to exercise:**
  - a new version during its first 24 hours, when it is published but not
    signing;
  - the next 24 hours, when it signs and the old version is still published;
  - the old version's removal;
  - a job that hasn't run for days.
- **Driving it:** no command yet. The walk needs:
  - the rotation job's name, and how to start a run at once;
  - a rotation by hand under the rotator role, since the job alone rotates
    only at 30 days.

  Then, over three days:
  1. Rotate by hand, then fetch the JWKS: the new `kid` is listed beside the
     old one at once.
  2. Run the job daily. Its one-line summary names the version that signs:
     the old one for the first 24 hours, then the new one.
  3. 48 hours after the rotation, the job raises the minimums, and the old
     `kid` leaves the JWKS within the edge's five minutes.
- **Proof:**
  - the job's summary lines, and the JWKS `kid`s at each stage, against the
    rules in [CONFIGURATION.md](../CONFIGURATION.md#sandbox-identity);
  - that no verifier request fails across the switch, which needs minting
    (#4664).
- **Observed:** not yet observed.

## 11. `identity-audit`: every change and mint is on the record

- **Driving it:** after steps 1 to 5, read the `audit_logs` rows with the
  organization's ID, and `identity_mints` for `A`.
- **Proof:**
  - one `identity.groups.changed`, `identity.audience.registered`,
    `identity.stopped` and `identity.resumed` row per action, with actor and
    before and after;
  - one `identity_mints` row per signature, not per cache hit, with `jti` and
    `kid`, and no column holding a token.
- **Observed:** on Dev on 2026-11-24 (#4664). `audit_logs` held exactly
  one row per action, each with its actor: `identity.audience.registered`,
  `identity.groups.changed` (before `[]`, after `["data-readers"]`),
  `identity.stopped` and `identity.resumed`. The six refused registrations
  wrote none. `identity_mints` held one row per signature and none for a
  cache hit, each with its `kid` and groups version, and no column holds a
  token.

## 12. `identity-files`: a projected token stays current, in memory, and nowhere else

- **Entry points:** `cw identity audience add URI --file k8s`, the file
  `/codewire/run/identity/k8s.jwt` in a Sandbox made after the change, and the
  scratch cluster from step 1.
- **Driving it:**
  0. Before any file is written: on Dev, `kubectl apply --dry-run=server` of
     a warm-pool template whose `codewire-run` volume is `{}` is refused by
     the warm-pool template policy, whose Flux Kustomization reads Ready.
  1. Register `https://k8s.walk.example` with `--file k8s`. In a new Sandbox:
     `stat -c '%a' /codewire/run/identity /codewire/run/identity/k8s.jwt`
     prints `700` and `600`, and `stat -f -c %T /codewire/run/identity`
     prints `tmpfs`.
  2. `kubectl --server "$KIND" --token "$(cat /codewire/run/identity/k8s.jwt)"
     get pods -n data` lists the Pods, as step 1's command does.
  3. The file's modification time moves at about half the token's lifetime.
  4. `cw identity stop A`: the file is gone at the next renewal, at half life;
     `cw identity resume A` brings it back within a minute.
  5. Remove the audience: the file is gone within one access refresh.
  6. `cw cp A:/codewire/run/identity/k8s.jwt .`, an sftp read and the
     dashboard's files view are refused, and so is a `/workspace` link into
     `/codewire/run`.
  7. A ninth file audience in the organization is refused with
     `identity_file_limit`.
- **Proof:** the `stat` lines, the refusals, the file's times against the
  token's `iat` and `exp`, and the daemon log naming the audience and file,
  never the token.
- **Observed:** on Dev on 2026-11-25, at source 261c5378e9 with `cw` from
  main 101be8d766 (#4664, comment 144450), in a Sandbox made from a template
  rendered after the change.
  - Step 0 was observed earlier (#6310, #6351).
  - 1: `700` and `600`, on `tmpfs`.
  - 2: with the Sandbox in `data-readers`, the file's token lists the Pods.
  - 3: the file was rewritten 300 seconds after its token's `iat`, with a new
    `iat`: half of the 600-second lifetime.
  - 4: after `cw identity stop`, the file was gone at the next renewal.
    After `resume` it was back in 3 seconds.
  - 5: after the audience was removed, the file was gone 3 min 42 s later, at
    an access refresh before the next renewal.
  - 6: `cw cp` is refused, directly and through a `/workspace` link into
    `/codewire/run`. sftp finds no such file either way, and scp finds none
    at the file's own path; scp through the link was not tried.
  - 7: the ninth file audience is refused with "this organization already has
    8 audiences with a file".
  - The daemon log names the audience and file at each change, and holds no
    token.
  - The dashboard's files view is not yet observed.

## 13. `identity-local-vm`: a local VM mints tokens when signed in via `cw login` and fails closed offline

- **Entry points:** `cw --local`, `cw login`, `cw logout`, `cw identity token
  --resource URI`, `/codewire/run/identity.sock`, and
  `/codewire/run/identity/NAME.jwt` inside a local VM on Linux and macOS.
- **States to exercise:**
  - a local VM started while signed in to an organization via `cw login` with a
    registered audience (and a `--file` audience);
  - a local VM when signed out on the host (offline / no active org login);
  - an unregistered audience, and an organization kill switch (`cw identity
    stop --org`);
  - an OpenBao / verifier JWT role that matches `codewire.sh.placement`.
- **Driving it:**
  1. On the host, sign out (`cw logout`). Inside a running local VM:
     `cw identity token --resource https://k8s.walk.example` exits `2` and
     prints
     `✗ Mint sandbox identity token: local OIDC identity requires an active organization login; run 'cw login' on the host.`
     No `/codewire/run/identity/*.jwt` files exist.
  2. On the host, sign in to `$ORG` with `cw login` (and `cw org set $ORG`).
     Inside the local VM:
     - `stat -c '%a' /codewire/run/identity.sock` prints `600`, and
       `stat -f -c %T /codewire/run` prints `tmpfs`.
     - `cw identity token --resource https://k8s.walk.example` prints a compact
       ES256 JWS whose decoded claims carry `iss: "$ISSUER_BASE/orgs/$ORG"`,
       `aud: "https://k8s.walk.example"`, `exp - iat <= 300`,
       `groups: ["$ORG:all"]`, and
       `codewire.sh: {"org_id": "$ORG", "sandbox_id": "local:<vm_uuid>", "placement": "local", "owner_user_id": "<user_id>"}`.
     - An OpenBao JWT role trusting `$ISSUER_BASE/orgs/$ORG` with no placement
       restriction accepts the token; a role pinned to
       `codewire.sh.placement == "cloud"` refuses it.
  3. With a `--file vault` audience registered in `$ORG`,
     `/codewire/run/identity/vault.jwt` appears (`0600`, directory `0700`,
     `tmpfs`) and stays refreshed at half life.
  4. Run `cw identity stop --org` and verify renewal fails with
     `identity_stopped` and `/codewire/run/identity/vault.jwt` is deleted. Run
     `cw identity resume --org` to restore.
- **Proof:** the offline exit code and message, decoded JWT claims (including
  `placement: "local"`, `sandbox_id: "local:<vm_uuid>"`, `owner_user_id`, and
  TTL `<= 300`), verifier accept/refuse responses, `stat` lines, and one
  `identity_mints` row per signature with `environment_id = "local:<vm_uuid>"`.
- **Observed:** partly, on Linux local VM against Dev (`e48b1efaf2` `#6773`
  signed `cw` + `pod-runtime` pair against Dev source `d7c330824f`,
  `codewire/deploy` `7f3b91fc`, 2026-11-29), using isolated scratch local VM
  state roots and temporary scratch audiences (all local VMs, scratch state
  directories, and scratch audiences cleaned up afterwards; #6755):
  - **Offline / signed-out refusal (step 1):** in a local VM started with an
    empty `CW_CONFIG_DIR` (no host login), `stat -c '%a'
    /codewire/run/identity.sock` printed `600`, `stat -f -c %T /codewire/run`
    printed `tmpfs`, `/codewire/run/identity` did not exist (no `*.jwt` files),
    and `cw identity token --resource https://walk6755.example` exited `2` with
    `✗ Mint sandbox identity token: local OIDC identity requires an active
    organization login; run 'cw login' on the host.`
  - **Signed-in local VM token minting (step 2):** with the host signed in to
    Dev org `d4d1e543b21249ad9fdf7453b8796932` via `cw login` and scratch
    audience `https://walk6755.example` (`--lifetime 5m`) registered,
    `/codewire/run/identity.sock` was mode `600` on `tmpfs`, and `cw identity
    token --resource https://walk6755.example` exited `0` with a compact ES256
    JWS (`alg: "ES256"`, `kid: "sandbox-identity-2"`, `typ: "JWT"`) whose
    decoded claims carried
    `iss: "https://identity.codewire-dev.sh/orgs/d4d1e543b21249ad9fdf7453b8796932"`,
    `aud: "https://walk6755.example"`, `exp - iat = 300`,
    `groups: ["d4d1e543b21249ad9fdf7453b8796932:all"]`, and
    `codewire.sh: {"org_id": "d4d1e543b21249ad9fdf7453b8796932", "owner_user_id": "a5ac340680054d1e98aacfe2343891fa", "placement": "local", "sandbox_id": "local:8f167d40-dbea-4b9d-924e-f8de6d3d4e7f"}`.
  - **Unregistered audience refusal:** `cw identity token --resource
    https://unregistered.walk6755.example` exited `1` with
    `✗ The token was refused: the resource is not an https URI your
    organization registered (invalid_target)`.
  - **`--file` projected token (step 3):** registering
    `https://walk6755-file.example --lifetime 5m --file walkvault` projected
    `/codewire/run/identity/walkvault.jwt` (directory `700`, file `600`,
    `tmpfs`) holding a compact ES256 JWS with `aud:
    "https://walk6755-file.example"`, `exp - iat = 300`, and the same
    `placement: "local"` / `sandbox_id: "local:…"` / `owner_user_id` claims.
  - **Org kill switch (step 4):** running `cw identity stop --org` refused a
    fresh (uncached) mint for registered audience `https://walk6755-kill.example`
    with exit `1` and `✗ The token was refused: identity tokens are stopped for
    this Sandbox or its organization (identity_stopped)` (an already-cached
    token remained served until renewal as documented); `cw identity resume
    --org` immediately restored minting (`exit 0`).
  - **Not yet observed:** macOS local VM, half-life auto-renewal and projected
    file deletion on `cw identity stop --org`, OpenBao JWT verifier role
    accepting/refusing on `codewire.sh.placement`, and direct inspection of
    `identity_mints` rows.

## 14. `identity-jit-groups`: time-bounded group grants expire automatically and clamp token lifetime

- **Entry points:** `cw identity grant ENV --group GROUP --ttl DURATION`,
  `cw identity revoke ENV --group GROUP`, `cw identity groups ENV`,
  `cw identity audit`, the dashboard Sandbox settings Identity groups panel and
  `/{slug}/identity-audit/`, and `cw identity token --resource URI` inside a
  cloud Sandbox.
- **States to exercise:**
  - an org admin granting a time-bounded group (e.g. `--ttl 2m`);
  - a non-admin member attempting to grant or revoke a group;
  - minting before expiry (group included, token `exp <= grant.expires_at`);
  - minting after expiry (group excluded automatically with no manual removal);
  - early revocation before expiry (group excluded on next mint);
  - organization audit view displaying actor, group, and `expires_at`.
- **Driving it:**
  1. As `MEMBER`: `cw identity grant A --group k8s-dev-admin --ttl 2m` is
     refused with `not_identity_admin`.
  2. As the admin: `cw identity grant A --group k8s-dev-admin --ttl 2m`
     succeeds, lists who can run code in `A`, and `cw identity groups A` shows
     `k8s-dev-admin` with its expiry.
  3. Inside `A` before expiry: `cw identity token --resource
     https://k8s.walk.example` includes `$ORG:k8s-dev-admin` and its decoded
     `exp` is at or before the grant's `expires_at`.
  4. After the 2-minute TTL elapses: a fresh mint in `A` carries only
     `$ORG:all` (and any permanent groups), with `$ORG:k8s-dev-admin` excluded
     automatically.
  5. Grant `k8s-dev-admin` again with `--ttl 1h`, confirm it appears in a fresh
     mint, then run `cw identity revoke A --group k8s-dev-admin`: the next mint
     excludes it immediately.
  6. Open `cw identity audit` and `/{slug}/identity-audit/` in the dashboard:
     each grant and revocation appears with the granting actor, group name, and
     `expires_at`.
- **Proof:** non-admin refusal, decoded JWT `groups` and `exp` before and after
  expiry and after early revocation, and the org audit entries.
- **Observed:** on Dev on 2026-12-14 (`f77e46c2dc71b343008c92bdf51f0cc149359fa9`, `deploy` commit `1ccfa893`, PR #7747) using scratch Sandbox `walk-7467-jit` (`89c92baf-8e1a-48fa-a96b-70fc290eaec0`) and scratch audiences (all cleaned up afterward):
  - TTL bounds: `--ttl 30s` and `--ttl 25h` were refused (`TTL must be between 1 minute and 24 hours`).
  - Driving 2 & 3 (grant + clamped mint): `cw identity grant walk-7467-jit --group k8s-dev-admin --ttl 2m` succeeded (`expires_at: 2026-12-14T12:53:40+00:00`, version 1) and listed who can run code in the Sandbox; `cw identity groups walk-7467-jit` showed the active expiry. A token minted inside `walk-7467-jit` (`jti: pnoRckaYd3zKQy5Ij5wwwg`) carried `$ORG:all` and `$ORG:k8s-dev-admin` with `exp: 1797252820` clamped exactly to `grant.expires_at` (`117s` vs the audience's `600s` lifetime).
  - Driving 4 (automatic expiry): after `12:53:40Z` elapsed, `cw identity groups walk-7467-jit` returned empty and a fresh mint (`jti: EQ0nSZjGwrTpRph6GCv1yA`) carried only `$ORG:all` with unclamped `600s` lifetime.
  - Driving 5 (early revocation): granting `k8s-dev-admin` with `--ttl 1h` (version 2) included it in a fresh mint (`jti: 9Pw6GyC61gTt_EekiVzFpA`); `cw identity revoke walk-7467-jit --group k8s-dev-admin` bumped version to 3 and a fresh mint immediately after (`jti: PMmFmA1MHAevLWYVHv1ulg`) carried only `$ORG:all`.
  - Driving 6 (audit): `cw identity audit --env walk-7467-jit` returned all three `identity.groups.changed` entries with actor, `group`, `operation` (`grant`/`revoke`), `ttl_seconds`, `expires_at`, `before`/`after`, and monotonic `version` (`1`, `2`, `3`).
  - Driving 1 (non-admin refusal) was not walked on Dev because the org used has only an owner member; it is proven by DB integration test `db_jit_group_grant_expiry_revocation_non_admin_refusal_and_org_audit`.

## The other steps

Step 9, Codewire's own OpenBao trusting the Dev issuer, is written with #4666.
Its proxy is a route on the in-cluster `codewire-sandbox` gateway, so it runs
only from broker-mode Sandboxes. On Dev on 2026-11-24 (#4666), a trusted
Sandbox's token logged in and read only its own path, and another
organization's token was refused at the route.
