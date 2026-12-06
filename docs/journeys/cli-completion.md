# CLI tab completion

`cw` completes the names a command takes, not only its commands and flags:
environments, sessions, credential profiles, credentials, network policies,
mesh networks, presets, snapshots, VM checkpoints and organizations, in zsh,
bash and fish (#5108; owner, 2026-11-16: "tab complete the cli"). Before this,
`cw completion` printed a static script, so `cw attach <TAB>` offered nothing.
The presentation rules are in the `codewire-cli-design` skill ("Completion");
what users are told is in the docs' install page and CLI reference ("cw
completion"). The format is in [README.md](README.md).

## Where the journey stands

Updated 2026-12-06. All six journeys are wired and observed on Linux against
isolated scratch Linux local VMs and live Dev (`0b06869b4d`, deploy
`b70785d844`, which carries #7179), covering both API-key auth and a real saved
OAuth sign-in (`with-dev-personal-walk.sh`), interactive `zsh 5.9.2` and `bash
5.3.20` PTY keypresses, `CW_COMPLETE=fish|zsh|bash`, the 0600 names-only cache
and `cw logout` removal, and live Dev install/CLI reference docs. Remaining
narrow gaps: non-empty cloud presets, mesh networks/nodes, and a two-org user
on Dev; interactive `fish` PTY keypresses (engine and `--install` verified);
and macOS `zsh`.

| ID | Local | Dev | Production |
| --- | --- | --- | --- |
| `complete-environments` | local + cloud names together, placement narrowing, prefix match, signed-out and set equality observed 2026-12-06 in interactive `zsh 5.9.2` & `bash 5.3.20` PTYs and `CW_COMPLETE=fish\|zsh\|bash` on Linux local VMs; macOS `zsh` and interactive `fish` keypresses not yet observed | live cloud + local names together, API-key and saved OAuth sign-in (`0b06869b4d`, deploy `b70785d844`: cold 195 ms -> cached 39 ms, interactive `zsh`/`bash` PTY `<TAB>`) observed 2026-12-06 | not applicable |
| `complete-sessions` | live running Linux local VM sessions (named + secret-arg redaction) and stopped local VM (empty, remains stopped) observed 2026-12-06 in interactive `zsh 5.9.2` PTY and `CW_COMPLETE=fish`; wedged-socket 400 ms bound and unnamed short-ID formatting covered by tests | live running Dev cloud sandbox sessions (named + secret-arg redaction) observed 2026-12-06 under both API-key and saved OAuth sign-in (`0b06869b4d`, deploy `b70785d844`: 242–319 ms across all 5 commands + interactive `zsh` PTY); stopped cloud sandbox and unnamed short-ID live session not yet observed | not applicable |
| `complete-account-names` | built-in policies, live custom local policy (`create --policy`, `policy allow`), signed-out empty states and interactive `zsh`/`bash` PTY `<TAB>` observed 2026-12-06 on built `cw` | saved OAuth sign-in (`0b06869b4d`, deploy `b70785d844`) observed 2026-12-06 with live cloud credentials (bare + `PROVIDER/NAME` disambiguation), live cloud profiles (`zsh`/`bash` PTY `<TAB>`), custom cloud policy (smoke org), org slug and `ORG_ID`; non-empty cloud presets, mesh networks/nodes and a two-org account not yet observed | not applicable |
| `complete-snapshots` | live local disk snapshot and Linux local VM checkpoint observed 2026-12-06 in interactive `zsh 5.9.2` PTY and `CW_COMPLETE=fish` (19–143 ms) | live non-empty Dev cloud disk snapshot observed 2026-12-06 under both API-key (123–143 ms) and saved OAuth sign-in (`0b06869b4d`, 147 ms) | not applicable |
| `complete-bounds` | server bounds observed 2026-11-20, 2026-11-21 and 2026-12-06 (built `cw` + `completion_names` integration test); wedged local socket bound covered by unit test | API-key no-cache and saved OAuth (`0b06869b4d`, deploy `b70785d844`) 0700/0600 names-only cache (zero tokens/secrets/UUIDs), warm cache hits (25–39 ms), server/org isolation and `cw logout` removal observed 2026-12-06; live expired-token no-refresh covered by unit tests | not applicable |
| `complete-install` | fresh install, `cw doctor` (`missing`, `ok` with names, stale version, static script, shadowed system static `_cw`), version headers and install/reference docs observed 2026-12-06 across `zsh`, `bash` and `fish` | live Dev docs (`/docs/install/` and `/docs/reference/cli/cw/`, `0b06869b4d`, deploy `b70785d844`) verified serving all completed name families 2026-12-06 | not applicable |

Production is not walked: completion reads only the signed-in user's own
names, and a walk on Dev proves the same code. Record it on Production when a
release carries it and someone has the released `cw` in a shell.

## Before the walk

- Use a `cw` built from the source under test, and record `cw version`.
- Give the walk a throwaway `HOME`, so it never touches the walker's own
  sign-in, cache or completion files, and run the shell as that user:
  `HOME=$(mktemp -d) zsh -i` (bash and fish alike), after
  `cw completion --install`.
- Cloud names need a sign-in: on Dev,
  `scripts/runtime/dev/with-dev-smoke-auth.sh -- COMMAND` runs one command as
  the synthetic Dev identity, and `cw login` signs a shell in for the walk.
- Create one local environment and one cloud environment with different
  names, a session in each, and one of each other name below, so that every
  completion has something to offer and something to leave out.
- Look at what the shell offers with the shell's own key (`TAB`), and with
  `CW_COMPLETE=SHELL cw -- cw WORDS…` for the engine alone, which is what a test
  asserts.

## What completes

The command tree is the source of the list: every argument that takes one of
these names is wired to its source, and a test walks the tree so that a new
argument that takes a name and has no completer fails.

| Name | Where | Source |
| --- | --- | --- |
| Environment | `ENV` and `--in`, on every command | Local state for a local environment; the cloud list for a cloud one. `--local` and `--cloud`, and `cw --cloud …`, narrow it. With neither, both are offered, a local one first |
| Session | `--session`, on `attach`, `msg`, `logs`, `steer` and `interrupt` | The sessions of the environment already typed on the line, or of the current one. No environment, nothing |
| Credential, credential profile | `cw credentials …`, `--profile` | Local credential names from local state, cloud ones from the cloud list, by the same placement rule |
| Network policy | `cw policy …`, `--policy` | The policies the placement has |
| Mesh network, node | `cw network …` | The signed-in organization's networks, and a network's nodes once it is on the line |
| Preset | `--preset` | The presets `cw create` accepts |
| Snapshot, VM checkpoint | `cw snapshot …`, `cw checkpoint …`, `--snapshot`, `--checkpoint` | Local state for a local one, the cloud list otherwise |
| Organization | `--org`, `cw org …` | The organizations the signed-in user belongs to, in the form the argument accepts (a slug or an ID) |

A completion offers names only. Where a name and an ID both identify a thing,
the name is offered; a session with no name offers its short ID, which
`--session` accepts, and a credential name that two providers share is offered
as `PROVIDER/NAME` once #4928 lands. Free text completes nothing: the words of
a message (`cw msg`) and the command `cw exec` runs. No secret value, token, key
or hash is ever read for completion, let alone offered.

## `complete-environments`: `cw attach <TAB>`

- **Entry points:** `TAB` after any command that takes `ENV` or `--in`, in
  zsh, bash and fish.
- **States to exercise:**
  - a local and a cloud environment (both offered, labelled by placement
    where the shell shows descriptions: zsh and fish);
  - `--local` and `--cloud` before the cursor (only that placement's);
  - a prefix (`cw attach fa<TAB>` offers only names that start with it);
  - signed out (local names only, and no message in the line);
  - no environments (nothing is offered, and the line is left alone).
- **Driving it:** in each shell, `cw attach <TAB>`, `cw --cloud attach <TAB>`,
  `cw exec --in <TAB>`, `cw rm <TAB>` and `cw attach fa<TAB>`.
- **Proof:** the offered names equal `cw ls -o json` names for the same
  placement, as sets, in all three shells; the engine call returns the same
  set in a test with fixed local state and a stub cloud list.
- **Gotchas:** a shell that caches completions (zsh `_cache`, fish's
  `__fish_complete`) can show a stale list; use a new shell. `cw msg <TAB>`
  offers no environment yet: its ENV sits inside the `ENV_AND_TEXT`
  positional, and #5085 may split that argument.
- **Observed:**
  - 2026-11-17, local build of #5195 at 0f4525500 (zsh 5.9 and bash 5.3 by
    keypress through a pty, fish 4.9 by `complete -C` in a container),
    throwaway `HOME`, a copy of a real supervisor database naming one stopped
    VM (a development build refuses the user's own store, so the copy was
    given as `CODEWIRE_NATIVE_STATE_ROOT`): `cw attach <TAB>` offered the VM
    and the flags, `cw attach or<TAB>` completed the whole name, `cw exec --in
    <TAB>` completed it, and `cw --cloud attach <TAB>` offered no local name.
    Local names only; cloud names, `cw ls -o json` set equality and a walk on
    Dev are not yet observed (#5195).
  - 2026-11-20, local build of #5406 at fc54e79d27, as the Dev smoke identity
    through `with-dev-smoke-auth.sh` (an API key in a throwaway `HOME`, so no
    saved sign-in and no cache), against `codewire-dev.sh`: `cw ls --output
    json` named one cloud environment, `egress-walk-pre`, and the engine
    offered exactly that name, labelled `cloud`, for `cw attach ''` in fish,
    zsh and bash (197 to 291 ms each); `cw --local attach ''` offered none and
    `cw --cloud attach ''` offered it. Not walked: a saved OAuth sign-in (the
    cache, its expiry and `cw logout`), a keypress in each shell, and a local
    and a cloud environment together.
  - 2026-11-21, `cw` built from `main` at 6ef416acfb (which carries #5406), as
    the Dev smoke identity through `with-dev-smoke-auth.sh` (an API key in a
    throwaway `HOME`, no saved sign-in and no cache), against `codewire-dev.sh`:
    `cw --cloud ls --output json` named 11 environments, 10 live and one
    whose create had failed. The engine, in fish, offered the 10 live ones,
    each labelled `cloud`, for `cw attach ''` in 195 ms, and not the failed
    create (it is not an environment a command can resolve, though `cw ls`
    lists it for a day); `cw attach egr` offered `egress-walk-pre` alone,
    `cw --cloud attach ''` offered the 10, and `cw --local attach ''` offered
    none of them. The walk left no `completion` path under its `HOME`. Not
    walked: a saved OAuth sign-in (the cache, its expiry and `cw logout`), a
    keypress in each shell, and a local and a cloud environment together.
  - 2026-12-06, local build (`cw 0.1.0`) in a throwaway `HOME` with an isolated
    Linux local VM state root (two scratch local VMs: `walk-local-live` running
    and `walk-local-stopped` stopped) and Dev (`codewire-dev.sh` via
    `with-dev-smoke-auth.sh`, API key, scratch cloud sandbox `walk-cloud-live`
    plus existing Dev environments, cleaned up by exact ID afterwards):
    `CW_COMPLETE=fish|zsh|bash` offered both local (`local`) and live cloud
    (`cloud`) names matching `cw ls --output json` (excluding 3 failed creates)
    in 121–168 ms (`--local` and signed-out in 19–25 ms, 0 B stderr);
    `--local` and `--cloud` narrowed strictly to their placement; real
    interactive PTY `<TAB>` keypresses in `zsh 5.9.2` (including first-Tab
    autoload dispatch from `~/.zfunc/_cw`) and `bash 5.3.20` completed
    `cw attach <TAB>`, `cw attach <prefix><TAB>`, `cw --cloud attach <TAB>` and
    `cw --local attach <TAB>`. Not yet observed: saved OAuth sign-in (cache,
    expiry, `cw logout`), macOS `zsh`, and interactive `fish` keypresses.
  - 2026-12-06, `cw 0.1.0` built from `main` against live Dev (`0b06869b4d`,
    deploy `b70785d844`) via saved OAuth device sign-in
    (`with-dev-personal-walk.sh`) with a scratch Sandbox (`personal-walk-…`,
    deleted by exact ID afterwards): `CW_COMPLETE=fish cw -- cw attach ''`
    offered the scratch Sandbox labelled `cloud` in 195 ms cold and 39 ms warm
    from cache (`zsh` 32 ms, `bash` 30 ms, 0 B stderr); interactive `zsh 5.9.2`
    PTY completed `cw attach <prefix><TAB>` on the very first Tab press after
    autoloading `~/.zfunc/_cw`. Not yet observed: macOS `zsh` and interactive
    `fish` keypresses.

## `complete-sessions`: `cw msg ENV --session <TAB>`

- **Entry points:** `--session` on `attach`, `msg`, `logs`, `steer` and
  `interrupt`.
- **States to exercise:** a session with no name (its short ID is offered, and
  the description in zsh and fish is the program name only, the first word of
  its command with no arguments, its state and when it started; no further
  part of the command line is shown or cached), a local environment whose
  daemon runs, one whose
  daemon is stopped (nothing is offered, and completion never starts it), a
  cloud environment that is running and one that is stopped, and no
  environment on the line.
- **Driving it:** `cw msg local-app --session <TAB>`, `cw logs --in cloud-app
  --session <TAB>`, and `cw attach --session <TAB>`.
- **Proof:** the offered names are the environment's sessions as
  `cw sessions -o json` lists them, and the stopped environment's daemon is
  still stopped afterwards.
- **Observed:**
  - 2026-12-06, local build (`cw 0.1.0`) in a throwaway `HOME`: signed out with
    no environment (`cw attach --session ''`), the engine returned empty in
    19 ms with 0 B stderr and left no state files behind. Against Dev's server
    as the smoke identity (`with-dev-smoke-auth.sh`, API key, no cache),
    `cw --cloud ls acceptance-continuity --output json` returned `[]` and
    `CW_COMPLETE=fish` for `--cloud attach|msg|logs --in|steer|interrupt
    acceptance-continuity --session ''` returned empty in 266 to 312 ms each
    with 0 B stderr. Short-ID formatting, command-argument redaction and the
    400 ms wedged-socket bound are covered by `completion/sessions/tests.rs`
    and `crates/codewire-cli-bin/tests/completion_names.rs`. Not yet observed: a live non-empty session
    on a running local VM or cloud environment.
  - 2026-12-06, local build (`cw 0.1.0`) with running scratch Linux local VM
    (`walk-local-live`), stopped scratch Linux local VM (`walk-local-stopped`)
    and running scratch Dev cloud sandbox (`walk-cloud-live`, cleaned up by
    exact ID): started a named session (`dev-shell` / `cloud-worker`) and a
    second session whose command carried a secret-like argument on each running
    environment. Across `attach`, `msg`, `logs --in`, `steer` and `interrupt`,
    `CW_COMPLETE=fish` offered both live sessions in 36–39 ms (local) and
    234–253 ms (Dev cloud) with `program · state · relative-time` descriptions,
    0 B stderr and zero command-argument leakage; interactive `zsh 5.9.2` PTY
    `<TAB>` listed and prefix-completed both local and cloud sessions.
    `walk-local-stopped` returned empty in 28 ms and remained `stopped`. Not
    yet observed: a live session with an empty name offering its short ID (unit
    tested in `completion/sessions/tests.rs`) and a stopped cloud sandbox.
  - 2026-12-06, `cw 0.1.0` against live Dev (`0b06869b4d`, deploy `b70785d844`)
    via saved OAuth sign-in (`with-dev-personal-walk.sh`) on a running scratch
    Sandbox with named session `oauth-worker` and `sh` carrying a canary
    argument: `CW_COMPLETE=fish` offered both sessions with `program · state ·
    relative-time` descriptions and zero argument leakage across `attach`
    (242 ms), `msg` (272 ms), `logs --in` (255 ms), `steer` (267 ms) and
    `interrupt` (319 ms), 0 B stderr; interactive `zsh 5.9.2` PTY `<TAB>`
    listed both sessions on `cw logs --in <ENV> --session <TAB>`.

## `complete-account-names`: credentials, profiles, policies, networks, presets, organizations

- **Entry points:** `cw credentials <TAB>`, `cw create --profile <TAB>`,
  `cw policy allow <TAB>`, `cw network <TAB>`, `cw create --preset <TAB>`,
  `cw --org <TAB>`.
- **States to exercise:** each name with none to offer, with one, and with
  several; a cloud name while signed out (nothing offered, no prompt).
- **Proof:** each offered set equals the matching list command's names
  (`cw credentials ls`, `cw policy ls`, `cw network ls`, `cw org list`).
- **Gotchas:** an organization's list is the signed-in user's, so walk it as
  a user with two organizations.
- **Observed:**
  - 2026-12-06, local build (`cw 0.1.0`) in a throwaway `HOME`: signed out,
    `create --policy ''` and `policy check ''` offered `open`, `web` and
    `locked` (`built-in`, 21 ms); `policy create --from ''` offered `locked`
    alone (21 ms); `policy allow ''`, `credentials get ''`, `create --profile ''`
    and `org set ''` offered no names (19–21 ms, 0 B stderr, no state files
    created). Against Dev as the smoke identity (`with-dev-smoke-auth.sh`, API
    key, throwaway `HOME`): `org set ''` and `attach --org ''` offered
    `codewire-dev-smoke` (matching `cw org list`) in 76–99 ms across fish, zsh
    and bash; `network list --org ''` offered its exact organization ID in
    82 ms; `create --preset ''`, `preset info ''`, `--cloud policy allow ''`
    and `--cloud create --network ''` returned empty in 145–268 ms (matching
    empty Dev lists); `--cloud credentials get ''` and `--cloud create
    --profile ''` silently swallowed API-key endpoint refusals in 79–100 ms
    with 0 B stderr; no `completion` cache path was created. Not yet observed:
    a saved OAuth sign-in with non-empty cloud credentials, profiles, policies,
    presets, networks, or two organizations.
  - 2026-12-06, local build (`cw 0.1.0`) with scratch local policy
    (`walk-local-pol`) and scratch Dev cloud policy (`walk-cloud-pol`, deleted
    afterwards): `create --policy ''` offered `open`, `web`, `locked`
    (`built-in`), `walk-local-pol` (`local`) and `walk-cloud-pol` (`cloud`) in
    140 ms; `policy allow ''` offered stored-only `walk-local-pol` (20 ms) and
    `--cloud policy allow ''` offered `walk-cloud-pol` (126 ms), omitting
    built-ins; `org set ''` offered `codewire-dev-smoke` (75 ms) and
    `network list --org ''` offered its exact `ORG_ID` (63 ms). Interactive PTY
    `<TAB>` keypresses completed `cw policy allow w<TAB>` and `cw create
    --policy <TAB>` in `zsh 5.9.2`, `cw create --policy lo<TAB>` in `bash
    5.3.20`, and `cw org set c<TAB>` in both shells. Still not observed: saved
    OAuth sign-in with non-empty cloud credentials, profiles, presets, mesh
    networks/nodes, or two organizations.
  - 2026-12-06, `cw 0.1.0` against live Dev (`0b06869b4d`, deploy `b70785d844`)
    via saved OAuth sign-in (`with-dev-personal-walk.sh`) with three synthetic
    canary credentials (one unique `anthropic` plus a shared display name on
    both `anthropic` and `openai`) and a non-default cloud profile (all deleted
    by exact ID afterwards): `credentials get ''` offered the unique name bare
    and disambiguated the shared name as `anthropic/shared-…` and
    `openai/shared-…` (111 ms cold, 39 ms cached, zero canary values); `create
    --profile ''` offered the scratch profile and `personal-walk-default` (106
    ms cold, 25 ms cached); `org set ''` offered `codewire-dev-personal-walk`
    (97 ms) and `network list --org ''` offered its exact `ORG_ID` (83 ms);
    empty Dev presets (150 ms) and networks (218 ms) returned empty cleanly.
    Interactive PTY `<TAB>` completed unique and `anthropic/…` credentials,
    cloud profile and org slug in `zsh 5.9.2`, and cloud profile and org slug
    in `bash 5.3.20`. Still not observed: non-empty cloud presets, mesh
    networks/nodes, or a two-organization account on Dev.

## `complete-snapshots`: `cw create --snapshot <TAB>`

- **Entry points:** `--snapshot` and `--checkpoint`, and `cw snapshot …` and
  `cw checkpoint …`.
- **States to exercise:** a local snapshot, a cloud snapshot, and a VM
  checkpoint on a local VM.
- **Proof:** the offered names equal the list commands' names for the same
  placement.
- **Observed:**
  - 2026-12-06, local build (`cw 0.1.0`) in a throwaway `HOME`: signed out,
    `create --snapshot ''` and `create --checkpoint ''` returned empty in
    19–20 ms with 0 B stderr and no state files created; against Dev as the
    smoke identity, `--cloud create --snapshot ''` returned empty in 138 ms
    (matching `cw --cloud snapshot ls --output json` = `[]`) with 0 B stderr.
    Cached cloud snapshot completion is verified on the built binary by
    `crates/codewire-cli-bin/tests/completion_names.rs` and local `snapshots.db` read-only indexing by
    `snapshot_store::tests::read_snapshot_index_separates_ready_snapshots_and_checkpoints`.
    Not yet observed: a live non-empty local or cloud snapshot or local VM
    checkpoint on a built `cw`.
  - 2026-12-06, local build (`cw 0.1.0`) with scratch local snapshot
    (`walk-local-snap` from stopped `walk-local-stopped`), scratch local VM
    checkpoint (`walk-local-ckpt` from running `walk-local-live`) and scratch
    Dev cloud snapshot (`walk-cloud-snap` from running `walk-cloud-live`, all
    removed afterwards): `create --snapshot ''` offered `walk-local-snap`
    (`local`) and `walk-cloud-snap` (`cloud`) in 143 ms; `--cloud create
    --snapshot ''` offered `walk-cloud-snap` alone in 123 ms; `create
    --checkpoint ''` offered `walk-local-ckpt` (`local`) in 19 ms (0 B stderr).
    Interactive `zsh 5.9.2` PTY `<TAB>` completed `cw create --snapshot
    walk-l<TAB>` and `cw create --checkpoint w<TAB>`.
  - 2026-12-06, `cw 0.1.0` against live Dev (`0b06869b4d`, deploy `b70785d844`)
    via saved OAuth sign-in (`with-dev-personal-walk.sh`) with a scratch cloud
    snapshot (deleted by exact ID afterwards): `create --snapshot ''` offered
    the scratch cloud snapshot labelled `cloud` in 147 ms with 0 B stderr.

## `complete-bounds`: completion never hangs, prompts or prints

- **Entry points:** every completion above.
- **States to exercise:** the server unreachable, the server answering slowly,
  signed out, an expired sign-in (completion neither refreshes nor rewrites
  it), a corrupt or unreadable cache file, a terminal with no `HOME`, an API key in `CODEWIRE_API_KEY` (no cache is read or written), a switch
  to another account, organization or server (the previous one's cloud names
  are not offered, not even from a fresh cache), and `cw login` or `cw logout` (the cache is
  gone), and a local daemon that is wedged: its socket accepts and never
  answers.
- **Driving it:** point `CODEWIRE_API_URL` at a port that accepts and never
  answers, then at a closed port, then sign out, and `TAB` after `cw attach`
  each time. Time the engine call with `time CW_COMPLETE=zsh cw -- cw attach ''`.
- **Proof:**
  - each of these returns in under 1 s, and a hung server costs exactly the
    request bound (see the skill), never more;
  - a wedged local daemon costs its 400 ms bound and nothing offers its
    names;
  - nothing is written to the line or the terminal: no prompt, no error text,
    no sign-in, no browser;
  - with the server down and a cache within its stale limit, the cached names
    are offered; past it, none are;
  - after `cw logout`, and after a switch of account, organization or server,
    no cloud name from before is offered;
  - the cache file holds names only, in the user's own state directory, mode
    0600, and a test reads it and finds no value, token or ID.
- **Observed:**
  - 2026-11-20, local build of #5406 at fc54e79d27, engine call in fish with an
    API key and no `HOME` state: a server that accepts and never answers cost
    426 ms, a closed port 31 ms, and signed out 32 ms; each printed only the
    flags, with no prompt, error text or sign-in. The cache, an expired
    sign-in and `cw logout` are covered by `completion/cache/tests.rs` and
    `completion/cloud/tests.rs` and not yet observed on a built `cw`; the
    wedged local daemon is not yet observed.
  - 2026-11-21, a build of `main` at 6ef416acfb, engine call in fish with an API
    key and a throwaway `HOME`, each case pointed at something local, none at
    Dev: a listener on the loopback that accepts and never answers cost 437
    ms, a closed loopback port 29 ms, and no key and no server (signed out) 29
    ms; each printed only the flags, with no prompt, error text or sign-in.
    The one Dev-facing timing is `complete-environments`' 195 ms against Dev's
    real server. The cache, an expired sign-in and `cw logout` need a saved
    sign-in, which the smoke identity does not give, so they are still not
    observed on a built `cw`.
  - 2026-12-06, `cw 0.1.0` against live Dev (`0b06869b4d`, deploy `b70785d844`)
    via saved OAuth sign-in (`with-dev-personal-walk.sh`): completion created
    `$CW_CONFIG_DIR/completion` (mode `0700`) and `names-v1.json` (mode `0600`)
    holding all 8 list families (`environments`, `credentials`, `profiles`,
    `policies`, `networks`, `presets`, `snapshots`, `organizations`) and zero
    OAuth access/refresh tokens, synthetic credential values or resource UUIDs.
    Warm hits returned in 25–39 ms across `fish`, `zsh` and `bash`; switching
    `CODEWIRE_SERVER_URL` (`http://127.0.0.1:1`, 31 ms) or `--org other-org`
    (112 ms) offered none of the cached owner's names; `cw logout` removed
    `names-v1.json` and subsequent `create --profile ''` returned empty in
    22 ms with 0 B stderr. Live expired-token no-refresh remains unit-tested in
    `completion/cloud/tests.rs`.

## `complete-install`: install, doctor and upgrade

- **Entry points:** `cw completion --install`, `cw completion SHELL`,
  `cw doctor`, and an upgrade.
- **States to exercise:** a fresh install in each shell; a shell that already
  has the static script an older `cw` wrote (it completes commands and flags
  only, and `cw doctor` says to reinstall); a script written by an earlier
  version after `cw` is upgraded (upstream's glue and the binary may no
  longer agree, so `cw doctor` names both versions and the command).
- **Proof:** `cw doctor` reports completion installed with names, or says
  `cw completion --install` is needed and why; an old static script is named
  as such; the installed file's header line (its first, or its second under
  zsh's `#compdef`) names the `cw` version that wrote it; the install docs
  list what completes and match this table.
- **Observed:**
  - 2026-12-06, local build (`cw 0.1.0`) in throwaway `HOME`s for `zsh`, `bash`
    and `fish`: before install, `cw doctor` (`--output json`, piped,
    `NO_COLOR=1` and `TERM=dumb`) reported `warn` with `not installed; run \`cw
    completion --install\`` (bash, fish) and `completes commands and flags
    only; run \`cw completion --install\` for names` where a pre-existing
    static system `_cw` was present (zsh). `cw completion --install` wrote
    `~/.zfunc/_cw` (`#compdef cw` line 1, `# cw completion written by cw 0.1.0`
    line 2, with first-Tab autoload dispatch), `~/.bash_completion.d/cw` and
    `~/.config/fish/completions/cw.fish` (version header line 1, `CW_COMPLETE`
    in all three). Afterwards `cw doctor` reported `ok` (`<shell> installed at
    <path> (commands, flags and names)`), including when `~/.zfunc/_cw`
    shadowed an unwritable static system file. Replacing the header with
    `0.0.1` caused `cw doctor` to warn naming both versions and `run \`cw
    completion --install\``; replacing the file with a static script caused
    `cw doctor` to warn naming `commands and flags only`. Both
    `apps/docs/zola/content/install.md` and
    `apps/docs/zola/content/reference/cli/cw.md` list every completed name
    family matching the table above.
  - 2026-12-06, live Dev (`0b06869b4d`, deploy `b70785d844`): verified
    `https://codewire-dev.sh/docs/install/` (`#shell-completion`) and
    `https://codewire-dev.sh/docs/reference/cli/cw/` (`#cw-completion`) render
    all completed name families, names-only/bounded rules and `cw doctor`
    guidance.
