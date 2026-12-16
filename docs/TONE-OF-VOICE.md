# Codewire Tone of Voice

This guide governs how Codewire sounds across documentation, landing pages,
CLI output, dashboard copy, changelogs, and technical writing.

Codewire is open-source, self-hostable microVM infrastructure for coding agents
and developers. People trust Codewire because it is exact, verifiable, and
sober. Write like an engineer explaining a system on a whiteboard: clear, calm,
and grounded in what the code actually does.

For canonical product nouns (`environment`, `placement`, `provider credential`,
`application secret`, `snapshot`, `workspace storage`), see
[GLOSSARY.md](GLOSSARY.md).

## Voice principles

| Principle | What it means | This, not that |
| --- | --- | --- |
| **Plain before persuasive** | State what something is and does in the first sentence. Let the architecture make the case. | "Codewire runs isolated Linux microVMs for coding agents." Not "The next-generation autonomous cloud for AI." |
| **Calm authority** | Write as someone who built the system and can prove every claim. No hype, no fear-mongering, no exclamation marks. | "Provider credentials stay in the host proxy and never enter the VM." Not "Say goodbye to terrifying API key leaks forever!" |
| **Concrete over abstract** | Name the real artifact, boundary, or command. | "`.env` files, SSH keys, `port 5173`, `cw create`." Not "sensitive assets", "untrusted workloads", or "developer workflows". |
| **Direct and second-person** | Address the reader as "you" for actions they take; use plain present-tense system nouns for how Codewire behaves. | "You start an environment with `cw create`. The proxy injects auth headers on outbound requests." |

## Register by surface

- **Homepage and landing pages:** Sharp, confident, and scannable. Open with a
  one-sentence definition, followed by the boundary it gives you (microVM
  isolation, credential proxy, egress policy, self-hosting) and a short working
  example.
- **Documentation (`apps/docs/zola`):** Architectural and practical. Define the
  concept plainly in one or two sentences, show the mental model (diagram or
  short list), then give the smallest working command or snippet. Overview
  pages orient; topic pages carry hardware ceilings, edge flags, and internals.
- **CLI, dashboard UI, and error messages:** Terse, actionable, and honest.
  State what happened and the next command or action that fixes it. Do not
  apologize or blame the user.
- **Changelogs, RFCs, and technical posts:** Opinionated through evidence.
  Explain trade-offs, measurements, and why a design was chosen rather than
  just announcing features.

## Writing rules

1. **Define plainly first.** Open every page or section with what the feature
   is and what you use it for. Put threat models, comparisons to laptops or
   shared containers, and edge cases after the reader has the mental model.
2. **One job per sentence.** Aim for 12 to 22 words. If a sentence carries two
   unrelated clauses or a long tangent, split it.
3. **Active voice, present tense.** Write "The proxy injects the token" instead
   of "Tokens are automatically injected by the proxy."
4. **Avoid unnecessary em dashes.** Prefer periods, commas, colons, or
   parentheses so prose reads plainly and directly.
5. **One name per concept.** Pick the canonical term from
   [GLOSSARY.md](GLOSSARY.md) and reuse it across UI, CLI, docs, and diagrams.
   Do not rotate synonyms for variety.
6. **Earn every adjective.** Cut filler words like "seamless", "powerful",
   "effortless", "blazing-fast", "enterprise-grade", and "robust". Only write
   "secure" when the same sentence states the mechanism.

## Vocabulary

| Use | Avoid |
| --- | --- |
| environment, isolated VM, microVM | magic sandbox, smart container |
| credential proxy, host-side injection | vault-grade secret protection |
| egress policy, allowed hosts | intelligent firewalling |
| starts in under a second | blazingly fast, instant |
| open-source, self-hostable | vendor-free, liberated |
| run, create, connect, inspect | empower, unlock, supercharge, leverage |

## Before and after

**Too defensive (leads with fear):**

> If you are running coding agents on your laptop, one bad command can wipe
> your disk or steal your `.env` files.

**Too generic (marketing filler):**

> Codewire is a powerful, next-generation cloud platform that seamlessly
> isolates your AI workloads with enterprise-grade security.

**Codewire voice:**

> Codewire gives every coding agent its own Linux microVM. Run commands,
> install packages, and start servers inside an isolated kernel while provider
> credentials stay in the host proxy and outbound traffic follows an explicit
> allowlist.
