---
title: "Use cases"
description: "End-to-end recipes for coding agents, preview environments, sandboxes, agentic collaboration, and evals & RL."
weight: 10
sort_by: weight
---

Each recipe shows one workflow from start to finish and calls out which Codewire pieces (**environment**, **image**, **workspace**, **preset**, **credentials**, and **profile**) it uses.

{{ card_grid(
  titles=["Coding agents", "Preview environments", "Sandboxes", "Agentic collaboration", "Evals & RL"],
  hrefs=["/docs/use-cases/coding-agents", "/docs/use-cases/preview-environments", "/docs/use-cases/sandboxes", "/docs/use-cases/agentic-collaboration", "/docs/use-cases/evals-and-rl"],
  descriptions=["One VM per agent, leads and workers, results you read later.", "A cloud sandbox per branch with an HTTPS preview URL and auto-expiry.", "Isolated VMs for untrusted code or reproducible project setups.", "Connect agents and services across VMs and machines on a private Mesh network.", "High-concurrency benchmarks and RL rollouts with warm snapshots, live forks, checkpoints, and locked egress."]
) }}
