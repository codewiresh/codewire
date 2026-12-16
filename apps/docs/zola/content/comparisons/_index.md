---
title: Comparisons
description: "Architectural comparisons explaining how Codewire microVMs differ from shared-kernel containers for coding agents, sandboxes, and evaluations."
weight: 37
sort_by: weight
---

Architectural comparisons of how Codewire microVMs differ from shared-kernel containers across kernel isolation, nested Docker, `systemd`, live checkpoints, and credential controls.

{{ card_grid(
  titles=["MicroVMs vs containers"],
  hrefs=["/docs/comparisons/microvms-vs-containers"],
  descriptions=["Hardware-virtualized Cloud Hypervisor microVMs vs shared-kernel Linux containers: kernel boundary, Docker inside, systemd, live checkpoints, and egress/credential controls."]
) }}
