---
title: Access
description: "Terminal sessions, SSH, VS Code, file copy, ports, Git repositories, and graphical desktops."
weight: 30
sort_by: weight
---

You reach every environment the same way from a terminal, SSH, VS Code, or a browser. Cloud sandboxes connect over an encrypted tunnel from anywhere you are signed in; local VMs connect directly on your machine.

{{ card_grid(
  titles=["Terminal sessions", "SSH, VS Code & files", "Ports and preview URLs", "Git repositories", "Desktop"],
  hrefs=["/docs/access/sessions", "/docs/access/ssh-and-vscode", "/docs/access/ports", "/docs/access/git", "/docs/access/desktop"],
  descriptions=["Durable shells and background commands that outlive your terminal.", "OpenSSH, scp, rsync, cw cp, port forwarding, and VS Code Remote-SSH.", "Publish HTTPS preview URLs (cloud) or 127.0.0.1 and *.cw.localhost (local).", "Clone and push private repos through the GitHub App or SSH agent socket.", "On-demand XFCE desktop with Chromium via cw desktop or the dashboard."]
) }}
