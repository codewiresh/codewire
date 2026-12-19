---
title: Desktop
description: Start a graphical XFCE desktop with Chromium inside any environment via cw desktop or the dashboard Desktop panel.
updated: 2026-12-19
weight: 6
---

Every environment on the current workspace image includes an on-demand 1080p (`1920×1080`) graphical desktop (XFCE + terminal + file manager + Chromium) for GUI tests, headed browsers, or watching an agent work. Nothing runs until you start it.

```sh
cw desktop [ENV]             # start desktop, SSH-forward to 127.0.0.1, open VNC viewer
cw desktop [ENV] --no-open   # print vnc://127.0.0.1:PORT and password only
cw desktop [ENV] --status    # check if running
cw desktop [ENV] --stop      # stop desktop and its apps
```

Press **Ctrl-C** to close the local forward; the desktop stays running inside the environment until you run `--stop` or stop the environment.

- **macOS:** opens directly in built-in Screen Sharing.
- **Linux / other:** opens your VNC viewer and prompts for the fresh session password printed to your terminal.

## In the dashboard (cloud sandboxes)

Open the Sandbox page, switch **Terminal | Desktop** to **Desktop**, and click **Start desktop**:

- **Display & Fullscreen:** starts at `1920×1080` scaled to fit; click **Fit window** to dynamically resize the X display to your browser viewport, or **Fullscreen** to expand the desktop.
- **Keyboard:** click into the desktop to focus; click **Release keyboard** to return Tab/focus to the browser page.
- **Clipboard:** manual only via **Paste to desktop** and **Copy from desktop** (no automatic sync).
- **Viewers:** up to 4 concurrent dashboard viewers (`cw desktop` viewers don't count toward the limit).

## Driving the desktop from agents

While the desktop runs, every new `cw run`, `cw exec`, or `cw shell` automatically gets `DISPLAY=:1`:

```sh
cw run --in my-app -- sh -c 'xdotool search --sync --class xfce4-terminal windowactivate --sync type "hello"'
cw exec --in my-app -- scrot /tmp/screen.png
```

{% details(title="Chromium, custom VNC clients, and security notes") %}
- **Chromium:** Debian's open-source `chromium` is installed with its sandbox enabled (never `--no-sandbox`) and `/dev/shm` disabled (`--disable-dev-shm-usage`). Remote debugging is off by default and restricted to `127.0.0.1:9222` when requested. Saved passwords in Chromium are stored unencrypted (no desktop keyring).
- **Custom VNC forward:** run `cw desktop ENV --no-open`, then `ssh -L 5901:127.0.0.1:5901 cw-cloud-ID` (or `cw-local-ID`) and connect to `127.0.0.1:5901`. Ports `5901` and `9222` are reserved and cannot be published as preview URLs.
- **Security boundary:** every process in the environment runs as the same user and can read or draw on the desktop (and drive a debugging-enabled browser). Anyone with terminal access to the environment (including org owners/admins) can view or control the shared desktop. Do not type secrets into it that you wouldn't put in the environment's terminal.
{% end %}
