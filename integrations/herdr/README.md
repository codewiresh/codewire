# Codewire for herdr

A [herdr](https://herdr.dev) plugin that connects your Codewire local VMs,
cloud sandboxes, and trusted hosts to herdr tabs with live OSC 7501 status,
OSC 7577 restart-resume, fuzzy session picking, and active-pane agent controls.

```sh
cw setup herdr
```

Or install directly with herdr:

```sh
herdr plugin install codewiresh/codewire/integrations/herdr
```

Actions, sidebar metadata tokens, keybindings, and troubleshooting:
<https://codewire.sh/docs/integrations/herdr>.

## Development

```sh
cw setup herdr --link "$PWD"     # link this checkout
tests/test-plugin.sh             # against stub cw and herdr (CI runs it)
```
