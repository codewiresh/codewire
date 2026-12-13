# Anchor Browser in a locked sandbox

Runs an [Anchor Browser](https://docs.anchorbrowser.io/integrations/sandboxes)
web task from a Codewire cloud sandbox while keeping `ANCHORBROWSER_API_KEY`
outside the VM as a host-bound secret and locking outbound traffic to Anchor's
two hosts (`api.anchorbrowser.io` and `connect.anchorbrowser.io`):

1. Stores `ANCHORBROWSER_API_KEY` (or `ANCHOR_API_KEY`) in a Codewire secret
   project (`anchor` by default), bound to `api.anchorbrowser.io` in the
   `anchor-api-key` header with `--scheme none`. Code inside the sandbox sees
   only a `cwp1_` placeholder.
2. Creates an organization network policy (`anchor-only` by default) allowing
   only `api.anchorbrowser.io` and `connect.anchorbrowser.io` on TCP `443`.
3. Starts a sandbox (either directly locked from `CODEWIRE_ANCHOR_SNAPSHOT`, or
   from `workspace`, installing `anchorbrowser` and then locking the sandbox to
   `anchor-only`).
4. Runs `perform_web_task` / `Tools.performWebTask` against
   `https://books.toscrape.com`, ends the Anchor Browser session in `finally`,
   confirms direct requests to `https://example.org` are blocked, and deletes
   the sandbox in `finally`.

```sh
export CODEWIRE_API_KEY=cw_...
export CODEWIRE_ORGANIZATION_ID=...
export ANCHORBROWSER_API_KEY=...   # needed on the first run to store the secret
```

For a server other than `https://codewire.sh`, set `CODEWIRE_API_URL`.

| Language | Run it |
| --- | --- |
| Python | `python python/anchor_browser.py`, with `codewire` installed |
| TypeScript | `cd typescript && npm ci --install-links && npm start`, after `npm run build` in `libs/sdk-ts` |
