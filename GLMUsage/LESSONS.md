# Lessons learned

Operational notes from debugging GLMUsage in the wild. Newest first.

## 2026-12-20 — "models stopped responding" after hand-editing credential stores

**Symptom.** Minutes after deleting the two dead `:api-key` entries from
`~/.zcode/v2/credentials.json` (plus the dead `apiKey` options from legacy
`config.json`), the CLI lost auth and forced a browser re-login.

**What actually happened.** ZCode tracks credential-file state
(`oauth:session_revision` appeared in credentials.json after re-login). An
external write the CLI didn't make — even a semantically harmless deletion
of provably-dead keys — reads as tampering and invalidates the session.
Re-login rewrites the file (config.json grew ~2 KB) and does **not** re-add
the deleted entries.

**Takeaways.**

- Never hand-edit `~/.zcode/v2/credentials.json` or `~/.zcode/cli/config.json`.
  The OAuth-first resolution (path 0) makes dead-key cleanup unnecessary:
  a dead fallback key can't bite through a working OAuth path.
- Pre-edit backups are one-way: restoring `credentials.json` after a
  re-login would clobber the fresh token. Leave both files to the CLI.
- The OAuth token still decrypts with the same Nov-24 keychain key after
  re-login — the keychain item survives re-login, only the token rotates.
  Verified: `--dump` returned live quota immediately after re-login.

## 2026-11-11 — "stopped working" after an API key change

**Symptom.** Menu bar showed `API said: 身份验证失败。` ("authentication
failed") on one Mac; the other Mac's item went stale/wedged.

**What actually happened.**

1. **Dead key in `config.json`, live key in `credentials.json`.** The
   fallback path (`provider.zai.options.apiKey`) is only read when
   `credentials.json` has no `:api-key` entry — which is exactly the setup
   on the laptop. After a key rotation, ZCode writes the new key to
   `credentials.json` (or OAuth) but the old plaintext key lingers in
   `config.json` forever. The app then faithfully reads a revoked key.
   The machine where it "worked" was one where the fallback never fires.
2. **Auth failures arrive as HTTP 200.** The api.z.ai quota endpoint wraps
   errors in a 200 envelope: `{"success": false, "msg": "身份验证失败。"}`.
   Never trust the HTTP status alone; check `success` (the app does).
3. **Multiple `:api-key` entries: first sorted wins.** After adding a key,
   `credentials.json` may hold two entries; `findApiKey` picks the first
   alphabetically. A stale-but-unrevoked key can shadow the active one.
4. **A menu bar app can wedge silently.** The healthy Mac's instance had
   been running since Sep 24 and stopped refreshing even though the same
   binary + key fetched fine in a fresh process. Kill + relaunch fixed it.
   Without `GLMUSAGE_DEBUG=1` set at launch there are no logs, so no
   post-mortem was possible.

**Remote-fix pattern (Tailscale SSH, no credential exposure):**

- Extract the working key locally, pipe it over SSH **stdin** — never in
  argv (visible in `ps`), never echoed.
- On the remote side use `jq --rawfile k <tmpfile>` so the key never
  appears in jq's argv either; tmpfile 600, deleted after.
- Back up the remote config before overwriting
  (`config.json.bak-glmfix`).
- Verify with the app's own binary: `.../GLMUsage --dump`, then
  `killall GLMUsage && open -a GLMUsage`.

**Takeaway.** `--dump` on every machine, compare which source each one
resolves. ~~Rotate keys in *all* stores, or delete the dead fallback key~~ —
superseded 2026-12-20: do not hand-edit the stores at all; OAuth-first
resolution makes dead fallback keys harmless.
