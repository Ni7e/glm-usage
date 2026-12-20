# GLMUsage — GLM Coding Plan quota in the macOS menu bar

Native AppKit status item (no dependencies). Shows the GLM Coding Plan
5-hour rolling window and weekly window, draining from 100% remaining to 0%.

```
2.0h 100% · 5d 69%         <- default: time left until reset; weekly rounds to whole days
5h 100% · W 69%            <- when time info is turned off
35m 96% · 5.8h 69%         <- under an hour → minutes; weekly under a day → hours
```

- **Click** the item: opens the menu (per-window details, web-search quota,
  refresh, settings, launch-at-login, quit). The display flip
  (remaining ↔ used) lives in the menu, also ⌘F.
- Colors follow % remaining: green → orange at warn threshold (default ≤67)
  → red at critical threshold (default ≤34). Configurable, live.
- Optional donut mode: ring fill = remaining fraction.

## Build & run

```
./build.sh
open dist/GLMUsage.app
```

Requires macOS 13+ (built/tested on macOS 26, Apple Silicon).

## Install

Copy `dist/GLMUsage.app` to `/Applications` (or `~/Applications`), launch it
once, and enable "Launch at login" in the right-click menu or settings.

## Where the quota comes from

`GET https://api.z.ai/api/monitor/usage/quota/limit` with the coding-plan
API key as Bearer token. Both response schemas are handled: legacy
`TOKENS_LIMIT` (`percentage` = % used) and current `CREDIT_LIMIT`
(`usage`/`currentValue`, percentage computed if absent). Windows are matched
by unit/number (3×5h rolling, 6×1 week), not by `type`. `nextResetTime` is
epoch milliseconds.

## Where the credential comes from

Read fresh from disk on **every** refresh, in memory only — re-login safe,
never stored, logged, or written by this app. Resolution order:

1. The OAuth access token ZCode itself authenticates with:
   `~/.zcode/v2/credentials.json` → `oauth:zai:access_token`, value
   `enc:v2:os:<key-id>:<iv>.<tag>.<ct>` (base64url parts). The AES-256-GCM
   key is the base64url text of the login-Keychain generic password with
   service **"ZCode Credential Encryption"**. Survives re-login and token
   refresh: the CLI rewrites the token, the keychain key stays.
2. `~/.zcode/v2/credentials.json`, entry key ending `:api-key`
   (`enc:v1:` AES-256-GCM, SHA-256 of
   `zcode-credential-fallback:<platform>:<home>:<user>` — override with
   `ZCODE_CREDENTIAL_SECRET`).
3. `~/.zcode/cli/config.json` → `provider["builtin:zai-coding-plan"].options.apiKey`
   or `provider.zai.options.apiKey`.

If the OAuth token exists but can't be resolved (Keychain denied or the
keychain item replaced), the app reports that instead of silently falling
back to stale static keys. First launch may show one Keychain prompt —
approve it so the app can read the token. Never hand-edit these stores:
ZCode treats external writes as tampering and forces a re-login (see
LESSONS.md 2026-12-20). If nothing resolves: `zcode login` to refresh the
OAuth token, or paste a key from https://z.ai/manage-apikey/apikey-list
into ZCode's config.

## Verification tools

```
dist/GLMUsage.app/Contents/MacOS/GLMUsage --dump       # live fetch, prints usage JSON only
dist/GLMUsage.app/Contents/MacOS/GLMUsage --fixture f.json   # parse a captured response
GLMUSAGE_DEBUG=1 .../GLMUsage                          # logs bar text + colors, never the key
```

## Uninstall

Quit from the right-click menu, remove the app, and remove the login item
(System Settings → General → Login Items).

## Files

- `Sources/main.swift` — the entire app.
- `Resources/Info.plist` — bundle metadata (LSUIElement: no Dock icon).
- `build.sh` — swiftc + ad-hoc codesign.
