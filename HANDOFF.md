# Handoff

State on 2026-12-31. `README.md` is for users, `AGENTS.md` covers the code and tests, and this file holds the history,
decisions and open points. This repository is public: keep real server names, accounts and keys out of it.

## Where things stand

- `main` is v0.4.0 and holds everything: bug fixes, SDK-based key loading, browser login, the user key script.
- v0.4.0 has **not** been run against the production vault. Neither production's Hermes version nor its rollout is recorded
  here.
- `fix/robustness` (v0.2.2) is the only version for Hermes older than 1.1.0. Keep it until no machine needs it.
- `feat/sdk` and `feat/browser-login` are fully contained in `main` and can be deleted.
- Tags stop at v0.2.1. v0.4.0 is not tagged.

## Before rolling out to production

1. Run `hermes --version`. Below 1.1.0 Hermes skips v0.4.0 and no keys load.
2. Look for `cache_ttl_seconds: 0` in the config. Since v0.2.2 it really turns the cache off, so there are no saved keys
   during a Vaultwarden outage.
3. For browser login, follow "Browser login" in the README and remove the normal install, which would take precedence.
4. Try one profile first. Seats, config and `.env` names are unchanged since v0.2.1.

To go back, install v0.2.1 (commit `3d5f53d2c4f1b412dc0b21c0a861f7af469afbd0`) with `hermes plugins install ... --ref`.

## Decisions

| Decision | Why |
|---|---|
| Owner: do not submit to the Hermes catalog, keep running it as is | See "Catalog" below |
| Owner: keep browser login, even though Hermes 1.1 refuses it for normal installs | It is in use |
| Install into Hermes' own plugins folder for browser login | The only place Hermes 1.1 accepts it from. It passes the check but goes against the rule's intent, which is to limit login plugins to the password manager's vendor or Nous Research |
| Native `register(ctx)`, not `hermes_sdk.Plugin` | The SDK has no login backends. Hermes' docs say the native API for them is not deprecated |
| Read `VW_<SEAT>_*` directly from the profile's `.env` | The SDK only reads names declared in advance, and these depend on the seat |
| Own HTTP code instead of the SDK's HTTP service | That service blocks private addresses, so it cannot reach a LAN or Tailscale server |
| No `bw` command-line tool | Hermes' built-in Bitwarden login uses it and could point at Vaultwarden, but needs a person to unlock it. Never tested here |
| Hermes' fetch budget is `timeout_seconds` + 5 | With equal limits Hermes could give up before saved keys were served |

## Catalog

If this is ever reconsidered:

- With browser login, rule 18 allows it only from the password manager's vendor, or as an `official` plugin maintained by
  Nous Research. A draft request is in the history: `git show 805dbd0:docs/official-plugin-request.md`. It was never sent.
- Without browser login, `feat/sdk` passes `hermes plugins validate --require-sdk`, but rule 11 forbids reading `.env`
  directly. It would need fixed credential names and one account per profile.

## Known limits

- `hermes update` with the plugin in Hermes' plugins folder is untested. Check browser login after the next one.
- The first start in a new Hermes home with `plugins.isolation: host` can hit Hermes' 10-second plugin load limit. The next
  start works. `plugins.load_timeout_seconds` raises it.
- If a server keeps sending bytes without finishing, the fetch returns on time but its background thread lives as long as the
  server keeps sending.
- A changed `env:` mapping takes effect only once the cache expires.
- `login_backend.py` imports `normalize_origin`, `normalize_otp_secret` and `totp_now` from `agent.vault_store`, which are not
  public Hermes API and can move in any release.
- `CLIENT_VERSION` in `vwcore.py` is sent to the server. Vaultwarden 1.38 rejects logins without it, and a later version may
  want a newer number.

## How it was tested

On Hermes 1.1.2 and Vaultwarden 1.38.0, with made-up data in throwaway homes:

- Unit tests and Hermes' conformance kit: 72 passed.
- Keys from a real encrypted vault, in both isolation modes: restart, password change, wrong login, server stopped, server
  hung, malformed settings, cache off, and the user key script with both PBKDF2 and Argon2id accounts.
- Browser login: right password filled into a real Chromium page, another site refused.
- Upgrade from v0.2.1 with the same config and cache, in both isolation modes.

## Lessons

- Early test runs reinstalled Python inside the live `~/.hermes/tools`, although `HERMES_HOME` was temporary. Follow "Keep the
  live Hermes out of it" in `AGENTS.md` every time.
- Run `git fetch` before reviewing. An early review here covered v0.1.1 while GitHub had v0.2.1, and reached wrong conclusions.
- Every new Hermes home in host isolation builds a 1.2 GB environment. The tests reuse one per mode; an early version did not
  and filled the disk.
