# Draft: ask Nous Research to adopt the Vaultwarden login backend

Not sent. For an issue at https://github.com/NousResearch/hermes-agent/issues.

**Title:** Official plugin: self-hosted Vaultwarden logins for browser_vault

Catalog rule 18 accepts a `browser_vault` login backend only from the password manager's vendor, or at tier `official` when
Nous maintains it. Vaultwarden is a community server, so there may be no vendor to publish one. Would you take this into
`hermes-official-plugins`, or tell me what you would need first?

What exists: https://github.com/biondogs/vaultwarden-secrets, branch `feat/browser-login`, MIT.

- `login_backend.py`: a `LoginBackend` that lists metadata and resolves one password or one-time code per fill, on an
  exact origin match. It keeps the encrypted vault in memory for 60 seconds and writes nothing to disk.
- `vwcore.py`: API-key login, sync and decryption in process with `cryptography`. No `bw` CLI, no unlock prompt.
- `tests/e2e/run_login_e2e.py`: fills a real Chromium page from a real Vaultwarden container.

How it differs from the built-in Bitwarden backend: no CLI, no master-password prompt, so it works unattended.

To settle first:

1. It reads `VW_<SEAT>_*` from the profile's `.env`, because the names depend on the seat. Rule 11 wants declared names read
   through Hermes. Fixed names, one account per profile, would fix that.
2. It imports `normalize_origin`, `normalize_otp_secret` and `totp_now` from `agent.vault_store`, which are not on the public
   plugin API.
3. `VW_<SEAT>_USER_KEY` opens everything the account can read. The README asks for a dedicated account.
