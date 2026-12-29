# vaultwarden-secrets

A [Hermes Agent](https://github.com/NousResearch/hermes-agent) plugin that loads environment variables, such as API
keys, from a self-hosted Vaultwarden vault when Hermes starts. Decryption happens on the Hermes machine. No `bw` CLI.

This version uses Hermes' older plugin interface, which Hermes 1.1 still loads. It was tested on Hermes 1.1.2.

## Set up

1. Install and enable it:

       hermes plugins install biondogs/vaultwarden-secrets
       hermes plugins enable vaultwarden-secrets

   That installs the `main` branch. For a branch that is not merged yet, such as `fix/robustness`, install its commit:

       hermes plugins install biondogs/vaultwarden-secrets --ref \
         "$(git ls-remote https://github.com/biondogs/vaultwarden-secrets fix/robustness | cut -f1)"

2. Add the account ("seat") to `~/.hermes/vaultwarden-agents.map`, one per line:

       HNIC | https://vault.example.com | hermes@example.com

3. Add its credentials to `~/.hermes/.env`. Get the account's API key from the web vault (Settings, Security, Keys), then
   let the script work out the rest. It needs [uv](https://docs.astral.sh/uv/) and asks for the API key and the master
   password, which is used only on this machine and is not sent or saved:

       cd ~/.hermes/plugins/vaultwarden-secrets
       uv run get_user_key.py HNIC https://vault.example.com >> ~/.hermes/.env

   It adds these three lines. If you run it again for the same seat, delete the old lines, because the first ones win:

       VW_HNIC_CLIENT_ID=user.xxxxxxxx
       VW_HNIC_CLIENT_SECRET=...
       VW_HNIC_USER_KEY=...

   The seat name must be spelled the same everywhere, including case. `USER_KEY` opens everything the account can read,
   so use a dedicated account that sees only what Hermes needs.

4. Turn it on in `~/.hermes/config.yaml`:

       secrets:
         vaultwarden:
           enabled: true
           seat: HNIC

## Which items become variables

Every item whose name is a valid variable name, such as `OPENAI_API_KEY`. The value is the password, else the first
custom field with a value, else the notes. Items in organizations the account belongs to are included. To use an item
with another name, map it:

    env:
      GITHUB_TOKEN: "GitHub bot/token"     # item/field; without a field, the password

## Settings

Under `secrets.vaultwarden`, or in the plugin's settings form, which wins.

| Setting | Default | |
|---|---|---|
| `seat_map` | `~/.hermes/vaultwarden-agents.map` | |
| `server` | from the seat map | Plain `http://` only for loopback, private and Tailscale addresses |
| `override_existing` | `true` | Vault values replace those from `.env` and the shell |
| `cache_ttl_seconds` | `300` | `0` keeps nothing on disk, and then there are no saved keys during an outage |
| `cache_max_stale_seconds` | `86400` | How old saved keys may be when the server cannot be reached |
| `timeout_seconds` | `30` | Total time for one fetch, retries included |

## What it does on your machine

- Talks only to your Vaultwarden server, ignoring proxy settings.
- Reads `VW_<SEAT>_*` straight from the profile's `.env`.
- Saves the loaded keys, decrypted, in `~/.hermes/.cache/vaultwarden-secrets/` (mode 0600), unless the cache is off.
  They are used after a network failure, never after a rejected login.
- If any item does not decrypt, it loads nothing and names the item.

## Upgrading

From 0.2.1: configuration, seats and `.env` names stay the same. `cache_ttl_seconds: 0` now really turns the cache off.

## Browser login

With `vault.vaultwarden.enabled: true` the plugin also offers the vault's logins to Hermes' `browser_vault` tool. Recent
Hermes versions, including 1.1, refuse that for a normally installed plugin. Your keys still load. The README on the
`feat/browser-login` branch explains how to run it on your own machine.

## License

[MIT](LICENSE)
