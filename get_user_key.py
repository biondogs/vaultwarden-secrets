# /// script
# requires-python = ">=3.11"
# dependencies = ["cryptography>=44,<51"]
# ///
"""Print the .env lines vaultwarden-secrets needs for one seat.

    uv run get_user_key.py HNIC https://vault.example.com >> ~/.hermes/.env

Asks for the account's API key and master password. The master password is used only on this machine, to decrypt the
account's user key. It is never sent, saved or printed.
"""
from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import json
import sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

import vwcore
from vwcore import VaultError

PBKDF2, ARGON2ID = 0, 1


def master_key(password: str, email: str, kdf: dict) -> bytes:
    salt = email.strip().lower().encode()
    if kdf["kdf"] == PBKDF2:
        return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, kdf["kdfIterations"], 32)
    if kdf["kdf"] == ARGON2ID:
        return Argon2id(salt=hashlib.sha256(salt).digest(), length=32, iterations=kdf["kdfIterations"],
                        lanes=kdf["kdfParallelism"], memory_cost=kdf["kdfMemory"] * 1024).derive(password.encode())
    raise VaultError(f"the account uses an unknown key derivation ({kdf['kdf']})")


def user_key(seat: vwcore.Seat, password: str, transport: vwcore.Transport = vwcore.urllib_transport) -> bytes:
    profile = vwcore.fetch_sync(seat, transport)["profile"]
    code, body = transport("POST", seat.server + "/identity/accounts/prelogin",
                           {"Content-Type": "application/json", "Bitwarden-Client-Version": vwcore.CLIENT_VERSION},
                           json.dumps({"email": profile["email"]}).encode(), seat.timeout)
    if code != 200:
        raise VaultError(f"prelogin http {code}")
    master = master_key(password, profile["email"], json.loads(body))
    stretched = b"".join(HKDFExpand(hashes.SHA256(), 32, info).derive(master) for info in (b"enc", b"mac"))
    try:
        key = vwcore.dec2_bytes(profile["key"], stretched)
    except ValueError as exc:
        raise VaultError(f"the user key does not decrypt ({exc}); is the master password right?") from None
    if len(key) != 64:
        raise VaultError("the account's user key is not 64 bytes; vaultwarden-secrets cannot use this account")
    return key


def ask(prompt: str) -> str:
    print(prompt, end="", file=sys.stderr, flush=True)
    return input().strip()


def main() -> int:
    parser = argparse.ArgumentParser(description="Print the .env lines vaultwarden-secrets needs for one seat.")
    parser.add_argument("seat", help="seat name, spelled as in the seat map")
    parser.add_argument("server", help="Vaultwarden address")
    args = parser.parse_args()
    try:
        server = vwcore.validate_server_url(args.server).rstrip("/")
        client_id = ask("API key client_id: ")
        client_secret = getpass.getpass("API key client_secret: ").strip()
        password = getpass.getpass("Master password: ")
        key = user_key(vwcore.Seat(args.seat, server, client_id, client_secret, b""), password)
    except (ValueError, VaultError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    values = (client_id, client_secret, base64.b64encode(key).decode())
    # The empty first line keeps ">>" safe when the file does not end with a newline.
    print("", *(f"{name}={value}" for name, value in zip(vwcore.seat_env_names(args.seat), values)), sep="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
