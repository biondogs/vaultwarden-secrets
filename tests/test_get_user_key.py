import json
import sys

import bwcrypto
import pytest
from conftest import PLUGIN_DIR
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

sys.path.insert(0, str(PLUGIN_DIR))
import get_user_key  # noqa: E402

EMAIL, PASSWORD = "Seat@Example.com", "correct horse"
KDFS = {
    "pbkdf2": ({"kdf": 0, "kdfIterations": 5000}, lambda: bwcrypto.master_key(PASSWORD, "seat@example.com", 5000)),
    # The salt is sha256("seat@example.com"), written out so the test does not repeat the code it checks.
    "argon2id": ({"kdf": 1, "kdfIterations": 2, "kdfMemory": 16, "kdfParallelism": 1}, lambda: Argon2id(
        salt=bytes.fromhex("42476b87133877684193807cb9600e624c0d53116bfb8d8808503bcc4b023175"), length=32, iterations=2, lanes=1, memory_cost=16384).derive(PASSWORD.encode())),
}


@pytest.fixture(params=KDFS)
def account(request, world):
    kdf, master = KDFS[request.param]
    world.profile.update(email=EMAIL, key=bwcrypto.enc2(world.user_key, bwcrypto.stretch(master())))
    sent = []

    def transport(method, url, headers, body, timeout):
        sent.append(body or b"")
        if url.endswith("/identity/accounts/prelogin"):
            return 200, json.dumps(kdf)
        return world.transport(method, url, headers, body, timeout)

    seat = get_user_key.vwcore.Seat("S", "http://127.0.0.1", "user.synthetic", "synthetic-secret", b"")
    return seat, transport, sent


def test_user_key_is_recovered_and_the_master_password_is_never_sent(world, account):
    seat, transport, sent = account
    assert get_user_key.user_key(seat, PASSWORD, transport) == world.user_key
    assert len(sent) == 3 and not any(PASSWORD.encode() in body for body in sent)


def test_wrong_master_password_is_reported(account):
    seat, transport, _ = account
    with pytest.raises(get_user_key.VaultError, match="master password"):
        get_user_key.user_key(seat, "wrong", transport)
