"""Minimal Bitwarden/Vaultwarden client crypto (PBKDF2 accounts). Never prints secrets."""
import base64, hashlib, hmac, os
from cryptography.hazmat.primitives import hashes, padding as sympad, serialization
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.asymmetric import padding as asympad
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

def master_key(password: str, email: str, iters: int) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), email.strip().lower().encode(), iters, 32)

def stretch(mk: bytes) -> bytes:
    enc = HKDFExpand(hashes.SHA256(), 32, b"enc").derive(mk)
    mac = HKDFExpand(hashes.SHA256(), 32, b"mac").derive(mk)
    return enc + mac

def dec2(s: str, key: bytes) -> bytes:
    t, rest = s.split(".", 1)
    assert t == "2", f"enc type {t}"
    iv, ct, mac = (base64.b64decode(x) for x in rest.split("|"))
    exp = hmac.new(key[32:], iv + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(exp, mac):
        raise ValueError("bad mac")
    d = Cipher(algorithms.AES(key[:32]), modes.CBC(iv)).decryptor()
    p = d.update(ct) + d.finalize()
    u = sympad.PKCS7(128).unpadder()
    return u.update(p) + u.finalize()

def enc2(data: bytes, key: bytes) -> str:
    iv = os.urandom(16)
    pd = sympad.PKCS7(128).padder(); p = pd.update(data) + pd.finalize()
    e = Cipher(algorithms.AES(key[:32]), modes.CBC(iv)).encryptor()
    ct = e.update(p) + e.finalize()
    mac = hmac.new(key[32:], iv + ct, hashlib.sha256).digest()
    return "2." + "|".join(base64.b64encode(x).decode() for x in (iv, ct, mac))

def rsa_priv(der: bytes):
    return serialization.load_der_private_key(der, password=None)

def dec4(s: str, priv) -> bytes:
    t, b = s.split(".", 1)
    assert t in ("4", "6"), f"rsa enc type {t}"
    return priv.decrypt(base64.b64decode(b.split("|")[0]),
                        asympad.OAEP(mgf=asympad.MGF1(hashes.SHA1()), algorithm=hashes.SHA1(), label=None))

def enc4(data: bytes, pub_b64: str) -> str:
    pub = serialization.load_der_public_key(base64.b64decode(pub_b64))
    return "4." + base64.b64encode(pub.encrypt(data, asympad.OAEP(mgf=asympad.MGF1(hashes.SHA1()), algorithm=hashes.SHA1(), label=None))).decode()

def user_keys(db, email: str, password: str):
    row = db.execute("select akey, private_key, client_kdf_iter from users where email=?", (email,)).fetchone()
    sk = stretch(master_key(password, email, row[2]))
    uk = dec2(row[0], sk)
    priv = rsa_priv(dec2(row[1], uk))
    return uk, priv

def org_key(db, email: str, password: str, org_uuid: str) -> bytes:
    uk, priv = user_keys(db, email, password)
    akey = db.execute("select uo.akey from users_organizations uo join users u on u.uuid=uo.user_uuid where u.email=? and uo.org_uuid=?",
                      (email, org_uuid)).fetchone()[0]
    return dec4(akey, priv)
