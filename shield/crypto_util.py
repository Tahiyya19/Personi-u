import base64
import hashlib
import json
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def canon(obj):
    """Canonical JSON bytes (sorted keys, no spaces) so signatures are reproducible."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def new_key():
    return Ed25519PrivateKey.generate()


def priv_to_pem(k):
    return k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                           serialization.NoEncryption())


def pub_to_pem(k):
    pub = k.public_key() if hasattr(k, "public_key") else k
    return pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def load_priv(pem):
    return serialization.load_pem_private_key(pem, password=None)


def load_pub(pem):
    return serialization.load_pem_public_key(pem)


def sign(priv, data):
    return base64.b64encode(priv.sign(data)).decode()


def verify(pub, sig_b64, data):
    try:
        pub.verify(base64.b64decode(sig_b64), data)
        return True
    except Exception:
        return False


def fingerprint(pub_pem):
    return sha256_bytes(pub_pem)[:16]
