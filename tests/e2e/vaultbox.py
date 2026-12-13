#!/usr/bin/env python3
"""보관함 암호문 시험 도구 (Agent internal/vault·브라우저 web/apps.js와 같은 형식, 세 번째 구현).

  vaultbox.py keygen                         → "개인키hex 공개키b64url"
  vaultbox.py seal <공개키> <aad> <값>        → 암호문 b64url
  vaultbox.py open <개인키hex> <aad> <암호문>  → 값
aad의 \\n은 줄바꿈으로 바꾼다.
"""
import base64, os, sys
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

b64e = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
b64d = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
raw = lambda pub: pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def key(shared, salt):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=b"douve-vault:v1").derive(shared)


def seal(pub_b64, aad, value):
    rpub = b64d(pub_b64)
    eph = X25519PrivateKey.generate()
    epk = raw(eph.public_key())
    k = key(eph.exchange(X25519PublicKey.from_public_bytes(rpub)), epk + rpub)
    nonce = os.urandom(12)
    return b64e(b"\x01" + epk + nonce + AESGCM(k).encrypt(nonce, value, aad))


def open_(priv_hex, aad, box_b64):
    box = b64d(box_b64)
    assert box[0] == 1
    priv = X25519PrivateKey.from_private_bytes(bytes.fromhex(priv_hex))
    epk, nonce = box[1:33], box[33:45]
    k = key(priv.exchange(X25519PublicKey.from_public_bytes(epk)), epk + raw(priv.public_key()))
    return AESGCM(k).decrypt(nonce, box[45:], aad)


if __name__ == "__main__":
    op = sys.argv[1]
    if op == "keygen":
        p = X25519PrivateKey.generate()
        print(p.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                              serialization.NoEncryption()).hex(), b64e(raw(p.public_key())))
    elif op == "seal":
        print(seal(sys.argv[2], sys.argv[3].replace("\\n", "\n").encode(), sys.argv[4].encode()))
    elif op == "open":
        sys.stdout.write(open_(sys.argv[2], sys.argv[3].replace("\\n", "\n").encode(), sys.argv[4]).decode())
