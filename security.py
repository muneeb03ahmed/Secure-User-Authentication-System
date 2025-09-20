import base64, os, pyotp
from argon2 import PasswordHasher
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import current_app

# Argon2id for strong password hashing
ph = PasswordHasher(time_cost=2, memory_cost=102400, parallelism=8)

def hash_password(password: str) -> str:
    return ph.hash(password)

def verify_password(hash_: str, password: str) -> bool:
    try:
        ph.verify(hash_, password)
        return True
    except Exception:
        return False

def get_aes_key():
    b64 = current_app.config.get("AES_MASTER_KEY_BASE64")
    return base64.b64decode(b64)

def aes_encrypt(plaintext: bytes) -> tuple[bytes, bytes]:
    key = get_aes_key()
    nonce = os.urandom(12)  # 96-bit nonce for AESGCM
    ct = AESGCM(key).encrypt(nonce, plaintext, None)
    return ct, nonce

def aes_decrypt(ciphertext: bytes, nonce: bytes) -> bytes:
    key = get_aes_key()
    return AESGCM(key).decrypt(nonce, ciphertext, None)

def new_totp_secret() -> str:
    return pyotp.random_base32()

def totp_verify(secret: str, code: str) -> bool:
    return pyotp.TOTP(secret).verify(code, valid_window=1)
