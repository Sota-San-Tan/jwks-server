"""JWKS server with AES-encrypted private keys, user registration,
authentication logging and a per-client rate limiter."""

import base64
import hashlib
import os
import sqlite3
import threading
import time
import uuid
from collections import deque

import jwt
from argon2 import PasswordHasher
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import Flask, jsonify, request

app = Flask(__name__)

DB_FILE = os.environ.get("JWKS_DB_FILE", "totally_not_my_privateKeys.db")

# --------------------------------------------------------------------------
# AES encryption of private keys
# --------------------------------------------------------------------------
NONCE_SIZE = 12  # bytes, standard for AES-GCM
PEM_PREFIX = b"-----BEGIN"


def _aes_key():
    """Derive a 256-bit AES key from the NOT_MY_KEY environment variable.

    The secret is only ever read from the environment: it is never written
    to disk, logged, or committed. SHA-256 lets the variable be any length.
    """
    secret = os.environ.get("NOT_MY_KEY")
    if not secret:
        raise RuntimeError("NOT_MY_KEY environment variable is not set")
    return hashlib.sha256(secret.encode("utf-8")).digest()


def encrypt_key(pem_bytes):
    """AES-256-GCM encrypt. Output layout: nonce (12 bytes) || ciphertext+tag.

    A fresh random nonce is used for every encryption. It is not secret, so
    it is stored in front of the ciphertext in the same `key` column.
    """
    nonce = os.urandom(NONCE_SIZE)
    return nonce + AESGCM(_aes_key()).encrypt(nonce, pem_bytes, None)


def decrypt_key(blob):
    blob = bytes(blob)
    nonce, ciphertext = blob[:NONCE_SIZE], blob[NONCE_SIZE:]
    return AESGCM(_aes_key()).decrypt(nonce, ciphertext, None)


def load_private_key(blob):
    return serialization.load_pem_private_key(decrypt_key(blob), password=None)


def _new_encrypted_key():
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return encrypt_key(pem)


# --------------------------------------------------------------------------
# Password hashing (Argon2id)
# --------------------------------------------------------------------------
password_hasher = PasswordHasher(
    time_cost=2,
    memory_cost=65536,  # KiB (64 MiB)
    parallelism=2,
    hash_len=32,
    salt_len=16,  # random salt generated per hash
)


# --------------------------------------------------------------------------
# Database
# --------------------------------------------------------------------------
def get_conn():
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db():
    conn = get_conn()
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS keys(
            kid INTEGER PRIMARY KEY AUTOINCREMENT,
            key BLOB NOT NULL,
            exp INTEGER NOT NULL
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            email TEXT UNIQUE,
            date_registered TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_login TIMESTAMP
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS auth_logs(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            request_ip TEXT NOT NULL,
            request_timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            user_id INTEGER,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    """)
    conn.commit()

    # Upgrade any plaintext PEM keys left by the previous version of the app.
    cursor.execute("SELECT kid, key FROM keys")
    for row in cursor.fetchall():
        if bytes(row["key"]).startswith(PEM_PREFIX):
            cursor.execute(
                "UPDATE keys SET key = ? WHERE kid = ?",
                (encrypt_key(bytes(row["key"])), row["kid"]),
            )
    conn.commit()

    cursor.execute("SELECT COUNT(*) FROM keys")
    if cursor.fetchone()[0] == 0:
        now = int(time.time())
        cursor.execute(
            "INSERT INTO keys (key, exp) VALUES (?, ?)",
            (_new_encrypted_key(), now - 3600),  # expired
        )
        cursor.execute(
            "INSERT INTO keys (key, exp) VALUES (?, ?)",
            (_new_encrypted_key(), now + 3600),  # valid
        )
        conn.commit()
    conn.close()


init_db()


# --------------------------------------------------------------------------
# Rate limiter (sliding time window, per client IP)
# --------------------------------------------------------------------------
class RateLimiter:
    def __init__(self, limit=10, window=1.0, clock=time.monotonic):
        self.limit = limit
        self.window = window
        self.clock = clock
        self._hits = {}
        self._lock = threading.Lock()

    def allow(self, client):
        now = self.clock()
        with self._lock:
            hits = self._hits.setdefault(client, deque())
            while hits and now - hits[0] >= self.window:
                hits.popleft()
            if len(hits) >= self.limit:
                return False
            hits.append(now)
            # Drop idle clients so the dict cannot grow without bound.
            if len(self._hits) > 10000:
                for key in [k for k, v in self._hits.items()
                            if not v or now - v[-1] >= self.window]:
                    del self._hits[key]
            return True

    def reset(self):
        with self._lock:
            self._hits.clear()


auth_limiter = RateLimiter(limit=10, window=1.0)


# --------------------------------------------------------------------------
# JWKS helpers
# --------------------------------------------------------------------------
def int_to_base64(value):
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("utf-8")


def public_jwk(kid, private_key):
    public_numbers = private_key.public_key().public_numbers()
    return {
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": str(kid),
        "n": int_to_base64(public_numbers.n),
        "e": int_to_base64(public_numbers.e),
    }


# --------------------------------------------------------------------------
# Routes
# --------------------------------------------------------------------------
@app.route("/.well-known/jwks.json", methods=["GET"])
def jwks():
    now = int(time.time())
    conn = get_conn()
    rows = conn.execute(
        "SELECT kid, key, exp FROM keys WHERE exp > ?", (now,)
    ).fetchall()
    conn.close()

    public_keys = [public_jwk(r["kid"], load_private_key(r["key"])) for r in rows]
    return jsonify({"keys": public_keys}), 200


@app.route("/register", methods=["POST"])
def register():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Request body must be a JSON object"}), 400

    username = data.get("username")
    email = data.get("email")
    if not isinstance(username, str) or not username.strip():
        return jsonify({"error": "username is required"}), 400
    if email is not None and not isinstance(email, str):
        return jsonify({"error": "email must be a string"}), 400
    username = username.strip()
    email = email.strip() if email else None
    email = email or None

    password = str(uuid.uuid4())
    password_hash = password_hasher.hash(password)

    conn = get_conn()
    try:
        conn.execute(
            "INSERT INTO users (username, password_hash, email) VALUES (?, ?, ?)",
            (username, password_hash, email),
        )
        conn.commit()
    except sqlite3.IntegrityError:
        return jsonify({"error": "username or email already registered"}), 409
    finally:
        conn.close()

    return jsonify({"password": password}), 201


@app.route("/auth", methods=["POST"])
def auth():
    client_ip = request.remote_addr or "unknown"
    if not auth_limiter.allow(client_ip):
        response = jsonify({"error": "Too Many Requests"})
        response.status_code = 429
        response.headers["Retry-After"] = "1"
        return response

    # Authentication itself is mocked; the body is only used to find the user.
    body = request.get_json(silent=True)
    username = body.get("username") if isinstance(body, dict) else None

    use_expired = "expired" in request.args
    now = int(time.time())

    conn = get_conn()
    if use_expired:
        row = conn.execute(
            "SELECT kid, key, exp FROM keys WHERE exp <= ? LIMIT 1", (now,)
        ).fetchone()
    else:
        row = conn.execute(
            "SELECT kid, key, exp FROM keys WHERE exp > ? LIMIT 1", (now,)
        ).fetchone()

    if row is None:
        conn.close()
        return jsonify({"error": "No matching key available"}), 500

    priv_key = load_private_key(row["key"])
    kid = row["kid"]
    payload = {"sub": "test-user", "iat": now, "exp": now + 3600}
    token = jwt.encode(
        payload, priv_key, algorithm="RS256", headers={"kid": str(kid)}
    )

    # Only successful requests are logged.
    user_id = None
    if isinstance(username, str):
        user = conn.execute(
            "SELECT id FROM users WHERE username = ?", (username,)
        ).fetchone()
        user_id = user["id"] if user else None
    conn.execute(
        "INSERT INTO auth_logs (request_ip, user_id) VALUES (?, ?)",
        (client_ip, user_id),
    )
    conn.commit()
    conn.close()

    return jsonify({"token": token}), 200


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)
