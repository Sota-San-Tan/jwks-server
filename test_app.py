import time
import sqlite3
import jwt
from cryptography.hazmat.primitives import serialization
import uuid
import pytest
import app as app_module
from app import app, DB_FILE, RateLimiter, decrypt_key, encrypt_key


def test_jwks_only_has_unexpired_keys():
    client = app.test_client()

    response = client.get("/.well-known/jwks.json")

    assert response.status_code == 200

    data = response.get_json()
    assert "keys" in data
    assert len(data["keys"]) >= 1

    now = int(time.time())
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute("SELECT kid FROM keys WHERE exp <= ?", (now,))
    expired_rows = cursor.fetchall()
    conn.close()

    expired_kids = {str(row["kid"]) for row in expired_rows}
    for k in data["keys"]:
        assert k["kid"] not in expired_kids


def test_auth_returns_token():
    client = app.test_client()

    response = client.post("/auth")

    assert response.status_code == 200

    data = response.get_json()
    assert "token" in data

    header = jwt.get_unverified_header(data["token"])
    assert "kid" in header


def test_auth_with_json_payload():
    client = app.test_client()
    response = client.post(
        "/auth", json={"username": "userABC", "password": "password123"}
    )
    assert response.status_code == 200
    data = response.get_json()
    assert "token" in data


def test_auth_uses_unexpired_key():
    client = app.test_client()

    response = client.post("/auth")
    token = response.get_json()["token"]
    header = jwt.get_unverified_header(token)

    now = int(time.time())
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute(
        "SELECT kid FROM keys WHERE kid = ? AND exp > ?",
        (int(header["kid"]), now),
    )
    row = cursor.fetchone()
    conn.close()

    assert row is not None


def test_expired_parameter_uses_expired_key():
    client = app.test_client()

    response = client.post("/auth?expired=true")

    assert response.status_code == 200

    token = response.get_json()["token"]
    header = jwt.get_unverified_header(token)

    now = int(time.time())
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute(
        "SELECT kid FROM keys WHERE kid = ? AND exp <= ?",
        (int(header["kid"]), now),
    )
    row = cursor.fetchone()
    conn.close()

    assert row is not None


def test_jwt_can_be_decoded_with_matching_key():
    client = app.test_client()

    response = client.post("/auth")
    token = response.get_json()["token"]
    header = jwt.get_unverified_header(token)

    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute("SELECT key FROM keys WHERE kid = ?", (int(header["kid"]),))
    row = cursor.fetchone()
    conn.close()

    priv_key = serialization.load_pem_private_key(
        decrypt_key(row["key"]), password=None
    )

    payload = jwt.decode(
        token, priv_key.public_key(), algorithms=["RS256"]
    )

    assert payload["sub"] == "test-user"


def test_unknown_route_returns_404():
    client = app.test_client()

    response = client.get("/does-not-exist")

    assert response.status_code == 404


# ---------------------------------------------------------------------------
# AES encryption
# ---------------------------------------------------------------------------
def test_private_keys_are_encrypted_in_db():
    conn = sqlite3.connect(DB_FILE)
    blobs = [bytes(r[0]) for r in conn.execute("SELECT key FROM keys")]
    conn.close()

    assert blobs
    for blob in blobs:
        assert b"BEGIN" not in blob
        with pytest.raises(ValueError):
            serialization.load_pem_private_key(blob, password=None)


def test_encrypt_decrypt_round_trip_uses_random_nonce():
    a, b = encrypt_key(b"secret"), encrypt_key(b"secret")
    assert a != b
    assert decrypt_key(a) == decrypt_key(b) == b"secret"


def test_missing_env_key_raises(monkeypatch):
    monkeypatch.delenv("NOT_MY_KEY")
    with pytest.raises(RuntimeError):
        encrypt_key(b"x")


def test_wrong_key_cannot_decrypt(monkeypatch):
    blob = encrypt_key(b"secret")
    monkeypatch.setenv("NOT_MY_KEY", "a different key")
    with pytest.raises(Exception):
        decrypt_key(blob)


def test_init_db_upgrades_plaintext_keys():
    priv_pem = serialization.Encoding.PEM
    from cryptography.hazmat.primitives.asymmetric import rsa
    pem = rsa.generate_private_key(65537, 2048).private_bytes(
        priv_pem,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    conn = sqlite3.connect(DB_FILE)
    cur = conn.execute(
        "INSERT INTO keys (key, exp) VALUES (?, ?)", (pem, int(time.time()) + 60)
    )
    kid = cur.lastrowid
    conn.commit()
    conn.close()

    app_module.init_db()

    conn = sqlite3.connect(DB_FILE)
    stored = conn.execute("SELECT key FROM keys WHERE kid = ?", (kid,)).fetchone()[0]
    conn.close()
    assert not bytes(stored).startswith(b"-----BEGIN")
    assert decrypt_key(stored) == pem


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------
def _register(client, **body):
    return client.post("/register", json=body)


def test_register_returns_uuid_password_and_stores_argon2_hash():
    client = app.test_client()
    name = f"user-{uuid.uuid4()}"

    response = _register(client, username=name, email=f"{name}@example.com")

    assert response.status_code == 201
    password = response.get_json()["password"]
    assert uuid.UUID(password).version == 4

    conn = sqlite3.connect(DB_FILE)
    row = conn.execute(
        "SELECT password_hash, email, date_registered, last_login "
        "FROM users WHERE username = ?", (name,)
    ).fetchone()
    conn.close()
    assert row[0].startswith("$argon2id$")
    assert password not in row[0]
    assert row[1] == f"{name}@example.com"
    assert row[2] is not None and row[3] is None
    assert app_module.password_hasher.verify(row[0], password)


def test_register_without_email_is_allowed():
    client = app.test_client()
    assert _register(client, username=f"u-{uuid.uuid4()}").status_code == 201


def test_register_duplicate_username_conflicts():
    client = app.test_client()
    name = f"dup-{uuid.uuid4()}"
    assert _register(client, username=name).status_code == 201
    assert _register(client, username=name).status_code == 409


def test_register_duplicate_email_conflicts():
    client = app.test_client()
    email = f"{uuid.uuid4()}@example.com"
    assert _register(client, username=f"a-{uuid.uuid4()}", email=email).status_code == 201
    assert _register(client, username=f"b-{uuid.uuid4()}", email=email).status_code == 409


@pytest.mark.parametrize("body", [
    {}, {"email": "x@example.com"}, {"username": ""}, {"username": 5},
    {"username": "ok", "email": 7},
])
def test_register_rejects_bad_input(body):
    assert app.test_client().post("/register", json=body).status_code == 400


def test_register_rejects_non_json():
    response = app.test_client().post("/register", data="nope")
    assert response.status_code == 400


# ---------------------------------------------------------------------------
# Auth logging
# ---------------------------------------------------------------------------
def _log_count():
    conn = sqlite3.connect(DB_FILE)
    n = conn.execute("SELECT COUNT(*) FROM auth_logs").fetchone()[0]
    conn.close()
    return n


def test_auth_logs_ip_timestamp_and_user_id():
    client = app.test_client()
    name = f"logger-{uuid.uuid4()}"
    password = _register(client, username=name).get_json()["password"]
    conn = sqlite3.connect(DB_FILE)
    user_id = conn.execute(
        "SELECT id FROM users WHERE username = ?", (name,)
    ).fetchone()[0]
    before = _log_count()

    response = client.post("/auth", json={"username": name, "password": password})

    assert response.status_code == 200
    assert _log_count() == before + 1
    row = conn.execute(
        "SELECT request_ip, request_timestamp, user_id FROM auth_logs "
        "ORDER BY id DESC LIMIT 1"
    ).fetchone()
    conn.close()
    assert row[0] == "127.0.0.1"
    assert row[1] is not None
    assert row[2] == user_id


def test_auth_logs_null_user_for_unknown_or_missing_username():
    client = app.test_client()
    client.post("/auth", json={"username": "nobody-" + str(uuid.uuid4())})
    client.post("/auth")
    conn = sqlite3.connect(DB_FILE)
    rows = conn.execute(
        "SELECT user_id FROM auth_logs ORDER BY id DESC LIMIT 2"
    ).fetchall()
    conn.close()
    assert rows == [(None,), (None,)]


def test_failed_auth_is_not_logged(monkeypatch):
    conn = sqlite3.connect(DB_FILE)
    conn.execute("UPDATE keys SET exp = exp - 100000")  # expire everything
    conn.commit()
    before = _log_count()

    response = app.test_client().post("/auth")

    conn.execute("UPDATE keys SET exp = exp + 100000")
    conn.commit()
    conn.close()
    assert response.status_code == 500
    assert _log_count() == before


# ---------------------------------------------------------------------------
# Rate limiting
# ---------------------------------------------------------------------------
def test_auth_rate_limited_after_ten_requests_and_not_logged():
    client = app.test_client()
    before = _log_count()

    codes = [client.post("/auth").status_code for _ in range(15)]

    assert codes[:10] == [200] * 10
    assert codes[10:] == [429] * 5
    assert _log_count() == before + 10


def test_rate_limited_response_has_retry_after():
    client = app.test_client()
    for _ in range(10):
        client.post("/auth")
    response = client.post("/auth")
    assert response.status_code == 429
    assert response.headers["Retry-After"] == "1"


def test_rate_limit_applies_only_to_auth():
    client = app.test_client()
    for _ in range(12):
        client.post("/auth")
    assert client.get("/.well-known/jwks.json").status_code == 200


def test_rate_limiter_window_expires_and_is_per_client():
    now = [0.0]
    limiter = RateLimiter(limit=2, window=1.0, clock=lambda: now[0])
    assert limiter.allow("a") and limiter.allow("a")
    assert not limiter.allow("a")
    assert limiter.allow("b")
    now[0] = 1.0
    assert limiter.allow("a")
