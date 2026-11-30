JWKS Server (Project 3)

A small JWKS server made with Python and Flask.

Features
RSA key pairs with unique kids and expiration times, stored in SQLite.
Private keys are encrypted at rest with AES-256-GCM (random nonce per key, stored in front of the ciphertext in the key column).
GET /.well-known/jwks.json returns only unexpired public keys.
POST /register creates a user, returns a generated UUIDv4 password, and stores only an Argon2id hash of it.
POST /auth returns a JWT (?expired=true signs with the expired key). Each successful request is written to auth_logs (IP, timestamp, user id).
Rate limiter: /auth allows 10 requests/second per client IP (sliding window); extra requests get 429 Too Many Requests and are not logged.
Setup
text
pip install -r requirements.txt

The AES key comes from the NOT_MY_KEY environment variable. It is never stored in the repo (.env and *.db are git-ignored). Set it before starting:

text
export NOT_MY_KEY="choose-a-long-random-secret"     # macOS/Linux
$env:NOT_MY_KEY = "choose-a-long-random-secret"      # PowerShell

The server refuses to encrypt or decrypt without it. Keep using the same value: a different key cannot decrypt keys already in the database.

Run
text
python app.py

Listens on port 8080. Existing plaintext keys from an older database are encrypted automatically on startup.

Try it
text
curl -X POST localhost:8080/register -H "Content-Type: application/json" \
     -d '{"username":"alice","email":"alice@example.com"}'
curl -X POST localhost:8080/auth -H "Content-Type: application/json" \
     -d '{"username":"alice","password":"<password from /register>"}'
curl localhost:8080/.well-known/jwks.json
Tests and coverage
text
coverage run -m pytest
coverage report

Tests use a temporary database and a throwaway NOT_MY_KEY (see conftest.py).

Notes
Authentication is still mocked, as in the earlier projects: /auth does not check the password; the username is only used to look up the user id for the log.
Argon2id settings: time cost 2, memory 64 MiB, parallelism 2, 32-byte hash, 16-byte random salt.
The included tests cover the main key and endpoint behavior and are intended to meet the assignment's 80% coverage requirement.

## Notes

This is an educational project. The `/auth` endpoint does not perform real user authentication because the assignment says authentication is being mocked.
