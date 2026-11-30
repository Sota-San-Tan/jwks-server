import os
import tempfile

# Must be set before app.py is imported: the key is never stored in the repo,
# and tests use a throwaway database instead of the real one.
os.environ.setdefault("NOT_MY_KEY", "test-only-secret-not-a-real-key")
os.environ["JWKS_DB_FILE"] = os.path.join(tempfile.mkdtemp(), "test_keys.db")

import pytest  # noqa: E402


@pytest.fixture(autouse=True)
def _reset_rate_limiter():
    import app as app_module
    app_module.auth_limiter.reset()
    yield
    app_module.auth_limiter.reset()
