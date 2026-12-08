import atexit
import os
import shutil
import tempfile
os.environ.setdefault("SECRET_KEY", "test-secret-key-not-for-production")
# Safety net for tests that subclass config.Config directly (test_auth,
# test_csrf, ...): keep them off the real data/logs/app.log and
# data/encryption_key.txt too. Must be set before config is imported.
_SESSION_TMP = tempfile.mkdtemp(prefix="pwnb-tests-")
atexit.register(shutil.rmtree, _SESSION_TMP, ignore_errors=True)
os.environ["PWNBROKER_LOG_DIR"] = os.path.join(_SESSION_TMP, "logs")
os.environ["PWNBROKER_ENCRYPTION_KEY_FILE"] = os.path.join(_SESSION_TMP, "encryption_key.txt")

import pytest
from config import Config
from app import create_app
from app.extensions import db as _db

from license_helpers import TEST_PUBLIC_PEM, make_license


class TestConfig(Config):
    TESTING = True
    WTF_CSRF_ENABLED = False
    RATELIMIT_ENABLED = False
    SESSION_COOKIE_SECURE = False
    # Throwaway test keypair — the real vendor key never touches tests.
    LICENSE_PUBLIC_KEY = TEST_PUBLIC_PEM


@pytest.fixture()
def app(tmp_path):
    TestConfig.SQLALCHEMY_DATABASE_URI = f"sqlite:///{tmp_path / 'test.db'}"
    TestConfig.SQLALCHEMY_BINDS = {"cvemirror": f"sqlite:///{tmp_path / 'cve_mirror.db'}"}
    TestConfig.CVE_MIRROR_SYNC = "0"
    TestConfig.CVE_MIRROR_WORK_DIR = str(tmp_path)
    lic_dir = tmp_path / "license"
    lic_dir.mkdir()
    (lic_dir / "license.key").write_text(make_license(days=365))
    TestConfig.LICENSE_DIR = str(lic_dir)
    # Never touch the real data/logs/app.log or data/encryption_key.txt:
    # throwaway log dir and key file per test (create_app resets the cached key).
    TestConfig.LOG_DIR = str(tmp_path / "logs")
    TestConfig.ENCRYPTION_KEY_FILE = str(tmp_path / "encryption_key.txt")
    application = create_app(TestConfig)
    yield application


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def admin_client(app, client):
    """A client logged in as the seeded admin, with the forced first-login
    password change already satisfied so tests can navigate anywhere."""
    with app.app_context():
        from app.models import User
        admin = User.query.filter_by(username="admin").first()
        admin.must_change_password = False
        _db.session.commit()
    client.post("/login", data={"username": "admin", "password": "admin"})
    return client
