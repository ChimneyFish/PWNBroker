import re
from config import Config
from app import create_app
from license_helpers import TEST_PUBLIC_PEM, make_license


class _CSRFEnabledConfig(Config):
    TESTING = True
    WTF_CSRF_ENABLED = True
    RATELIMIT_ENABLED = False
    SESSION_COOKIE_SECURE = False
    LICENSE_PUBLIC_KEY = TEST_PUBLIC_PEM


def _make_app(tmp_path, name):
    # Everything under tmp_path, like conftest's TestConfig: never the real
    # data/cve_mirror.db or data/ license.
    _CSRFEnabledConfig.SQLALCHEMY_DATABASE_URI = f"sqlite:///{tmp_path / name}"
    _CSRFEnabledConfig.SQLALCHEMY_BINDS = {"cvemirror": f"sqlite:///{tmp_path / 'cve_mirror.db'}"}
    _CSRFEnabledConfig.CVE_MIRROR_SYNC = "0"
    _CSRFEnabledConfig.CVE_MIRROR_WORK_DIR = str(tmp_path)
    lic_dir = tmp_path / "license"
    lic_dir.mkdir(exist_ok=True)
    (lic_dir / "license.key").write_text(make_license(days=365))
    _CSRFEnabledConfig.LICENSE_DIR = str(lic_dir)
    _CSRFEnabledConfig.LOG_DIR = str(tmp_path / "logs")
    _CSRFEnabledConfig.ENCRYPTION_KEY_FILE = str(tmp_path / "encryption_key.txt")
    return create_app(_CSRFEnabledConfig)


def test_post_without_csrf_token_is_rejected(tmp_path):
    app = _make_app(tmp_path, "csrf1.db")
    client = app.test_client()
    client.get("/login")  # establishes the session
    r = client.post("/login", data={"username": "admin", "password": "admin"})
    assert r.status_code == 400


def test_post_with_valid_csrf_token_is_accepted(tmp_path):
    app = _make_app(tmp_path, "csrf2.db")
    client = app.test_client()
    r = client.get("/login")
    token = re.search(r'name="csrf-token" content="([^"]+)"', r.data.decode()).group(1)
    r = client.post("/login", data={
        "username": "admin", "password": "admin", "csrf_token": token,
    })
    assert r.status_code in (302, 303)


def test_agent_api_is_exempt_from_csrf(tmp_path):
    """The standalone endpoint-agent script has no browser session/CSRF token
    to present — its two API routes must stay reachable without one."""
    app = _make_app(tmp_path, "csrf3.db")
    client = app.test_client()
    r = client.post("/threat/api/register", json={"hostname": "test-host"})
    assert r.status_code != 400
