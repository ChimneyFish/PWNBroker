"""A user disabled while logged in loses access on the next request."""
from app import db
from app.models import User


def test_disabled_user_session_is_dropped(app, admin_client):
    assert admin_client.get("/vulns/tickets").status_code == 200
    with app.app_context():
        User.query.filter_by(username="admin").first().active = False
        db.session.commit()
    r = admin_client.get("/vulns/tickets")
    assert r.status_code in (302, 401)
    if r.status_code == 302:
        assert "/login" in r.headers["Location"]
