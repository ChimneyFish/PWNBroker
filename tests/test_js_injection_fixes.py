"""Regression tests: user-controlled fields must never be pasted into JS
source (template literals / quoted strings in onclick or <script>), and the
main.js fetch wrapper must accept URL objects. Found during spec 03+04."""
import re

from app.extensions import db
from app.models import Asset, SocCase, Target

PAYLOAD = "${window.__x=1}`);window.__y=1;('</script><b>x</b>"


def test_fetch_wrapper_handles_url_objects():
    js = open("app/static/js/main.js").read()
    assert "input instanceof URL ? input.href : input.url" in js


def test_asset_notes_not_in_js_source(app, admin_client):
    with app.app_context():
        t = Target(name="srv", host="10.0.0.5")
        db.session.add(t)
        db.session.flush()
        a = Asset(ip_address="10.0.0.5", target_id=t.id, notes=PAYLOAD)
        db.session.add(a)
        db.session.commit()
        aid = a.id
    html = admin_client.get("/assets/").get_data(as_text=True)
    btn = re.search(rf'<button[^>]*id="notes-btn-{aid}"[^>]*>', html, re.S).group(0)
    assert f'onclick="editNotes({aid}, this.dataset.notes)"' in btn
    # The notes only appear HTML-escaped in a data attribute.
    assert 'data-notes="${window.__x=1}`);window.__y=1;(&#39;&lt;/script&gt;&lt;b&gt;x&lt;/b&gt;"' in btn
    assert "editNotes(" + str(aid) + ", `" not in html
    assert "</script><b>x</b>" not in html


def test_triage_ioc_lookup_is_a_form(app, admin_client):
    ioc = "1.2.3.4';window.__x=1;'"
    with app.app_context():
        db.session.add(SocCase(ioc=ioc, ioc_type="ip", verdict="malicious", threat_score=80,
                               status="pending"))
        db.session.commit()
    html = admin_client.get("/threat/triage").get_data(as_text=True)
    form = re.search(r'<form[^>]*id="ioc-lookup-form".*?</form>', html, re.S).group(0)
    assert 'name="csrf_token"' in form
    assert '<input type="hidden" name="indicator" value="1.2.3.4&#39;;window.__x=1;&#39;">' in form
    # No JS anywhere builds a form from the IOC.
    assert "i.value=" not in html


def test_grc_assessed_cell_username_is_json_escaped():
    src = open("app/templates/grc/framework_detail.html").read()
    assert "escHtml({{ current_user.username | tojson }})" in src
    assert '0.65rem">{{ current_user.username }}</div>`' not in src
