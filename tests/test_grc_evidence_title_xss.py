"""Control titles in the evidence button's onclick are JS-string escaped."""
from app import db
from app.models import ComplianceControl


def test_control_title_cannot_break_out_of_onclick(app, admin_client):
    admin_client.get("/grc/compliance")   # seeds frameworks
    with app.app_context():
        c = ComplianceControl.query.first()
        c.title = "x');window.__xss=1;//"
        db.session.commit()
        fw = c.framework_id
    html = admin_client.get(f"/grc/compliance/{fw}").get_data(as_text=True)
    import re
    onclicks = [m for m in re.findall(r'onclick="(openEvidence\([^"]*)"', html) if "__xss" in m]
    assert onclicks, "evidence button for the control not rendered"
    for oc in onclicks:
        # The title must sit inside a JSON string literal (&#34;...&#34;),
        # never closed by a quote that HTML-decodes to '.
        assert "&#39;" not in oc and "'" not in oc
        assert "&#34;x&#39;" not in oc
