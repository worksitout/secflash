"""Tests for the link at the end of every alert message: an alert with its own page (Monitoring,
Threats; a server; MCP approvals) links there, one about an issue links to the issue, the rest to
the Alerts page. The link is the message's last line on every channel and "url" in a webhook's
JSON, and a held bundle lists the alerts with one link to Alerts.

Uses: app.services.alerts, worker.jobs.deliver. Used by: pytest.
"""

from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App, Finding
from app.services.alerts import create_alert
from app.services.projects import default_project
from worker.jobs import deliver


def _app(db: Session) -> App:
    row = App(
        project_id=default_project(db).id,
        name="shop",
        url="https://shop.example",
        host="shop.example",
    )
    db.add(row)
    db.commit()
    return row


def test_an_alert_with_its_own_page_links_there(db: Session) -> None:
    alert = create_alert(
        db, "threat_affects_you", "2 new holes affect web-1", "Worst first: X.", link="/x/y"
    )
    db.commit()
    msg = deliver.alert_message(db, alert)
    url = f"{deliver._base()}/x/y"
    assert msg.body == f"2 new holes affect web-1\n\nWorst first: X.\n\n{url}"
    assert msg.payload["url"] == url and msg.payload["text"] == msg.body


def test_an_issue_alert_links_to_the_issue_and_the_rest_to_alerts(db: Session) -> None:
    app = _app(db)
    f = Finding(
        app_id=app.id,
        fingerprint="links-1",
        source="headers",
        check_id="headers.csp_missing",
        category="security",
        severity="critical",
        title="CSP missing",
        first_seen=utcnow(),
        last_seen=utcnow(),
    )
    db.add(f)
    db.flush()
    issue = create_alert(db, "new_critical", "shop: CSP missing", app=app, finding=f)
    plain = create_alert(db, "score_dropped", "shop: score dropped", "Security 90 to 70", app=app)
    db.commit()
    base = deliver._base()
    assert deliver.alert_message(db, issue).body.endswith(f"\n\n{base}/issues/{f.id}")
    assert deliver.alert_message(db, plain).body.endswith(f"\n\n{base}/alerts")
    assert deliver.alert_message(db, plain).payload["url"] == f"{base}/alerts"
    # Several held alerts go out as one list, each carrying its own url in the JSON.
    bundle = deliver.bundle_message([issue, plain], {issue.id: "quiet", plain.id: "quiet"})
    assert bundle.body.endswith(f"\n\n{base}/alerts")
    assert [a["url"] for a in bundle.payload["alerts"]] == [
        f"{base}/issues/{f.id}",
        f"{base}/alerts",
    ]
