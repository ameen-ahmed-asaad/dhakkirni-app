import os
import sys
import tempfile
from datetime import date, datetime, timedelta
from io import BytesIO
from pathlib import Path

import pytest

fd, DB_PATH = tempfile.mkstemp(suffix=".db")
os.close(fd)
os.environ.update(
    DATABASE_URL="sqlite:///" + DB_PATH,
    SECRET_KEY="test-secret",
    COOKIE_SECURE="0",
    ADMIN_EMAIL="admin@example.com",
    CRON_SECRET="cron-test",
)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import app as m  # noqa: E402

m.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)


@pytest.fixture(autouse=True)
def clean_db(monkeypatch):
    monkeypatch.setenv("ADMIN_EMAIL", "admin@example.com")
    with m.app.app_context():
        m.db.drop_all()
        m.db.create_all()
    yield


def login(email="user@example.com"):
    c = m.app.test_client()
    c.post("/register", data={"name": "Test", "email": email, "password": "password123"})
    assert c.post("/login", data={"email": email, "password": "password123"}).location == "/dashboard"
    return c


def item(**kw):
    return {"title": "Phone", "category": "warranty", "expiry_date": "2030-01-01", "reminder_days": "30", **kw}


def one(model):
    return model.query.order_by(model.created_at.desc()).first()


def new_order(c, plan="personal"):
    assert c.post("/subscribe/" + plan).status_code == 200
    with m.app.app_context():
        return one(m.Order).id


def order(oid):
    with m.app.app_context():
        o = m.db.session.get(m.Order, oid)
        return o.status, o.reference


def user(email="user@example.com"):
    with m.app.app_context():
        u = m.User.query.filter_by(email=email).first()
        return u.plan, u.plan_expires


def set_order(oid, **kw):
    with m.app.app_context():
        o = m.db.session.get(m.Order, oid)
        for k, v in kw.items():
            setattr(o, k, v)
        m.db.session.commit()


def enable_tap(monkeypatch, oid, **kw):
    monkeypatch.setenv("TAP_SECRET_KEY", "fake")
    charge = {"status": "CAPTURED", "currency": "OMR", "amount": 1.5, "metadata": {"order_id": oid}, **kw}
    monkeypatch.setattr(m, "tap_retrieve_charge", lambda cid: charge)


@pytest.mark.parametrize("path", ["/", "/pricing", "/login", "/register", "/forgot", "/privacy", "/terms", "/health", "/robots.txt", "/sitemap.xml"])
def test_public_pages(path):
    assert m.app.test_client().get(path).status_code == 200


@pytest.mark.parametrize("path", ["/dashboard", "/item/new", "/item/x"])
def test_private_pages_need_login(path):
    assert m.app.test_client().get(path).location == "/login"


def test_csrf_is_enforced():
    m.app.config["WTF_CSRF_ENABLED"] = True
    try:
        assert m.app.test_client().post("/login", data={"email": "a", "password": "b"}).status_code == 400
    finally:
        m.app.config["WTF_CSRF_ENABLED"] = False


def test_item_life_cycle():
    c = login()
    c.post("/item/new", data=item())
    with m.app.app_context():
        iid = one(m.Item).id
    assert "Phone" in c.get("/dashboard").get_data(as_text=True)
    c.post(f"/item/{iid}/edit", data=item(title="Laptop", amount="250.5"))
    assert "Laptop" in c.get(f"/item/{iid}").get_data(as_text=True)
    c.post(f"/item/{iid}/delete")
    assert c.get(f"/item/{iid}").status_code == 404


def test_users_cannot_see_each_other():
    login().post("/item/new", data=item())
    with m.app.app_context():
        iid = one(m.Item).id
    other = login("other@example.com")
    for path in (f"/item/{iid}", f"/item/{iid}/edit", f"/attachment/{iid}"):
        assert other.get(path).status_code == 404
    assert other.post(f"/item/{iid}/delete").status_code == 404


@pytest.mark.parametrize("bad", [
    {"title": " "}, {"category": "x"}, {"expiry_date": "31-12-2030"}, {"amount": "abc"},
    {"amount": "nan"}, {"amount": "-1"}, {"reminder_days": "x"}, {"reminder_days": "-3"},
])
def test_bad_item_is_refused_without_a_crash(bad):
    c = login()
    assert c.post("/item/new", data=item(**bad)).status_code == 302
    with m.app.app_context():
        assert m.Item.query.count() == 0


def test_free_plan_limit():
    c = login()
    for _ in range(7):
        c.post("/item/new", data=item())
    with m.app.app_context():
        assert m.Item.query.count() == 5


def test_attachment_type_comes_from_the_extension():
    c = login()
    c.post("/item/new", data=item(attachment=(BytesIO(b"<script>"), "a.png", "text/html")))
    with m.app.app_context():
        iid = one(m.Item).id
    r = c.get(f"/attachment/{iid}")
    assert r.mimetype == "image/png" and r.headers["X-Content-Type-Options"] == "nosniff"
    c.post("/item/new", data=item(attachment=(BytesIO(b"x"), "a.html")))
    with m.app.app_context():
        assert m.Item.query.count() == 1


def test_manual_payment():
    c, admin = login(), login("admin@example.com")
    oid = new_order(c)
    c.post(f"/payment-proof/{oid}", data={"reference": "BANK-1"})
    assert order(oid) == ("pending", "BANK-1") and user()[0] == "free"
    admin.post(f"/admin/activate/{oid}")
    assert order(oid)[0] == "paid" and user()[0] == "personal"


def test_tap_payment_counts_once(monkeypatch):
    c = login()
    oid = new_order(c)
    set_order(oid, status="processing", reference="tap:chg_1")
    enable_tap(monkeypatch, oid)
    c.get("/payment/tap/return?tap_id=chg_1")
    first = user()
    assert first[0] == "personal"
    c.get("/payment/tap/return?tap_id=chg_1")
    c.post("/webhooks/tap", json={"id": "chg_1"})
    assert user() == first


def test_paid_order_cannot_be_reopened(monkeypatch):
    c = login()
    oid = new_order(c)
    set_order(oid, status="processing", reference="tap:chg_1")
    enable_tap(monkeypatch, oid)
    c.get("/payment/tap/return?tap_id=chg_1")
    first = user()
    for _ in range(3):
        c.post(f"/payment-proof/{oid}", data={"reference": "tap:chg_1"})
        c.get("/payment/tap/return?tap_id=chg_1")
    assert order(oid)[0] == "paid" and user() == first


@pytest.mark.parametrize("ref", ["tap:chg_1", "PayPal:1", "  "])
def test_proof_refuses_gateway_references(ref):
    c = login()
    oid = new_order(c)
    c.post(f"/payment-proof/{oid}", data={"reference": ref})
    assert order(oid) == ("pending", None)


@pytest.mark.parametrize("wrong", [{"amount": 0.1}, {"currency": "USD"}, {"status": "DECLINED"}, {"metadata": {"order_id": "other"}}])
def test_wrong_tap_charge_does_not_activate(monkeypatch, wrong):
    c = login()
    oid = new_order(c)
    set_order(oid, status="processing", reference="tap:chg_1")
    enable_tap(monkeypatch, oid, **wrong)
    c.get("/payment/tap/return?tap_id=chg_1")
    assert user()[0] == "free"


def test_paypal_payment_counts_once(monkeypatch):
    monkeypatch.setenv("PAYPAL_CLIENT_ID", "fake")
    monkeypatch.setenv("PAYPAL_CLIENT_SECRET", "fake")
    c = login()
    oid = new_order(c)
    set_order(oid, status="processing", reference="paypal:P1")
    data = {"status": "COMPLETED", "purchase_units": [{"custom_id": oid, "payments": {"captures": [
        {"id": "C1", "amount": {"currency_code": "USD", "value": "3.90"}}]}}]}
    monkeypatch.setattr(m, "paypal_request", lambda *a, **k: data)
    c.get("/payment/paypal/return?token=P1")
    first = user()
    assert first[0] == "personal" and order(oid) == ("paid", "paypal:C1")
    c.post(f"/payment-proof/{oid}", data={"reference": "paypal:P1"})
    c.get("/payment/paypal/return?token=P1")
    assert user() == first


def test_admin_cannot_reject_a_paid_order():
    c, admin = login(), login("admin@example.com")
    oid = new_order(c)
    admin.post(f"/admin/activate/{oid}")
    admin.post(f"/admin/reject/{oid}")
    assert order(oid)[0] == "paid"


def test_expired_plan_returns_to_free():
    c = login()
    with m.app.app_context():
        u = m.User.query.first()
        u.plan, u.plan_expires = "family", datetime.utcnow() - timedelta(days=1)
        m.db.session.commit()
    c.get("/dashboard")
    assert user() == ("free", None)


def test_admin_pages(monkeypatch):
    c, admin = login(), login("admin@example.com")
    for path in ("/admin", "/admin/settings"):
        assert c.get(path).status_code == 403
        assert admin.get(path).status_code == 200
    monkeypatch.setenv("ADMIN_EMAIL", "")
    assert admin.get("/admin").status_code == 403


def test_cron_and_reminders(monkeypatch):
    c = login()
    c.post("/item/new", data=item(expiry_date=str(date.today() + timedelta(days=7))))
    with m.app.app_context():
        m.set_setting("last_notification_run", datetime.utcnow().isoformat())
        m.set_setting("email_enabled", "1")
        m.db.session.commit()
    sent = []
    monkeypatch.setattr(m, "send_email", lambda to, s, b: sent.append(to))
    assert c.get("/cron/notifications?token=wrong").status_code == 403
    assert c.get("/cron/notifications?token=cron-test").json["sent"] == 1
    assert c.get("/cron/notifications?token=cron-test").json["sent"] == 0
    assert sent == ["user@example.com"]


def test_password_reset():
    c = login()
    with m.app.app_context():
        token = m.serializer.dumps("user@example.com", salt="reset")
    c.post(f"/reset/{token}", data={"password": "new-password"})
    assert c.post("/login", data={"email": "user@example.com", "password": "new-password"}).location == "/dashboard"
    assert c.get("/reset/bad").location == "/forgot"
