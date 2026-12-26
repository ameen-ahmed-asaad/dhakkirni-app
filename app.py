import base64
import hashlib
import hmac
import math
import os
import secrets
import smtplib
import ssl
import threading
import uuid
from datetime import date, datetime, timedelta
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from email.message import EmailMessage
from functools import wraps
from io import BytesIO
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import requests

from cryptography.fernet import Fernet, InvalidToken
from flask import Flask, Response, abort, flash, redirect, render_template, request, send_file, session, url_for
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from werkzeug.security import check_password_hash, generate_password_hash

BASE = Path(__file__).resolve().parent
(BASE / "instance").mkdir(exist_ok=True)


def normalize_database_url(raw: str) -> str:
    raw = (raw or "").strip()
    if not raw:
        return f"sqlite:///{BASE / 'instance' / 'app.db'}"
    if raw.startswith("postgres://"):
        raw = "postgresql://" + raw[len("postgres://"):]
    if raw.startswith("postgresql://"):
        raw = "postgresql+psycopg://" + raw[len("postgresql://"):]
    if raw.startswith("postgresql+psycopg://"):
        parts = urlsplit(raw)
        query = dict(parse_qsl(parts.query, keep_blank_values=True))
        query.setdefault("sslmode", "require")
        raw = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), parts.fragment))
    return raw


DATABASE_URL = normalize_database_url(os.getenv("DATABASE_URL", ""))
IS_POSTGRES = DATABASE_URL.startswith("postgresql+psycopg://")

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.getenv("SECRET_KEY") or secrets.token_hex(32),
    SQLALCHEMY_DATABASE_URI=DATABASE_URL,
    SQLALCHEMY_TRACK_MODIFICATIONS=False,
    SQLALCHEMY_ENGINE_OPTIONS={
        "pool_pre_ping": True,
        "pool_recycle": 300,
        **({"connect_args": {"prepare_threshold": None}} if IS_POSTGRES else {}),
    },
    MAX_CONTENT_LENGTH=5 * 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.getenv("COOKIE_SECURE", "0") == "1",
)

db = SQLAlchemy(app)
csrf = CSRFProtect(app)
serializer = URLSafeTimedSerializer(app.config["SECRET_KEY"])

PLANS = {
    "free": {"name": "مجاني", "limit": 5, "price": 0.0},
    "personal": {"name": "شخصي", "limit": 100, "price": 1.5},
    "family": {"name": "عائلي", "limit": 500, "price": 3.0},
}

CATEGORIES = {
    "warranty": "ضمان منتج",
    "document": "وثيقة",
    "insurance": "تأمين",
    "subscription": "اشتراك",
    "vehicle": "سيارة وصيانة",
    "installment": "قسط",
    "other": "أخرى",
}


class User(db.Model):
    id = db.Column(db.String(32), primary_key=True, default=lambda: uuid.uuid4().hex)
    name = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(255), unique=True, nullable=False, index=True)
    password = db.Column(db.String(255), nullable=False)
    plan = db.Column(db.String(30), nullable=False, default="free")
    plan_expires = db.Column(db.DateTime)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    items = db.relationship("Item", backref="owner", lazy=True, cascade="all,delete-orphan")


class Item(db.Model):
    id = db.Column(db.String(32), primary_key=True, default=lambda: uuid.uuid4().hex)
    user_id = db.Column(db.String(32), db.ForeignKey("user.id"), nullable=False, index=True)
    title = db.Column(db.String(200), nullable=False)
    category = db.Column(db.String(40), nullable=False)
    provider = db.Column(db.String(200))
    purchase_date = db.Column(db.Date)
    expiry_date = db.Column(db.Date, index=True)
    reminder_days = db.Column(db.Integer, default=30, nullable=False)
    amount = db.Column(db.Float)
    serial_number = db.Column(db.String(200))
    notes = db.Column(db.Text)
    attachment_name = db.Column(db.String(255))
    attachment_mime = db.Column(db.String(100))
    attachment_data = db.Column(db.LargeBinary)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)


class Order(db.Model):
    id = db.Column(db.String(32), primary_key=True, default=lambda: uuid.uuid4().hex[:12])
    user_id = db.Column(db.String(32), db.ForeignKey("user.id"), nullable=False, index=True)
    plan = db.Column(db.String(30), nullable=False)
    amount = db.Column(db.Float, nullable=False)
    status = db.Column(db.String(30), default="pending", nullable=False)
    reference = db.Column(db.String(200))
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    user = db.relationship("User")


class NotificationLog(db.Model):
    id = db.Column(db.String(32), primary_key=True, default=lambda: uuid.uuid4().hex)
    user_id = db.Column(db.String(32), nullable=False, index=True)
    item_id = db.Column(db.String(32), nullable=False, index=True)
    reminder_key = db.Column(db.String(100), nullable=False)
    sent_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    __table_args__ = (db.UniqueConstraint("user_id", "item_id", "reminder_key"),)


class SiteSetting(db.Model):
    key = db.Column(db.String(100), primary_key=True)
    value = db.Column(db.Text, nullable=False, default="")


def admin_email() -> str:
    return os.getenv("ADMIN_EMAIL", "").strip().lower()


def is_admin_user(user) -> bool:
    # With no ADMIN_EMAIL set, nobody is an admin.
    return bool(user and admin_email() and user.email.lower() == admin_email())


def get_setting(key: str, default: str = "") -> str:
    row = db.session.get(SiteSetting, key)
    return row.value if row else default


def set_setting(key: str, value: str) -> None:
    row = db.session.get(SiteSetting, key)
    if row:
        row.value = value
    else:
        db.session.add(SiteSetting(key=key, value=value))


def cipher() -> Fernet:
    digest = hashlib.sha256(app.config["SECRET_KEY"].encode("utf-8")).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def encrypt_secret(value: str) -> str:
    return cipher().encrypt(value.encode("utf-8")).decode("utf-8") if value else ""


def decrypt_secret(value: str) -> str:
    if not value:
        return ""
    try:
        return cipher().decrypt(value.encode("utf-8")).decode("utf-8")
    except InvalidToken:
        return ""


def config_value(env_key: str, setting_key: str, default: str = "") -> str:
    value = os.getenv(env_key, "").strip()
    return value if value else get_setting(setting_key, default).strip()


def config_secret(env_key: str, setting_key: str) -> str:
    value = os.getenv(env_key, "").strip()
    return value if value else decrypt_secret(get_setting(setting_key))


def bool_setting(key: str, default: str = "0") -> bool:
    return get_setting(key, default) == "1"


def tap_config() -> dict:
    secret = config_secret("TAP_SECRET_KEY", "tap_secret_key_enc")
    enabled = bool_setting("tap_enabled", "1" if os.getenv("TAP_SECRET_KEY") else "0")
    return {
        "enabled": enabled and bool(secret),
        "secret_key": secret,
        "merchant_id": config_value("TAP_MERCHANT_ID", "tap_merchant_id"),
    }


def paypal_config() -> dict:
    client_id = config_value("PAYPAL_CLIENT_ID", "paypal_client_id")
    secret = config_secret("PAYPAL_CLIENT_SECRET", "paypal_client_secret_enc")
    mode = config_value("PAYPAL_MODE", "paypal_mode", "sandbox").lower()
    if mode not in {"sandbox", "live"}:
        mode = "sandbox"
    enabled = bool_setting("paypal_enabled", "1" if os.getenv("PAYPAL_CLIENT_ID") and os.getenv("PAYPAL_CLIENT_SECRET") else "0")
    try:
        rate = Decimal(config_value("PAYPAL_OMR_RATE", "paypal_omr_rate", "2.60"))
    except InvalidOperation:
        rate = Decimal("2.60")
    return {
        "enabled": enabled and bool(client_id and secret),
        "client_id": client_id,
        "secret": secret,
        "mode": mode,
        "base_url": "https://api-m.paypal.com" if mode == "live" else "https://api-m.sandbox.paypal.com",
        "webhook_id": config_value("PAYPAL_WEBHOOK_ID", "paypal_webhook_id"),
        "omr_rate": rate,
    }


def activate_paid_order(order: "Order", payment_reference: str) -> None:
    if order.status == "paid":
        return
    user = db.session.get(User, order.user_id)
    if not user:
        raise RuntimeError("المستخدم غير موجود")
    # Claim the order in one database step, so a webhook and a browser return
    # that arrive together cannot both extend the plan.
    claimed = Order.query.filter(Order.id == order.id, Order.status != "paid").update(
        {"status": "paid", "reference": payment_reference[:200]}, synchronize_session=False
    )
    if not claimed:
        db.session.rollback()
        return
    now = datetime.utcnow()
    base_date = user.plan_expires if user.plan_expires and user.plan_expires > now else now
    user.plan = order.plan
    user.plan_expires = base_date + timedelta(days=30)
    db.session.commit()


def mark_order_failed(order: "Order", reference: str = "") -> None:
    if order.status != "paid":
        order.status = "failed"
        if reference:
            order.reference = reference[:200]
        db.session.commit()


def amount_matches(actual, expected, places: str) -> bool:
    try:
        a = Decimal(str(actual)).quantize(Decimal(places), rounding=ROUND_HALF_UP)
        e = Decimal(str(expected)).quantize(Decimal(places), rounding=ROUND_HALF_UP)
        return a == e
    except (InvalidOperation, TypeError, ValueError):
        return False


def tap_headers() -> dict:
    cfg = tap_config()
    if not cfg["enabled"]:
        raise RuntimeError("بوابة Tap غير مفعلة")
    return {
        "Authorization": f"Bearer {cfg['secret_key']}",
        "Content-Type": "application/json",
        "Accept": "application/json",
        "lang_code": "ar",
    }


def tap_retrieve_charge(charge_id: str) -> dict:
    response = requests.get(
        f"https://api.tap.company/v2/charges/{charge_id}",
        headers=tap_headers(),
        timeout=30,
    )
    response.raise_for_status()
    return response.json()


def verify_tap_charge(order: "Order", charge: dict) -> bool:
    if charge.get("status") != "CAPTURED":
        return False
    if str(charge.get("currency", "")).upper() != "OMR":
        return False
    if not amount_matches(charge.get("amount"), order.amount, "0.001"):
        return False
    metadata = charge.get("metadata") or {}
    reference = charge.get("reference") or {}
    linked_order = str(metadata.get("order_id") or reference.get("order") or "")
    return linked_order == order.id


def paypal_access_token() -> str:
    cfg = paypal_config()
    if not cfg["enabled"]:
        raise RuntimeError("PayPal غير مفعّل")
    response = requests.post(
        f"{cfg['base_url']}/v1/oauth2/token",
        auth=(cfg["client_id"], cfg["secret"]),
        data={"grant_type": "client_credentials"},
        headers={"Accept": "application/json", "Accept-Language": "en_US"},
        timeout=30,
    )
    response.raise_for_status()
    return response.json()["access_token"]


def paypal_request(method: str, path: str, *, json_body=None, request_id: str = "") -> dict:
    cfg = paypal_config()
    token = paypal_access_token()
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    if request_id:
        headers["PayPal-Request-Id"] = request_id
    response = requests.request(
        method,
        f"{cfg['base_url']}{path}",
        headers=headers,
        json=json_body,
        timeout=30,
    )
    response.raise_for_status()
    return response.json() if response.content else {}


def paypal_amount(order: "Order") -> Decimal:
    return (Decimal(str(order.amount)) * paypal_config()["omr_rate"]).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


def verify_paypal_order(order: "Order", data: dict) -> bool:
    if data.get("status") != "COMPLETED":
        return False
    units = data.get("purchase_units") or []
    if not units:
        return False
    unit = units[0]
    if str(unit.get("custom_id") or "") != order.id:
        return False
    captures = ((unit.get("payments") or {}).get("captures") or [])
    amount = (captures[0].get("amount") if captures else unit.get("amount")) or {}
    if str(amount.get("currency_code", "")).upper() != "USD":
        return False
    return amount_matches(amount.get("value"), paypal_amount(order), "0.01")


def current_user():
    uid = session.get("uid")
    return db.session.get(User, uid) if uid else None


def refresh_plan(user: User) -> User:
    if user.plan != "free" and user.plan_expires and user.plan_expires < datetime.utcnow():
        user.plan = "free"
        user.plan_expires = None
        db.session.commit()
    return user


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = current_user()
        if not user:
            return redirect(url_for("login"))
        refresh_plan(user)
        return fn(*args, **kwargs)
    return wrapper


def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = current_user()
        if not is_admin_user(user):
            abort(403)
        return fn(*args, **kwargs)
    return wrapper


def parse_date(value: str):
    return datetime.strptime(value, "%Y-%m-%d").date() if value else None


ATTACHMENT_TYPES = {
    "jpg": "image/jpeg",
    "jpeg": "image/jpeg",
    "png": "image/png",
    "pdf": "application/pdf",
}


def item_fields(form) -> dict:
    """Read and check the item form. Raises ValueError with a message for the user."""
    title = form.get("title", "").strip()[:200]
    if not title:
        raise ValueError("اكتب اسم العنصر")
    category = form.get("category", "")
    if category not in CATEGORIES:
        raise ValueError("اختر نوعًا من القائمة")
    try:
        purchase_date = parse_date(form.get("purchase_date"))
        expiry_date = parse_date(form.get("expiry_date"))
    except ValueError:
        raise ValueError("التاريخ غير صحيح") from None
    try:
        reminder_days = int(form.get("reminder_days") or 30)
    except ValueError:
        raise ValueError("عدد أيام التذكير غير صحيح") from None
    if not 0 <= reminder_days <= 365:
        raise ValueError("عدد أيام التذكير بين 0 و365")
    try:
        amount = float(form["amount"]) if form.get("amount") else None
    except ValueError:
        raise ValueError("المبلغ غير صحيح") from None
    if amount is not None and (not math.isfinite(amount) or amount < 0):
        raise ValueError("المبلغ غير صحيح")
    return {
        "title": title,
        "category": category,
        "provider": form.get("provider", "").strip()[:200],
        "purchase_date": purchase_date,
        "expiry_date": expiry_date,
        "reminder_days": reminder_days,
        "amount": amount,
        "serial_number": form.get("serial_number", "").strip()[:200],
        "notes": form.get("notes", "").strip(),
    }


def status_for(expiry):
    if not expiry:
        return ("بدون تاريخ", "neutral", None)
    days = (expiry - date.today()).days
    if days < 0:
        return ("منتهي", "expired", days)
    if days <= 7:
        return (f"ينتهي خلال {days} يوم", "urgent", days)
    if days <= 30:
        return (f"ينتهي خلال {days} يوم", "warning", days)
    return (f"باقي {days} يوم", "safe", days)


def smtp_config():
    return {
        "enabled": get_setting("email_enabled", "0") == "1",
        "host": get_setting("smtp_host"),
        "port": int(get_setting("smtp_port", "587") or "587"),
        "user": get_setting("smtp_user"),
        "password": decrypt_secret(get_setting("smtp_password_enc")),
        "sender_email": get_setting("smtp_sender_email"),
        "sender_name": get_setting("smtp_sender_name", "ذكّرني"),
    }


def send_email(to_email: str, subject: str, body: str) -> None:
    cfg = smtp_config()
    if not cfg["enabled"]:
        raise RuntimeError("تنبيهات البريد غير مفعلة")
    if not all([cfg["host"], cfg["user"], cfg["password"], cfg["sender_email"]]):
        raise RuntimeError("إعدادات البريد ناقصة")
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = f"{cfg['sender_name']} <{cfg['sender_email']}>"
    msg["To"] = to_email
    msg.set_content(body)
    context = ssl.create_default_context()
    with smtplib.SMTP(cfg["host"], cfg["port"], timeout=30) as server:
        server.starttls(context=context)
        server.login(cfg["user"], cfg["password"])
        server.send_message(msg)


def run_due_notifications():
    if not smtp_config()["enabled"]:
        return {"sent": 0, "skipped": 0, "errors": ["email_disabled"]}
    sent = 0
    skipped = 0
    errors = []
    today = date.today()
    items = Item.query.filter(Item.expiry_date.isnot(None)).all()
    for item in items:
        days = (item.expiry_date - today).days
        if days not in {item.reminder_days, 7, 1, 0}:
            skipped += 1
            continue
        key = f"{item.expiry_date}:{days}"
        if NotificationLog.query.filter_by(user_id=item.user_id, item_id=item.id, reminder_key=key).first():
            skipped += 1
            continue
        when = "اليوم" if days == 0 else ("غدًا" if days == 1 else f"بعد {days} يوم")
        body = (
            f"مرحبًا {item.owner.name},\n\n"
            f"{item.title} ينتهي {when}.\n"
            f"تاريخ الانتهاء: {item.expiry_date}\n"
            f"الجهة: {item.provider or '-'}\n\n"
            "ادخل إلى حسابك لمراجعة التفاصيل."
        )
        try:
            send_email(item.owner.email, f"تنبيه من ذكّرني: {item.title}", body)
            db.session.add(NotificationLog(user_id=item.user_id, item_id=item.id, reminder_key=key))
            db.session.commit()
            sent += 1
        except Exception as exc:
            db.session.rollback()
            errors.append(str(exc))
    set_setting("last_notification_run", datetime.utcnow().isoformat(timespec="seconds"))
    db.session.commit()
    return {"sent": sent, "skipped": skipped, "errors": errors}


_notification_lock = threading.Lock()


def _notification_worker():
    try:
        with app.app_context():
            run_due_notifications()
    finally:
        _notification_lock.release()


def maybe_start_notifications():
    if not smtp_config()["enabled"]:
        return
    last = get_setting("last_notification_run")
    if last:
        try:
            if datetime.utcnow() - datetime.fromisoformat(last) < timedelta(hours=20):
                return
        except ValueError:
            pass
    if _notification_lock.acquire(blocking=False):
        threading.Thread(target=_notification_worker, daemon=True).start()


@app.before_request
def daily_notification_check():
    if request.endpoint not in {"static", "health", "cron_notifications"}:
        maybe_start_notifications()


@app.after_request
def security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    return response


@app.context_processor
def inject_globals():
    user = current_user()
    site_url = (os.getenv("SITE_URL") or request.url_root).rstrip("/")
    canonical_url = site_url + request.path
    return {
        "user": user,
        "is_admin": is_admin_user(user),
        "site_url": site_url,
        "canonical_url": canonical_url,
        "google_site_verification": os.getenv("GOOGLE_SITE_VERIFICATION", "").strip(),
    }


@app.route("/")
def home():
    return render_template("home.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form["name"].strip()
        email = request.form["email"].strip().lower()
        password = request.form["password"]
        if not name:
            flash("اكتب الاسم", "err")
            return redirect(url_for("register"))
        if len(password) < 8:
            flash("كلمة المرور يجب أن تكون 8 أحرف على الأقل", "err")
            return redirect(url_for("register"))
        if User.query.filter_by(email=email).first():
            flash("البريد مستخدم مسبقًا", "err")
            return redirect(url_for("register"))
        db.session.add(User(name=name, email=email, password=generate_password_hash(password)))
        db.session.commit()
        flash("تم إنشاء الحساب. سجل الدخول.", "ok")
        return redirect(url_for("login"))
    return render_template("auth.html", mode="register")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form["email"].strip().lower()
        user = User.query.filter_by(email=email).first()
        if not user or not check_password_hash(user.password, request.form["password"]):
            flash("بيانات الدخول غير صحيحة", "err")
            return redirect(url_for("login"))
        session.clear()
        session["uid"] = user.id
        refresh_plan(user)
        return redirect(url_for("dashboard"))
    return render_template("auth.html", mode="login")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))


@app.route("/forgot", methods=["GET", "POST"])
def forgot():
    if request.method == "POST":
        email = request.form["email"].strip().lower()
        user = User.query.filter_by(email=email).first()
        if user:
            token = serializer.dumps(email, salt="reset")
            link = url_for("reset_password", token=token, _external=True)
            try:
                send_email(email, "استعادة كلمة مرور ذكّرني", f"استخدم الرابط خلال ساعة:\n{link}")
            except Exception:
                pass
        flash("إذا كان البريد مسجلًا ستصلك رسالة الاستعادة.", "ok")
        return redirect(url_for("login"))
    return render_template("forgot.html")


@app.route("/reset/<token>", methods=["GET", "POST"])
def reset_password(token):
    try:
        email = serializer.loads(token, salt="reset", max_age=3600)
    except (BadSignature, SignatureExpired):
        flash("الرابط غير صالح أو منتهي", "err")
        return redirect(url_for("forgot"))
    if request.method == "POST":
        password = request.form["password"]
        if len(password) < 8:
            flash("كلمة المرور يجب أن تكون 8 أحرف على الأقل", "err")
            return redirect(request.url)
        user = User.query.filter_by(email=email).first_or_404()
        user.password = generate_password_hash(password)
        db.session.commit()
        flash("تم تغيير كلمة المرور", "ok")
        return redirect(url_for("login"))
    return render_template("reset.html")


@app.route("/dashboard")
@login_required
def dashboard():
    user = current_user()
    items = Item.query.filter_by(user_id=user.id).order_by(Item.expiry_date.asc().nullslast()).all()
    enriched = [(item, *status_for(item.expiry_date)) for item in items]
    return render_template("dashboard.html", user=user, items=enriched, count=len(items), limit=PLANS[user.plan]["limit"], categories=CATEGORIES)


@app.route("/item/new", methods=["GET", "POST"])
@login_required
def new_item():
    user = current_user()
    if Item.query.filter_by(user_id=user.id).count() >= PLANS[user.plan]["limit"]:
        flash("وصلت إلى حد الباقة. قم بالترقية لإضافة المزيد.", "err")
        return redirect(url_for("pricing"))
    if request.method == "POST":
        upload = request.files.get("attachment")
        attachment_name = attachment_mime = None
        attachment_data = None
        if upload and upload.filename:
            ext = upload.filename.rsplit(".", 1)[-1].lower() if "." in upload.filename else ""
            if ext not in ATTACHMENT_TYPES:
                flash("الملفات المسموحة: JPG وPNG وPDF", "err")
                return redirect(request.url)
            attachment_data = upload.read()
            if len(attachment_data) > 4 * 1024 * 1024:
                flash("حجم الملف يجب ألا يتجاوز 4MB", "err")
                return redirect(request.url)
            attachment_name = upload.filename[:255]
            attachment_mime = ATTACHMENT_TYPES[ext]
        try:
            fields = item_fields(request.form)
        except ValueError as exc:
            flash(str(exc), "err")
            return redirect(request.url)
        item = Item(
            user_id=user.id,
            **fields,
            attachment_name=attachment_name,
            attachment_mime=attachment_mime,
            attachment_data=attachment_data,
        )
        db.session.add(item)
        db.session.commit()
        flash("تم حفظ العنصر", "ok")
        return redirect(url_for("dashboard"))
    return render_template("item_form.html", categories=CATEGORIES, item=None)


@app.route("/item/<item_id>")
@login_required
def view_item(item_id):
    item = Item.query.filter_by(id=item_id, user_id=current_user().id).first_or_404()
    return render_template("item_view.html", item=item, status=status_for(item.expiry_date), categories=CATEGORIES)


@app.route("/item/<item_id>/edit", methods=["GET", "POST"])
@login_required
def edit_item(item_id):
    item = Item.query.filter_by(id=item_id, user_id=current_user().id).first_or_404()
    if request.method == "POST":
        try:
            fields = item_fields(request.form)
        except ValueError as exc:
            flash(str(exc), "err")
            return redirect(request.url)
        for name, value in fields.items():
            setattr(item, name, value)
        db.session.commit()
        flash("تم تحديث العنصر", "ok")
        return redirect(url_for("view_item", item_id=item.id))
    return render_template("item_form.html", categories=CATEGORIES, item=item)


@app.route("/item/<item_id>/delete", methods=["POST"])
@login_required
def delete_item(item_id):
    item = Item.query.filter_by(id=item_id, user_id=current_user().id).first_or_404()
    db.session.delete(item)
    db.session.commit()
    flash("تم حذف العنصر", "ok")
    return redirect(url_for("dashboard"))


@app.route("/attachment/<item_id>")
@login_required
def attachment(item_id):
    item = Item.query.filter_by(id=item_id, user_id=current_user().id).first_or_404()
    if not item.attachment_data:
        abort(404)
    return send_file(BytesIO(item.attachment_data), mimetype=item.attachment_mime, download_name=item.attachment_name or "attachment", as_attachment=False)


@app.route("/pricing")
def pricing():
    return render_template("pricing.html", plans=PLANS)


@app.route("/subscribe/<plan>", methods=["POST"])
@login_required
def subscribe(plan):
    if plan not in {"personal", "family"}:
        abort(400)
    user = current_user()
    order = Order(user_id=user.id, plan=plan, amount=PLANS[plan]["price"])
    db.session.add(order)
    db.session.commit()
    tap = tap_config()
    paypal = paypal_config()
    return render_template(
        "payment.html",
        plan=PLANS[plan],
        order=order,
        tap_enabled=tap["enabled"],
        paypal_enabled=paypal["enabled"],
        paypal_price=paypal_amount(order) if paypal["enabled"] else None,
        manual_enabled=bool_setting("manual_payment_enabled", "1"),
        payment_title=get_setting("payment_title", "تحويل بنكي أو رابط دفع"),
        payment_instructions=get_setting("payment_instructions", "تواصل مع الدعم لإتمام الدفع."),
    )


@app.route("/pay/tap/<order_id>", methods=["POST"])
@login_required
def pay_tap(order_id):
    order = Order.query.filter_by(id=order_id, user_id=current_user().id).first_or_404()
    if order.status == "paid":
        flash("هذا الاشتراك مدفوع مسبقًا", "ok")
        return redirect(url_for("dashboard"))
    cfg = tap_config()
    if not cfg["enabled"]:
        flash("الدفع بالبطاقة غير مفعّل بعد", "err")
        return redirect(url_for("pricing"))
    user = current_user()
    payload = {
        "amount": float(Decimal(str(order.amount)).quantize(Decimal("0.001"))),
        "currency": "OMR",
        "customer_initiated": True,
        "threeDSecure": True,
        "save_card": False,
        "description": f"اشتراك ذكّرني - {PLANS[order.plan]['name']}",
        "metadata": {"order_id": order.id, "user_id": user.id, "plan": order.plan},
        "reference": {"transaction": order.id, "order": order.id},
        "customer": {"first_name": user.name[:40] or "Customer", "email": user.email},
        "source": {"id": "src_all"},
        "post": {"url": url_for("tap_webhook", _external=True)},
        "redirect": {"url": url_for("tap_return", _external=True)},
    }
    if cfg["merchant_id"]:
        payload["merchant"] = {"id": cfg["merchant_id"]}
    try:
        response = requests.post(
            "https://api.tap.company/v2/charges/",
            headers=tap_headers(),
            json=payload,
            timeout=30,
        )
        response.raise_for_status()
        data = response.json()
        charge_id = data.get("id")
        if not charge_id:
            raise RuntimeError("لم تُرجع Tap رقم العملية")
        order.reference = f"tap:{charge_id}"
        order.status = "processing"
        db.session.commit()
        if verify_tap_charge(order, data):
            activate_paid_order(order, f"tap:{charge_id}")
            flash("تم الدفع وتفعيل الاشتراك", "ok")
            return redirect(url_for("dashboard"))
        payment_url = (data.get("transaction") or {}).get("url")
        if not payment_url:
            raise RuntimeError(data.get("response", {}).get("message") or "لم يصل رابط الدفع")
        return redirect(payment_url)
    except Exception as exc:
        db.session.rollback()
        flash(f"تعذر بدء الدفع: {exc}", "err")
        return redirect(url_for("pricing"))


@app.route("/payment/tap/return")
@login_required
def tap_return():
    charge_id = request.args.get("tap_id", "").strip()
    if not charge_id:
        flash("لم يصل رقم عملية Tap", "err")
        return redirect(url_for("dashboard"))
    order = Order.query.filter_by(reference=f"tap:{charge_id}", user_id=current_user().id).first()
    if not order:
        flash("لم يتم العثور على طلب الاشتراك", "err")
        return redirect(url_for("dashboard"))
    try:
        charge = tap_retrieve_charge(charge_id)
        if verify_tap_charge(order, charge):
            activate_paid_order(order, f"tap:{charge_id}")
            flash("تم الدفع وتفعيل الاشتراك تلقائيًا", "ok")
        else:
            mark_order_failed(order, f"tap:{charge_id}")
            flash(f"لم يكتمل الدفع. الحالة: {charge.get('status', 'غير معروفة')}", "err")
    except Exception as exc:
        flash(f"تعذر التحقق من الدفع: {exc}", "err")
    return redirect(url_for("dashboard"))


@app.route("/webhooks/tap", methods=["POST"])
@csrf.exempt
def tap_webhook():
    payload = request.get_json(silent=True) or {}
    charge_id = str(payload.get("id") or "").strip()
    if not charge_id:
        return {"ok": False, "error": "missing charge id"}, 400
    order = Order.query.filter_by(reference=f"tap:{charge_id}").first()
    if not order:
        return {"ok": True, "ignored": "unknown order"}
    try:
        charge = tap_retrieve_charge(charge_id)
        if verify_tap_charge(order, charge):
            activate_paid_order(order, f"tap:{charge_id}")
        elif charge.get("status") in {"DECLINED", "CANCELLED", "FAILED", "RESTRICTED"}:
            mark_order_failed(order, f"tap:{charge_id}")
        return {"ok": True}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}, 500


@app.route("/pay/paypal/<order_id>", methods=["POST"])
@login_required
def pay_paypal(order_id):
    order = Order.query.filter_by(id=order_id, user_id=current_user().id).first_or_404()
    if order.status == "paid":
        flash("هذا الاشتراك مدفوع مسبقًا", "ok")
        return redirect(url_for("dashboard"))
    if not paypal_config()["enabled"]:
        flash("PayPal غير مفعّل بعد", "err")
        return redirect(url_for("pricing"))
    value = f"{paypal_amount(order):.2f}"
    payload = {
        "intent": "CAPTURE",
        "purchase_units": [{
            "reference_id": order.id,
            "custom_id": order.id,
            "invoice_id": f"dhakkirni-{order.id}",
            "description": f"Dhakkirni subscription - {order.plan}",
            "amount": {"currency_code": "USD", "value": value},
        }],
        "application_context": {
            "brand_name": "Dhakkirni",
            "locale": "ar-SA",
            "landing_page": "LOGIN",
            "shipping_preference": "NO_SHIPPING",
            "user_action": "PAY_NOW",
            "return_url": url_for("paypal_return", _external=True),
            "cancel_url": url_for("paypal_cancel", order_id=order.id, _external=True),
        },
    }
    try:
        data = paypal_request("POST", "/v2/checkout/orders", json_body=payload, request_id=order.id)
        paypal_id = data.get("id")
        approval = next((link.get("href") for link in data.get("links", []) if link.get("rel") in {"approve", "payer-action"}), None)
        if not paypal_id or not approval:
            raise RuntimeError("لم يصل رابط موافقة PayPal")
        order.reference = f"paypal:{paypal_id}"
        order.status = "processing"
        db.session.commit()
        return redirect(approval)
    except Exception as exc:
        db.session.rollback()
        flash(f"تعذر بدء PayPal: {exc}", "err")
        return redirect(url_for("pricing"))


@app.route("/payment/paypal/return")
@login_required
def paypal_return():
    paypal_id = request.args.get("token", "").strip()
    order = Order.query.filter_by(reference=f"paypal:{paypal_id}", user_id=current_user().id).first()
    if not paypal_id or not order:
        flash("لم يتم العثور على عملية PayPal", "err")
        return redirect(url_for("dashboard"))
    try:
        data = paypal_request("POST", f"/v2/checkout/orders/{paypal_id}/capture", json_body={}, request_id=f"capture-{order.id}")
        if verify_paypal_order(order, data):
            capture_id = (((data.get("purchase_units") or [{}])[0].get("payments") or {}).get("captures") or [{}])[0].get("id", paypal_id)
            activate_paid_order(order, f"paypal:{capture_id}")
            flash("تم الدفع عبر PayPal وتفعيل الاشتراك", "ok")
        else:
            mark_order_failed(order, f"paypal:{paypal_id}")
            flash(f"لم يكتمل دفع PayPal. الحالة: {data.get('status', 'غير معروفة')}", "err")
    except Exception as exc:
        flash(f"تعذر تأكيد PayPal: {exc}", "err")
    return redirect(url_for("dashboard"))


@app.route("/payment/paypal/cancel/<order_id>")
@login_required
def paypal_cancel(order_id):
    order = Order.query.filter_by(id=order_id, user_id=current_user().id).first_or_404()
    if order.status != "paid":
        order.status = "cancelled"
        db.session.commit()
    flash("تم إلغاء عملية PayPal", "err")
    return redirect(url_for("pricing"))


@app.route("/webhooks/paypal", methods=["POST"])
@csrf.exempt
def paypal_webhook():
    cfg = paypal_config()
    event = request.get_json(silent=True) or {}
    if not cfg["enabled"] or not cfg["webhook_id"]:
        return {"ok": True, "ignored": "webhook verification not configured"}
    try:
        verification = paypal_request(
            "POST",
            "/v1/notifications/verify-webhook-signature",
            json_body={
                "auth_algo": request.headers.get("PAYPAL-AUTH-ALGO"),
                "cert_url": request.headers.get("PAYPAL-CERT-URL"),
                "transmission_id": request.headers.get("PAYPAL-TRANSMISSION-ID"),
                "transmission_sig": request.headers.get("PAYPAL-TRANSMISSION-SIG"),
                "transmission_time": request.headers.get("PAYPAL-TRANSMISSION-TIME"),
                "webhook_id": cfg["webhook_id"],
                "webhook_event": event,
            },
        )
        if verification.get("verification_status") != "SUCCESS":
            return {"ok": False, "error": "invalid signature"}, 400
        if event.get("event_type") == "PAYMENT.CAPTURE.COMPLETED":
            related = ((event.get("resource") or {}).get("supplementary_data") or {}).get("related_ids") or {}
            paypal_id = related.get("order_id")
            order = Order.query.filter_by(reference=f"paypal:{paypal_id}").first() if paypal_id else None
            if order:
                details = paypal_request("GET", f"/v2/checkout/orders/{paypal_id}")
                if verify_paypal_order(order, details):
                    capture_id = (event.get("resource") or {}).get("id", paypal_id)
                    activate_paid_order(order, f"paypal:{capture_id}")
        return {"ok": True}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}, 500


@app.route("/payment-proof/<order_id>", methods=["POST"])
@login_required
def payment_proof(order_id):
    order = Order.query.filter_by(id=order_id, user_id=current_user().id).first_or_404()
    if not bool_setting("manual_payment_enabled", "1"):
        abort(403)
    # Only a waiting order can take a transfer reference. A paid order must never
    # go back to pending, or one payment could renew the plan again and again.
    if order.status != "pending":
        flash("لا يمكن تعديل هذا الطلب. ابدأ طلبًا جديدًا.", "err")
        return redirect(url_for("dashboard"))
    reference = request.form.get("reference", "").strip()[:200]
    if not reference or reference.lower().startswith(("tap:", "paypal:")):
        flash("اكتب رقم التحويل الصحيح", "err")
        return redirect(url_for("pricing"))
    order.reference = reference
    db.session.commit()
    flash("تم إرسال طلب التفعيل", "ok")
    return redirect(url_for("dashboard"))


@app.route("/admin")
@admin_required
def admin():
    return render_template("admin.html", orders=Order.query.order_by(Order.created_at.desc()).all(), users=User.query.order_by(User.created_at.desc()).all())


@app.route("/admin/activate/<order_id>", methods=["POST"])
@admin_required
def activate_order(order_id):
    order = db.session.get(Order, order_id)
    if not order:
        abort(404)
    if order.status in {"pending", "processing"}:
        activate_paid_order(order, order.reference or f"manual:{order.id}")
    return redirect(url_for("admin"))


@app.route("/admin/reject/<order_id>", methods=["POST"])
@admin_required
def reject_order(order_id):
    order = db.session.get(Order, order_id)
    if not order:
        abort(404)
    if order.status != "paid":
        order.status = "rejected"
        db.session.commit()
    return redirect(url_for("admin"))


@app.route("/admin/settings", methods=["GET", "POST"])
@admin_required
def admin_settings():
    if request.method == "POST":
        set_setting("payment_title", request.form.get("payment_title", "").strip())
        set_setting("payment_instructions", request.form.get("payment_instructions", "").strip())
        set_setting("manual_payment_enabled", "1" if request.form.get("manual_payment_enabled") == "on" else "0")
        set_setting("tap_enabled", "1" if request.form.get("tap_enabled") == "on" else "0")
        set_setting("tap_merchant_id", request.form.get("tap_merchant_id", "").strip())
        tap_secret = request.form.get("tap_secret_key", "")
        if tap_secret:
            set_setting("tap_secret_key_enc", encrypt_secret(tap_secret.strip()))
        set_setting("paypal_enabled", "1" if request.form.get("paypal_enabled") == "on" else "0")
        set_setting("paypal_mode", request.form.get("paypal_mode", "sandbox").strip())
        set_setting("paypal_client_id", request.form.get("paypal_client_id", "").strip())
        set_setting("paypal_webhook_id", request.form.get("paypal_webhook_id", "").strip())
        set_setting("paypal_omr_rate", request.form.get("paypal_omr_rate", "2.60").strip() or "2.60")
        paypal_secret = request.form.get("paypal_client_secret", "")
        if paypal_secret:
            set_setting("paypal_client_secret_enc", encrypt_secret(paypal_secret.strip()))
        set_setting("email_enabled", "1" if request.form.get("email_enabled") == "on" else "0")
        set_setting("smtp_host", request.form.get("smtp_host", "").strip())
        set_setting("smtp_port", request.form.get("smtp_port", "587").strip() or "587")
        set_setting("smtp_user", request.form.get("smtp_user", "").strip())
        set_setting("smtp_sender_email", request.form.get("smtp_sender_email", "").strip())
        set_setting("smtp_sender_name", request.form.get("smtp_sender_name", "ذكّرني").strip())
        password = request.form.get("smtp_password", "")
        if password:
            set_setting("smtp_password_enc", encrypt_secret(password))
        db.session.commit()
        flash("تم حفظ الإعدادات", "ok")
        return redirect(url_for("admin_settings"))
    return render_template("settings.html", settings={
        "payment_title": get_setting("payment_title", "تحويل بنكي أو رابط دفع"),
        "payment_instructions": get_setting("payment_instructions", "تواصل مع الدعم لإتمام الدفع."),
        "manual_payment_enabled": bool_setting("manual_payment_enabled", "1"),
        "tap_enabled": tap_config()["enabled"],
        "tap_merchant_id": config_value("TAP_MERCHANT_ID", "tap_merchant_id"),
        "tap_has_secret": bool(config_secret("TAP_SECRET_KEY", "tap_secret_key_enc")),
        "paypal_enabled": paypal_config()["enabled"],
        "paypal_mode": paypal_config()["mode"],
        "paypal_client_id": config_value("PAYPAL_CLIENT_ID", "paypal_client_id"),
        "paypal_has_secret": bool(config_secret("PAYPAL_CLIENT_SECRET", "paypal_client_secret_enc")),
        "paypal_webhook_id": config_value("PAYPAL_WEBHOOK_ID", "paypal_webhook_id"),
        "paypal_omr_rate": str(paypal_config()["omr_rate"]),
        "email_enabled": get_setting("email_enabled", "0") == "1",
        "smtp_host": get_setting("smtp_host"),
        "smtp_port": get_setting("smtp_port", "587"),
        "smtp_user": get_setting("smtp_user"),
        "smtp_sender_email": get_setting("smtp_sender_email"),
        "smtp_sender_name": get_setting("smtp_sender_name", "ذكّرني"),
        "last_notification_run": get_setting("last_notification_run", "لم يتم بعد"),
    })


@app.route("/admin/test-email", methods=["POST"])
@admin_required
def test_email():
    try:
        send_email(current_user().email, "اختبار ذكّرني", "تم إعداد تنبيهات البريد بنجاح.")
        flash("تم إرسال رسالة اختبار إلى بريد الإدارة", "ok")
    except Exception as exc:
        flash(f"فشل الإرسال: {exc}", "err")
    return redirect(url_for("admin_settings"))


@app.route("/admin/run-notifications", methods=["POST"])
@admin_required
def admin_run_notifications():
    result = run_due_notifications()
    if result["errors"] and result["errors"] != ["email_disabled"]:
        flash(f"أُرسل {result['sent']}، وحدثت {len(result['errors'])} أخطاء", "err")
    else:
        flash(f"أُرسل {result['sent']} تنبيهًا", "ok")
    return redirect(url_for("admin_settings"))


@app.route("/cron/notifications")
@csrf.exempt
def cron_notifications():
    secret = os.getenv("CRON_SECRET", "")
    if not secret or not hmac.compare_digest(request.args.get("token", "").encode(), secret.encode()):
        abort(403)
    return run_due_notifications()


@app.route("/robots.txt")
@csrf.exempt
def robots_txt():
    site_url = (os.getenv("SITE_URL") or request.url_root).rstrip("/")
    body = f"""User-agent: *
Allow: /
Disallow: /dashboard
Disallow: /admin
Disallow: /item/
Disallow: /attachment/
Disallow: /payment/
Disallow: /pay/
Disallow: /webhooks/
Disallow: /cron/
Sitemap: {site_url}/sitemap.xml
"""
    return Response(body, mimetype="text/plain")


@app.route("/sitemap.xml")
@csrf.exempt
def sitemap_xml():
    site_url = (os.getenv("SITE_URL") or request.url_root).rstrip("/")
    pages = [
        ("/", "1.0", "weekly"),
        ("/pricing", "0.8", "monthly"),
        ("/privacy", "0.3", "yearly"),
        ("/terms", "0.3", "yearly"),
    ]
    urls = "".join(
        f"<url><loc>{site_url}{path}</loc><changefreq>{freq}</changefreq><priority>{priority}</priority></url>"
        for path, priority, freq in pages
    )
    xml = f'<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{urls}</urlset>'
    return Response(xml, mimetype="application/xml")


@app.route("/health")
def health():
    try:
        db.session.execute(db.text("SELECT 1"))
        return {"status": "ok", "database": "ok"}
    except Exception as exc:
        return {"status": "error", "database": str(exc)}, 500


@app.route("/privacy")
def privacy():
    return render_template("legal.html", title="سياسة الخصوصية", kind="privacy")


@app.route("/terms")
def terms():
    return render_template("legal.html", title="شروط الاستخدام", kind="terms")


with app.app_context():
    db.create_all()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "5050")), debug=os.getenv("DEBUG", "0") == "1")
