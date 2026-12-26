# Dhakkirni

Dhakkirni (Arabic: ذكّرني, "remind me") is an Arabic web app that keeps track of things that expire: warranties, documents, insurance, subscriptions and installments. It sends an email before each one runs out.

## What it does

- Create an account and add items with dates, notes and a photo or PDF
- See what is expired, urgent or safe on one dashboard
- Get email reminders at the time you choose, then 7 days before, 1 day before and on the day
- Upgrade to a paid plan by card (Tap), PayPal or bank transfer
- Manage orders, payment keys and email settings from an admin page

## Built with

Python, Flask, SQLAlchemy, and SQLite or PostgreSQL. Built with AI-assisted coding.

## Run it on your computer

You need Python 3.12 or newer.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
ADMIN_EMAIL=admin@example.com SECRET_KEY=change-me python app.py
```

Open http://localhost:5050. Register with the `ADMIN_EMAIL` address first: that account sees the admin page at `/admin`. The app does not verify email addresses, so do this before you share the link with anyone.

## Tests

```bash
pip install pytest
python -m pytest
```

The tests cover accounts, items, privacy between users, plan limits, reminders and payments. Payments are tested with fake gateway answers, not with real Tap or PayPal accounts.

## Settings

| Variable | What it is for |
|---|---|
| `SECRET_KEY` | Signs sessions and encrypts saved payment keys. Keep it the same between restarts. |
| `ADMIN_EMAIL` | The account that sees the admin page. Leave it empty for no admin. |
| `DATABASE_URL` | PostgreSQL address. SQLite is used when it is empty. |
| `CRON_SECRET` | Protects the daily reminder link `/cron/notifications`. |
| `COOKIE_SECURE` | Set to `1` when the site runs on HTTPS. |

Setup guides in Arabic: [payments](docs/payments-setup-ar.md) and [Google](docs/google-setup-ar.md).
