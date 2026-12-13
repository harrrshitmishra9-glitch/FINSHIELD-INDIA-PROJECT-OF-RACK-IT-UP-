import os
import re
import io
import csv
import json
import time
import math
import sqlite3
import hashlib
import threading
import ipaddress
import json as _json
from datetime import datetime, date
from functools import wraps

import pandas as pd
import yfinance as yf
from flask import Flask, jsonify, request, render_template, Response, make_response, g

app = Flask(__name__, template_folder="templates")
app.config["JSON_SORT_KEYS"] = False

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "finshield.db")
DB_LOCK = threading.RLock()
STATE_LOCK = threading.RLock()

STATE = {
    "crash_mode": False,
    "requests": 0,
    "started": time.time(),
    "nodes": 2,
    "last_alerts": [],
    "blocked_ips": {},
    "request_times": [],
    "cost_saved": 0.0,
}
DEFAULT_WATCHLIST = ["RELIANCE.NS", "TCS.NS", "INFY.NS", "HDFCBANK.NS", "^NSEI", "^BSESN"]


# ----------------------------- DATABASE ---------------------------------

def db():
    conn = sqlite3.connect(DB_PATH, timeout=20)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db():
    with DB_LOCK, db() as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS audit (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            category TEXT NOT NULL,
            action TEXT NOT NULL,
            subject TEXT,
            risk TEXT,
            score REAL,
            details TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS watchlist (
            ticker TEXT PRIMARY KEY,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS ledger (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            branch TEXT NOT NULL,
            kind TEXT NOT NULL,
            description TEXT,
            amount REAL NOT NULL,
            reference TEXT
        );
        CREATE TABLE IF NOT EXISTS invoices (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            invoice_no TEXT UNIQUE,
            customer TEXT,
            gstin TEXT,
            taxable REAL NOT NULL,
            tax REAL NOT NULL,
            total REAL NOT NULL,
            status TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS portfolio (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ticker TEXT NOT NULL UNIQUE,
            buy_price REAL NOT NULL,
            quantity REAL NOT NULL,
            sector TEXT DEFAULT 'Other'
        );
        """)
        for ticker in DEFAULT_WATCHLIST:
            con.execute(
                "INSERT OR IGNORE INTO watchlist(ticker,created_at) VALUES(?,?)",
                (ticker, now())
            )


def now():
    return datetime.now().astimezone().isoformat(timespec="seconds")


def audit(category, action, subject="", risk="", score=None, details=None):
    payload = json.dumps(details or {}, ensure_ascii=False, default=str)
    with DB_LOCK, db() as con:
        con.execute(
            """INSERT INTO audit(created_at,category,action,subject,risk,score,details)
               VALUES(?,?,?,?,?,?,?)""",
            (now(), category, action, str(subject)[:200], str(risk)[:30],
             score, payload)
        )


def rows(sql, params=()):
    with DB_LOCK, db() as con:
        return [dict(r) for r in con.execute(sql, params).fetchall()]


def number(value, name, minimum=None, maximum=None):
    try:
        n = float(value)
    except (TypeError, ValueError):
        raise ValueError(f"{name} must be a number")
    if not math.isfinite(n):
        raise ValueError(f"{name} must be finite")
    if minimum is not None and n < minimum:
        raise ValueError(f"{name} must be at least {minimum}")
    if maximum is not None and n > maximum:
        raise ValueError(f"{name} must be no more than {maximum}")
    return n


def clean_ticker(ticker):
    ticker = str(ticker or "").strip().upper()
    if not re.fullmatch(r"[A-Z0-9^._=-]{1,30}", ticker):
        raise ValueError("Invalid ticker format")
    if ticker.startswith("^"):
        if ticker not in ("^NSEI", "^BSESN"):
            raise ValueError("Only ^NSEI and ^BSESN index symbols are supported")
    elif not ticker.endswith((".NS", ".BO")):
        raise ValueError("Use an NSE .NS or BSE .BO ticker")
    return ticker


def market_quote(ticker):
    ticker = clean_ticker(ticker)
    obj = yf.Ticker(ticker)
    hist = obj.history(period="1d", interval="1m", auto_adjust=False)
    if hist.empty:
        hist = obj.history(period="5d", interval="1d", auto_adjust=False)
    if hist.empty:
        raise ValueError(f"No Yahoo Finance data returned for {ticker}")
    latest = hist.iloc[-1]
    info = {}
    try:
        info = obj.fast_info or {}
    except Exception:
        pass
    price = float(latest["Close"])
    previous = None
    try:
        daily = obj.history(period="5d", interval="1d")
        if len(daily) >= 2:
            previous = float(daily["Close"].iloc[-2])
    except Exception:
        pass
    if not previous:
        previous = float(info.get("previous_close") or price)
    change = price - previous
    return {
        "ticker": ticker,
        "price": round(price, 2),
        "previous_close": round(previous, 2),
        "change": round(change, 2),
        "change_pct": round(change / previous * 100, 2) if previous else 0,
        "day_high": round(float(latest.get("High", price)), 2),
        "day_low": round(float(latest.get("Low", price)), 2),
        "volume": int(latest.get("Volume", 0) or 0),
        "currency": "INR",
        "timestamp": str(hist.index[-1]),
        "data_source": "Yahoo Finance; may be delayed",
    }


def ticker_history(ticker, period="1mo", interval="1d"):
    ticker = clean_ticker(ticker)
    allowed_periods = {"1d", "5d", "1mo", "3mo", "6mo", "1y"}
    allowed_intervals = {"1m", "5m", "15m", "30m", "60m", "1d", "1wk"}
    if period not in allowed_periods or interval not in allowed_intervals:
        raise ValueError("Unsupported chart period or interval")
    hist = yf.Ticker(ticker).history(period=period, interval=interval)
    if hist.empty:
        raise ValueError(f"No chart data returned for {ticker}")
    return [{
        "time": idx.strftime("%Y-%m-%d %H:%M"),
        "open": round(float(r.Open), 2),
        "high": round(float(r.High), 2),
        "low": round(float(r.Low), 2),
        "close": round(float(r.Close), 2),
        "volume": int(r.Volume or 0),
    } for idx, r in hist.tail(500).iterrows()]


# ----------------------------- FINANCIAL ENGINES ------------------------

RED_FLAG_TERMS = {
    "guaranteed profit": 20, "risk free": 20, "inside information": 20,
    "insider tip": 18, "operator": 15, "pump": 18, "dump": 18,
    "upper circuit": 10, "multibagger": 10, "100% return": 12,
    "secret tip": 15, "buy before announcement": 20, "telegram": 8,
    "whatsapp group": 8, "coordinate buying": 20, "fake news": 20,
    "confidential results": 15, "no loss": 20, "double your money": 20,
}


def forensic_scan(text, volume_spike=0):
    message = str(text or "")[:12000]
    lower = message.lower()
    flags = []
    score = 5
    for term, points in RED_FLAG_TERMS.items():
        if term in lower:
            score += points
            flags.append({"flag": term, "points": points})
    spike = number(volume_spike or 0, "volume_spike", 0, 100000)
    if spike >= 500:
        score += 45
        flags.append({"flag": "Volume is at least 500% above baseline", "points": 45})
    elif spike >= 300:
        score += 35
        flags.append({"flag": "Volume is at least 300% above baseline", "points": 35})
    elif spike >= 150:
        score += 20
        flags.append({"flag": "Elevated trading volume", "points": 20})
    elif spike >= 75:
        score += 10
        flags.append({"flag": "Moderately elevated trading volume", "points": 10})
    if re.search(r"\b(act now|last chance|urgent|today only)\b", lower):
        score += 8
        flags.append({"flag": "High-pressure urgency language", "points": 8})
    score = min(100, score)
    level = "CRITICAL" if score >= 70 else "HIGH" if score >= 35 else "LOW"
    return {
        "score": score, "risk": level, "flags": flags,
        "assessment": (
            "Multiple manipulation-style indicators detected; escalate for human review."
            if level == "CRITICAL" else
            "Potential red flags detected; verify independently."
            if level == "HIGH" else
            "Few rule-based indicators detected. This is not proof of legitimacy."
        ),
        "disclaimer": "Rule-based screening only; not an official SEBI finding or proof of misconduct."
    }


def altman_z(working_capital, retained_earnings, ebit, market_equity,
             total_liabilities, sales, total_assets):
    assets = number(total_assets, "total_assets", 0.01)
    liabilities = number(total_liabilities, "total_liabilities", 0.01)
    wc = number(working_capital, "working_capital")
    re = number(retained_earnings, "retained_earnings")
    ebit = number(ebit, "ebit")
    equity = number(market_equity, "market_equity", 0)
    sales = number(sales, "sales", 0)
    z = (1.2 * wc / assets + 1.4 * re / assets +
         3.3 * ebit / assets + 0.6 * equity / liabilities +
         1.0 * sales / assets)
    zone = "Distress zone" if z < 1.81 else "Grey zone" if z < 2.99 else "Safe zone"
    return {"z_score": round(z, 3), "zone": zone,
            "note": "Traditional Altman Z-score; applicability varies by company type and accounting basis."}


def gst_calculation(amount, rate, interstate=False, inclusive=False):
    amount = number(amount, "amount", 0)
    rate = number(rate, "GST rate", 0, 100)
    if inclusive:
        taxable = amount / (1 + rate / 100)
        tax = amount - taxable
    else:
        taxable = amount
        tax = amount * rate / 100
    return {
        "taxable": round(taxable, 2), "tax": round(tax, 2),
        "cgst": 0 if interstate else round(tax / 2, 2),
        "sgst": 0 if interstate else round(tax / 2, 2),
        "igst": round(tax, 2) if interstate else 0,
        "total": round(taxable + tax, 2),
    }


def gstin_valid(gstin):
    gstin = str(gstin or "").strip().upper()
    if not re.fullmatch(r"\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]", gstin):
        return False
    chars = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    factor, total = 2, 0
    for char in reversed(gstin[:-1]):
        product = chars.index(char) * factor
        total += product // 36 + product % 36
        factor = 1 if factor == 2 else 2
    check = chars[(36 - total % 36) % 36]
    return check == gstin[-1]


def emi(principal, annual_rate, months):
    p = number(principal, "principal", 0)
    rate = number(annual_rate, "annual_rate", 0) / 1200
    n = int(number(months, "months", 1, 600))
    payment = p / n if rate == 0 else p * rate * (1 + rate) ** n / ((1 + rate) ** n - 1)
    return {"monthly_emi": round(payment, 2), "total_payment": round(payment * n, 2),
            "total_interest": round(payment * n - p, 2)}


def sip(monthly, annual_return, years, step_up=0):
    m = number(monthly, "monthly_investment", 0)
    rate = number(annual_return, "annual_return", -99, 100) / 1200
    years = number(years, "years", 1, 80)
    step = number(step_up, "step_up", 0, 100) / 100
    total, corpus, contribution = 0.0, 0.0, m
    for month in range(int(years * 12)):
        if month and month % 12 == 0:
            contribution *= 1 + step
        corpus = corpus * (1 + rate) + contribution
        total += contribution
    return {"invested": round(total, 2), "estimated_value": round(corpus, 2),
            "estimated_gain": round(corpus - total, 2)}


def risk_position(capital, risk_pct, entry, stop):
    capital = number(capital, "capital", 0)
    risk_pct = number(risk_pct, "risk_pct", 0.01, 100)
    entry = number(entry, "entry", 0.01)
    stop = number(stop, "stop", 0)
    distance = abs(entry - stop)
    if distance == 0:
        raise ValueError("Entry and stop-loss must differ")
    risk_money = capital * risk_pct / 100
    qty = math.floor(risk_money / distance)
    return {"risk_amount": round(risk_money, 2), "quantity": qty,
            "position_value": round(qty * entry, 2)}


def pii_scan(text):
    value = str(text or "")[:20000]
    patterns = {
        "PAN": r"\b[A-Z]{5}[0-9]{4}[A-Z]\b",
        "AADHAAR": r"\b[2-9][0-9]{11}\b",
        "PHONE": r"(?<!\d)(?:\+91[- ]?)?[6-9]\d{9}(?!\d)",
        "UPI": r"\b[A-Za-z0-9._-]{2,}@[A-Za-z]{2,}\b",
    }
    found = {}
    masked = value
    for label, pattern in patterns.items():
        matches = re.findall(pattern, value, flags=re.I)
        found[label] = len(matches)
        masked = re.sub(pattern, f"[MASKED_{label}]", masked, flags=re.I)
    return {"detected": found, "masked_text": masked,
            "blocked": sum(found.values()) > 0}


def scam_check(text):
    value = str(text or "")[:10000].lower()
    terms = ["guaranteed returns", "double money", "send otp", "share otp",
             "sebi approved", "pay processing fee", "unlock account",
             "urgent kyc", "remote access", "screen sharing", "seed phrase"]
    hits = [term for term in terms if term in value]
    return {"risk": "HIGH" if len(hits) >= 2 else "MEDIUM" if hits else "UNDETERMINED",
            "indicators": hits,
            "note": "This text scanner cannot authenticate an app, notice, broker, URL or SEBI registration."}


# -------------------------- FIREBASE API AUTH -----------------------------
# Every /api/* route requires a valid Firebase ID token in the Authorization header.
# Configure either GOOGLE_APPLICATION_CREDENTIALS (path to service-account JSON)
# or FIREBASE_SERVICE_ACCOUNT_JSON (the JSON content stored as a server secret).
_FIREBASE_ADMIN_APP = None
_FIREBASE_ADMIN_LOCK = threading.Lock()


def firebase_admin_app():
    global _FIREBASE_ADMIN_APP
    if _FIREBASE_ADMIN_APP is not None:
        return _FIREBASE_ADMIN_APP
    with _FIREBASE_ADMIN_LOCK:
        if _FIREBASE_ADMIN_APP is not None:
            return _FIREBASE_ADMIN_APP
        try:
            import firebase_admin
            from firebase_admin import credentials
            if firebase_admin._apps:
                _FIREBASE_ADMIN_APP = firebase_admin.get_app()
                return _FIREBASE_ADMIN_APP
            service_json = os.environ.get("FIREBASE_SERVICE_ACCOUNT_JSON", "").strip()
            if service_json:
                credential = credentials.Certificate(_json.loads(service_json))
            else:
                credential_path = os.environ.get("GOOGLE_APPLICATION_CREDENTIALS", "").strip()
                if not credential_path:
                    raise RuntimeError(
                        "Firebase Admin is not configured. Set GOOGLE_APPLICATION_CREDENTIALS "
                        "or FIREBASE_SERVICE_ACCOUNT_JSON on the server."
                    )
                credential = credentials.Certificate(credential_path)
            _FIREBASE_ADMIN_APP = firebase_admin.initialize_app(credential)
            return _FIREBASE_ADMIN_APP
        except Exception as exc:
            app.logger.error("Firebase Admin initialization failed: %s", exc)
            raise RuntimeError("Firebase Admin authentication is not configured correctly") from exc


@app.before_request
def require_firebase_api_auth():
    if not request.path.startswith("/api/"):
        return None
    header = request.headers.get("Authorization", "")
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        return jsonify({"ok": False, "error": "Authentication required. Sign in and send a Firebase ID token."}), 401
    try:
        import firebase_admin
        from firebase_admin import auth as firebase_auth
        decoded = firebase_auth.verify_id_token(token.strip(), app=firebase_admin_app(), check_revoked=True)
        g.firebase_user = decoded
    except RuntimeError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 503
    except Exception:
        return jsonify({"ok": False, "error": "Invalid or expired Firebase ID token. Please sign in again."}), 401
    return None


# ----------------------------- HTTP GUARDS -------------------------------

@app.before_request
def count_request():
    with STATE_LOCK:
        STATE["requests"] += 1
        STATE["request_times"].append(time.time())
        STATE["request_times"] = [t for t in STATE["request_times"] if time.time() - t <= 10]


@app.after_request
def secure_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Cache-Control"] = "no-store"
    return response


@app.errorhandler(ValueError)
def value_error(error):
    return jsonify({"ok": False, "error": str(error)}), 400


@app.errorhandler(Exception)
def server_error(error):
    app.logger.exception("Unhandled application error")
    return jsonify({"ok": False, "error": "Internal server error"}), 500


def body():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise ValueError("Send a JSON object")
    return data


def endpoint(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        try:
            return jsonify({"ok": True, "data": fn(*args, **kwargs)})
        except ValueError:
            raise
        except Exception as exc:
            app.logger.warning("Service error: %s", exc)
            return jsonify({"ok": False, "error": str(exc)[:300]}), 502
    return wrapper




# -------------------------- TERMINAL / PAPER SIM ---------------------------

MARKET_UNIVERSE = [
    ("RELIANCE.NS", "Energy"),
    ("TCS.NS", "IT"),
    ("HDFCBANK.NS", "Banking"),
    ("INFY.NS", "IT"),
    ("TATAMOTORS.NS", "Automobile"),
    ("ICICIBANK.NS", "Banking"),
    ("SBIN.NS", "Banking"),
    ("ITC.NS", "FMCG"),
    ("LT.NS", "Infrastructure"),
    ("BHARTIARTL.NS", "Telecom"),
    ("TATASTEEL.NS", "Metals"),
    ("ZOMATO.NS", "Consumer Tech"),
]

@app.get("/api/market-movers")
@endpoint
def market_movers():
    """Best-effort Yahoo Finance snapshot; not an official exchange feed."""
    items = []
    for ticker, sector in MARKET_UNIVERSE:
        try:
            q = market_quote(ticker)
            hist = yf.Ticker(ticker).history(period="1mo", interval="1d")
            volumes = hist["Volume"].dropna().tail(20).tolist() if not hist.empty else []
            avg_volume = sum(volumes) / len(volumes) if volumes else 0
            spike = ((q["volume"] / avg_volume) - 1) * 100 if avg_volume else 0
            items.append({**q, "sector": sector,
                          "average_volume_20d": round(avg_volume),
                          "volume_spike_pct": round(spike, 2)})
        except Exception as exc:
            items.append({"ticker": ticker, "sector": sector, "error": str(exc)[:160]})
    valid = [x for x in items if "change_pct" in x]
    return {
        "as_of": now(),
        "source": "Yahoo Finance via yfinance; may be delayed, incomplete or unavailable",
        "movers": sorted(valid, key=lambda x: x["change_pct"], reverse=True),
        "gainers": sorted([x for x in valid if x["change_pct"] >= 0],
                          key=lambda x: x["change_pct"], reverse=True)[:5],
        "losers": sorted([x for x in valid if x["change_pct"] < 0],
                         key=lambda x: x["change_pct"])[:5],
        "sectors": [
            {"sector": sector,
             "average_change_pct": round(sum(x["change_pct"] for x in valid if x["sector"] == sector) /
                                         max(1, sum(1 for x in valid if x["sector"] == sector)), 2),
             "stocks_available": sum(1 for x in valid if x["sector"] == sector)}
            for sector in sorted({x["sector"] for x in valid})
        ],
        "failed_symbols": [x["ticker"] for x in items if "error" in x],
    }

@app.post("/api/paper-trade")
@endpoint
def paper_trade():
    """Educational paper-trade calculation. It never routes an exchange order."""
    d = body()
    ticker = clean_ticker(d.get("ticker", "RELIANCE.NS"))
    side = str(d.get("side", "BUY")).upper()
    if side not in ("BUY", "SELL"):
        raise ValueError("side must be BUY or SELL")
    quantity = int(number(d.get("quantity", 1), "quantity", 1, 1000000))
    capital = number(d.get("capital", 100000), "capital", 1)
    leverage = number(d.get("leverage", 1), "leverage", 1, 20)
    entry = number(d.get("entry_price", 0), "entry_price", 0)
    message = str(d.get("tip_text", ""))[:4000]
    quote = market_quote(ticker)
    history = yf.Ticker(ticker).history(period="1mo", interval="1d")
    recent_volumes = history["Volume"].dropna().tail(20).tolist() if not history.empty else []
    average_volume = sum(recent_volumes) / len(recent_volumes) if recent_volumes else 0
    volume_spike = ((quote["volume"] / average_volume) - 1) * 100 if average_volume else 0
    price = quote["price"]
    notional = price * quantity
    margin_required = notional / leverage
    risk = forensic_scan(message, volume_spike)
    reasons = []
    if margin_required > capital:
        reasons.append("Required margin exceeds the capital entered")
    if leverage > 5:
        reasons.append("Leverage above 5x is blocked by this educational guardrail")
    if risk["risk"] in ("HIGH", "CRITICAL"):
        reasons.append("Tip text / volume indicators triggered a manipulation-risk review")
    blocked = bool(reasons)
    reference = entry if entry > 0 else price
    pnl = ((price - reference) if side == "BUY" else (reference - price)) * quantity
    result = {
        "ticker": ticker, "side": side, "quantity": quantity,
        "market_price": price, "notional_value": round(notional, 2),
        "volume_spike_pct": round(volume_spike, 2),
        "capital": round(capital, 2), "leverage": leverage,
        "estimated_margin": round(margin_required, 2),
        "reference_entry_price": round(reference, 2),
        "mark_to_market_pnl": round(pnl, 2),
        "decision": "BLOCKED BY SIMULATOR" if blocked else "PAPER TRADE ALLOWED",
        "blocked": blocked, "guardrail_reasons": reasons,
        "manipulation_screen": {"score": risk["score"], "risk": risk["risk"],
                                "flags": risk["flags"]},
        "disclaimer": "Paper simulation only. No broker/exchange order is sent. Guardrails are educational heuristics, not SEBI-approved controls."
    }
    audit("paper-trading", "paper_trade_simulation", ticker,
          "BLOCKED" if blocked else "SIMULATED", risk["score"], result)
    return result


# ----------------------------- CORE ROUTES -------------------------------

@app.get("/favicon.ico")
def favicon():
    return ("", 204)


@app.get("/")
def home():
    return render_template("index.html")


@app.get("/api/health")
@endpoint
def health():
    with STATE_LOCK:
        return {
            "status": "online", "uptime_seconds": int(time.time() - STATE["started"]),
            "nodes": STATE["nodes"], "crash_mode": STATE["crash_mode"],
            "database": os.path.exists(DB_PATH), "timestamp": now()
        }


@app.get("/api/market")
@endpoint
def market():
    ticker = request.args.get("ticker", "RELIANCE.NS")
    quote = market_quote(ticker)
    hist = yf.Ticker(clean_ticker(ticker)).history(period="1mo", interval="1d")
    volumes = hist["Volume"].dropna().tail(20).tolist() if not hist.empty else []
    avg_volume = sum(volumes) / len(volumes) if volumes else 0
    spike = ((quote["volume"] / avg_volume) - 1) * 100 if avg_volume else 0
    return {**quote, "average_volume_20d": round(avg_volume),
            "volume_spike_pct": round(spike, 2),
            "volume_alert": spike >= 75}


@app.get("/api/pulse")
@endpoint
def pulse():
    result = {}
    for ticker in ("^NSEI", "^BSESN"):
        try:
            result[ticker] = market_quote(ticker)
        except Exception as exc:
            result[ticker] = {"error": str(exc)}
    return result


@app.get("/api/chart")
@endpoint
def chart():
    return ticker_history(request.args.get("ticker", "RELIANCE.NS"),
                          request.args.get("period", "1mo"),
                          request.args.get("interval", "1d"))


@app.get("/api/watchlist")
@endpoint
def get_watchlist():
    return rows("SELECT ticker,created_at FROM watchlist ORDER BY ticker")


@app.post("/api/watchlist")
@endpoint
def update_watchlist():
    data = body()
    ticker = clean_ticker(data.get("ticker"))
    with DB_LOCK, db() as con:
        if data.get("remove"):
            con.execute("DELETE FROM watchlist WHERE ticker=?", (ticker,))
        else:
            con.execute("INSERT OR IGNORE INTO watchlist VALUES(?,?)", (ticker, now()))
    audit("market", "watchlist_update", ticker, details={"removed": bool(data.get("remove"))})
    return get_watchlist.__wrapped__() if hasattr(get_watchlist, "__wrapped__") else rows(
        "SELECT ticker,created_at FROM watchlist ORDER BY ticker"
    )


@app.post("/api/scan")
@endpoint
def scan():
    data = body()
    ticker = clean_ticker(data.get("ticker", "RELIANCE.NS"))
    message = data.get("message", "")
    spike = data.get("volume_spike", 0)
    quote = None
    try:
        quote = market_quote(ticker)
        hist = yf.Ticker(ticker).history(period="1mo", interval="1d")
        avg = float(hist["Volume"].dropna().tail(20).mean()) if not hist.empty else 0
        if avg:
            spike = max(float(spike or 0), (quote["volume"] / avg - 1) * 100)
    except Exception:
        pass
    result = forensic_scan(message, spike)
    result["ticker"] = ticker
    result["quote"] = quote
    result["report_id"] = None
    audit("surveillance", "red_flag_scan", ticker, result["risk"],
          result["score"], result)
    result["report_id"] = rows("SELECT last_insert_rowid() AS id")[0]["id"]
    return result


@app.post("/api/stress-test")
@endpoint
def stress_test():
    data = body()
    enabled = data.get("enabled")
    with STATE_LOCK:
        STATE["crash_mode"] = (not STATE["crash_mode"]) if enabled is None else bool(enabled)
        STATE["nodes"] = 12 if STATE["crash_mode"] else 2
        mode = STATE["crash_mode"]
    audit("infrastructure", "stress_test", "gateway",
          "SIMULATED" if mode else "NORMAL", details={"enabled": mode})
    return {"crash_mode": mode, "simulated_requests_per_second": 25000 if mode else 500,
            "worker_nodes": 12 if mode else 2,
            "message": "Local simulation only; no cloud resources were provisioned."}


@app.get("/api/metrics")
@endpoint
def metrics():
    with STATE_LOCK:
        crash = STATE["crash_mode"]
        rate = 25000 if crash else 500
        nodes = STATE["nodes"]
        saved = STATE["cost_saved"]
        STATE["cost_saved"] += (0.035 if crash else 0.002)
    return {
        "requests_per_second": rate, "nodes": nodes,
        "order_latency_ms": 32 if crash else 24,
        "analytics_status": "THROTTLED" if crash else "OPERATIONAL",
        "cost_saved_inr": round(saved, 2),
        "traffic_mode": "SIMULATED SURGE" if crash else "NORMAL SIMULATION",
        "endpoints": [
            {"path": "/api/execute-order", "status": "PROTECTED", "latency_ms": 32 if crash else 24},
            {"path": "/api/portfolio-analytics", "status": "THROTTLED" if crash else "HEALTHY",
             "latency_ms": 8 if crash else 22},
            {"path": "/api/market", "status": "EXTERNAL DATA", "latency_ms": None},
            {"path": "/api/scan", "status": "HEALTHY", "latency_ms": None},
        ]
    }


@app.post("/api/execute-order")
@endpoint
def execute_order():
    data = body()
    ticker = clean_ticker(data.get("ticker"))
    side = str(data.get("side", "BUY")).upper()
    if side not in ("BUY", "SELL"):
        raise ValueError("side must be BUY or SELL")
    quantity = int(number(data.get("quantity"), "quantity", 1, 10000000))
    audit("demo", "simulated_order_request", ticker, "NOT_EXECUTED",
          details={"side": side, "quantity": quantity})
    return {"accepted": True, "simulated": True, "ticker": ticker,
            "side": side, "quantity": quantity,
            "message": "No exchange order was sent."}


@app.get("/api/portfolio-analytics")
@endpoint
def portfolio_analytics():
    with STATE_LOCK:
        if STATE["crash_mode"]:
            return {"status": "THROTTLED", "message": "Analytics paused during simulated surge."}
    return {"status": "OPERATIONAL", "message": "Analytics endpoint available."}


# ----------------------------- CORPORATE TOOLS ---------------------------

@app.post("/api/altman")
@endpoint
def altman():
    d = body()
    result = altman_z(**{k: d[k] for k in (
        "working_capital", "retained_earnings", "ebit", "market_equity",
        "total_liabilities", "sales", "total_assets"
    )})
    audit("corporate", "altman_z_score", d.get("company", ""), result["zone"],
          result["z_score"], result)
    return result


@app.post("/api/debt-risk")
@endpoint
def debt_risk():
    d = body()
    debt = number(d.get("debt"), "debt", 0)
    equity = number(d.get("equity"), "equity", 0)
    pledge = number(d.get("pledged_pct", 0), "pledged_pct", 0, 100)
    ratio = debt / equity if equity else (999 if debt else 0)
    score = min(100, (min(ratio, 5) * 12) + pledge * 0.55)
    return {"debt_equity": round(ratio, 2), "pledged_pct": pledge,
            "risk_score": round(score), "risk": "HIGH" if score >= 60 else "MEDIUM" if score >= 30 else "LOW",
            "note": "Enter verified financial figures; live Yahoo fundamentals are not guaranteed."}


@app.post("/api/keyword-scan")
@endpoint
def keyword_scan():
    d = body()
    result = forensic_scan(d.get("text", ""), 0)
    audit("corporate", "document_keyword_scan", d.get("company", ""),
          result["risk"], result["score"], result)
    return result


@app.post("/api/ipo")
@endpoint
def ipo():
    d = body()
    valuation = number(d.get("issue_price"), "issue_price", 0) * number(d.get("shares"), "shares", 0)
    checks = {
        "profitability": bool(d.get("profitable")),
        "debt": bool(d.get("manageable_debt")),
        "promoter_background": bool(d.get("promoter_clear")),
        "litigation": bool(d.get("litigation_disclosed")),
        "use_of_proceeds": bool(d.get("use_of_proceeds_clear")),
        "valuation": bool(d.get("valuation_justified")),
        "related_party": bool(d.get("related_party_disclosed")),
    }
    missing = [k for k, v in checks.items() if not v]
    return {"estimated_issue_value": round(valuation, 2), "checks": checks,
            "unresolved_checks": missing, "risk": "HIGH" if len(missing) >= 4 else "REVIEW" if missing else "CHECKLIST COMPLETE",
            "note": "Checklist support only; review the filed DRHP and professional due diligence."}


@app.post("/api/vendor-risk")
@endpoint
def vendor_risk():
    d = body()
    late = number(d.get("late_payments", 0), "late_payments", 0, 100)
    overdue = number(d.get("overdue_days", 0), "overdue_days", 0, 3650)
    dependency = number(d.get("dependency_pct", 0), "dependency_pct", 0, 100)
    disputes = number(d.get("disputes", 0), "disputes", 0, 100)
    score = min(100, late * 0.35 + min(overdue, 365) * 0.08 +
                dependency * 0.25 + disputes * 5)
    return {"score": round(score), "risk": "HIGH" if score >= 60 else "MEDIUM" if score >= 30 else "LOW"}


@app.post("/api/contract-audit")
@endpoint
def contract_audit():
    d = body()
    text_value = str(d.get("text", ""))[:20000]
    checks = {
        "indemnity": r"\bindemn",
        "termination": r"\bterminat",
        "limitation_of_liability": r"limitation of liability|cap on liability",
        "data_protection": r"data protection|personal data|privacy",
        "jurisdiction": r"jurisdiction|governing law",
        "payment_terms": r"payment terms|invoice due|days from invoice",
        "dispute_resolution": r"arbitration|dispute resolution",
        "force_majeure": r"force majeure",
    }
    found = {k: bool(re.search(v, text_value, re.I)) for k, v in checks.items()}
    return {"clauses_detected": found, "missing_review_items": [k for k, v in found.items() if not v],
            "note": "Automated text triage, not legal advice or a substitute for counsel."}


@app.post("/api/tax")
@endpoint
def tax():
    d = body()
    income = number(d.get("income"), "income", 0)
    regime = d.get("regime", "new")
    if regime == "new":
        slabs = [(400000, 0), (800000, .05), (1200000, .10),
                 (1600000, .15), (2000000, .20), (2400000, .25), (float("inf"), .30)]
    else:
        slabs = [(250000, 0), (500000, .05), (1000000, .20), (float("inf"), .30)]
    lower, tax_due = 0, 0
    for upper, rate in slabs:
        tax_due += max(0, min(income, upper) - lower) * rate
        lower = upper
        if income <= upper:
            break
    cess = tax_due * .04
    return {"regime": regime, "estimated_tax_before_cess": round(tax_due, 2),
            "cess_4pct": round(cess, 2), "estimated_total": round(tax_due + cess, 2),
            "note": "Simplified slab estimate; excludes deductions, rebates, surcharge, special-rate income and current-year rule changes."}


@app.post("/api/working-capital")
@endpoint
def working_capital():
    d = body()
    inventory = number(d.get("inventory_days"), "inventory_days", 0)
    receivable = number(d.get("receivable_days"), "receivable_days", 0)
    payable = number(d.get("payable_days"), "payable_days", 0)
    return {"cash_conversion_cycle_days": round(inventory + receivable - payable, 2),
            "interpretation": "Lower is generally better, subject to business model and supplier terms."}


# ----------------------------- MSME TOOLS --------------------------------

@app.post("/api/ledger")
@endpoint
def ledger():
    d = body()
    kind = str(d.get("kind", "income")).lower()
    if kind not in ("income", "expense"):
        raise ValueError("kind must be income or expense")
    amount = number(d.get("amount"), "amount", 0.01, 1e12)
    with DB_LOCK, db() as con:
        cur = con.execute(
            "INSERT INTO ledger(created_at,branch,kind,description,amount,reference) VALUES(?,?,?,?,?,?)",
            (now(), str(d.get("branch", "Main"))[:80], kind,
             str(d.get("description", ""))[:250], amount,
             str(d.get("reference", ""))[:100])
        )
        item_id = cur.lastrowid
    audit("msme", "ledger_entry", str(item_id), details=d)
    return {"id": item_id, "saved": True}


@app.get("/api/ledger")
@endpoint
def get_ledger():
    return rows("SELECT * FROM ledger ORDER BY id DESC LIMIT 500")


@app.post("/api/invoice")
@endpoint
def invoice():
    d = body()
    invoice_no = str(d.get("invoice_no", "")).strip()[:80]
    if not invoice_no:
        raise ValueError("invoice_no is required")
    gstin = str(d.get("gstin", "")).strip().upper()
    if gstin and not gstin_valid(gstin):
        raise ValueError("GSTIN format/checksum validation failed")
    calc = gst_calculation(d.get("amount"), d.get("rate", 18), bool(d.get("interstate")))
    with DB_LOCK, db() as con:
        cur = con.execute(
            """INSERT INTO invoices(created_at,invoice_no,customer,gstin,taxable,tax,total,status)
               VALUES(?,?,?,?,?,?,?,?)""",
            (now(), invoice_no, str(d.get("customer", ""))[:150], gstin,
             calc["taxable"], calc["tax"], calc["total"], "UNPAID")
        )
        invoice_id = cur.lastrowid
        con.execute(
            "INSERT INTO ledger(created_at,branch,kind,description,amount,reference) VALUES(?,?,?,?,?,?)",
            (now(), str(d.get("branch", "Main"))[:80], "income",
             "Invoice " + invoice_no, calc["total"], invoice_no)
        )
    audit("msme", "invoice_created", invoice_no, details=calc)
    return {"id": invoice_id, "invoice_no": invoice_no, **calc}


@app.get("/api/invoices")
@endpoint
def get_invoices():
    return rows("SELECT * FROM invoices ORDER BY id DESC LIMIT 500")


@app.post("/api/upi-check")
@endpoint
def upi_check():
    d = body()
    txn = str(d.get("transaction_id", "")).strip()
    amount = number(d.get("amount"), "amount", 0)
    ref = str(d.get("reference", "")).strip()
    reasons = []
    if len(txn) < 8 or len(txn) > 40:
        reasons.append("Transaction ID length is unusual")
    if not re.fullmatch(r"[A-Za-z0-9-]+", txn):
        reasons.append("Transaction ID contains unusual characters")
    if not ref:
        reasons.append("No bank/UPI reference supplied")
    return {"risk": "REVIEW" if reasons else "NO FORMAT ALERT",
            "reasons": reasons, "amount": amount,
            "note": "A transaction ID or screenshot cannot prove payment. Confirm in the bank/UPI app or statement."}


@app.post("/api/liquidity")
@endpoint
def liquidity():
    d = body()
    invoice_value = number(d.get("invoice_value"), "invoice_value", 0)
    discount = number(d.get("discount_pct", 2), "discount_pct", 0, 100)
    days = number(d.get("days_to_due", 30), "days_to_due", 1, 365)
    eligible = invoice_value * (1 - discount / 100)
    return {"estimated_advance": round(eligible, 2),
            "discount_cost": round(invoice_value - eligible, 2),
            "days_to_due": days,
            "eligibility": "POTENTIAL ONLY",
            "note": "Actual invoice discounting depends on buyer acceptance, platform, lender and documentation."}


@app.post("/api/inventory")
@endpoint
def inventory():
    d = body()
    stock = number(d.get("stock"), "stock", 0)
    daily = number(d.get("daily_sales"), "daily_sales", 0)
    lead = number(d.get("lead_days", 7), "lead_days", 0)
    uplift = number(d.get("festival_uplift_pct", 0), "festival_uplift_pct", 0, 1000)
    forecast = daily * (1 + uplift / 100)
    reorder = forecast * lead
    return {"forecast_daily_demand": round(forecast, 2),
            "reorder_level": round(reorder, 2),
            "stockout_days": round(stock / forecast, 1) if forecast else None,
            "stockout_risk": stock < reorder}


@app.post("/api/loan")
@endpoint
def loan():
    d = body()
    result = emi(d.get("loan_amount"), d.get("annual_rate", 10), d.get("months", 60))
    income = number(d.get("monthly_income", 0), "monthly_income", 0)
    result["emi_to_income_pct"] = round(result["monthly_emi"] / income * 100, 2) if income else None
    result["indicative_eligibility"] = "REVIEW" if not income or result["monthly_emi"] > income * .4 else "POTENTIALLY AFFORDABLE"
    result["note"] = "Not a bank sanction or Mudra/CGTMSE eligibility decision."
    return result


@app.post("/api/margin")
@endpoint
def margin():
    d = body()
    old_cost = number(d.get("old_cost"), "old_cost", 0.01)
    new_cost = number(d.get("new_cost"), "new_cost", 0.01)
    price = number(d.get("selling_price"), "selling_price", 0.01)
    new_margin = (price - new_cost) / price * 100
    required_price = new_cost / (1 - number(d.get("target_margin_pct", 20), "target_margin_pct", 0, 99.99) / 100)
    return {"cost_increase_pct": round((new_cost / old_cost - 1) * 100, 2),
            "current_margin_pct": round(new_margin, 2),
            "price_for_target_margin": round(required_price, 2),
            "margin_protection": "AT RISK" if new_margin < 10 else "REVIEW" if new_margin < 20 else "OK"}


@app.get("/api/branches")
@endpoint
def branches():
    return rows("""SELECT branch,
        SUM(CASE WHEN kind='income' THEN amount ELSE 0 END) AS revenue,
        SUM(CASE WHEN kind='expense' THEN amount ELSE 0 END) AS expenses,
        SUM(CASE WHEN kind='income' THEN amount ELSE -amount END) AS net
        FROM ledger GROUP BY branch ORDER BY net DESC""")


@app.post("/api/reminder")
@endpoint
def reminder():
    d = body()
    name = str(d.get("customer", "Customer"))[:80]
    invoice_no = str(d.get("invoice_no", ""))[:80]
    amount = number(d.get("amount"), "amount", 0)
    language = d.get("language", "en")
    if language == "hi":
        message = f"नमस्ते {name}, इनवॉइस {invoice_no} के ₹{amount:,.2f} भुगतान की समय-सीमा पूरी हो गई है। कृपया भुगतान की स्थिति बताएं। धन्यवाद।"
    else:
        message = f"Hello {name}, a friendly reminder that invoice {invoice_no} for ₹{amount:,.2f} is due. Please share the payment status. Thank you."
    return {"message": message}


# ----------------------------- INVESTOR TOOLS ----------------------------

@app.post("/api/portfolio")
@endpoint
def portfolio():
    d = body()
    ticker = clean_ticker(d.get("ticker"))
    buy = number(d.get("buy_price"), "buy_price", 0.01)
    qty = number(d.get("quantity"), "quantity", 0.000001)
    sector = str(d.get("sector", "Other"))[:60]
    with DB_LOCK, db() as con:
        con.execute("""INSERT INTO portfolio(ticker,buy_price,quantity,sector) VALUES(?,?,?,?)
            ON CONFLICT(ticker) DO UPDATE SET buy_price=excluded.buy_price,
            quantity=excluded.quantity,sector=excluded.sector""",
            (ticker, buy, qty, sector))
    audit("portfolio", "position_saved", ticker, details=d)
    return {"saved": True}


@app.get("/api/portfolio")
@endpoint
def get_portfolio():
    positions = rows("SELECT * FROM portfolio ORDER BY ticker")
    result, sector_values, total = [], {}, 0
    for p in positions:
        try:
            quote = market_quote(p["ticker"])
            value = quote["price"] * p["quantity"]
            pnl = (quote["price"] - p["buy_price"]) * p["quantity"]
            item = {**p, "live_price": quote["price"], "market_value": round(value, 2),
                    "pnl": round(pnl, 2), "pnl_pct": round((quote["price"] / p["buy_price"] - 1) * 100, 2)}
            sector_values[p["sector"]] = sector_values.get(p["sector"], 0) + value
            total += value
        except Exception as exc:
            item = {**p, "error": str(exc)}
        result.append(item)
    return {"positions": result, "sector_exposure": {
        k: round(v / total * 100, 2) if total else 0 for k, v in sector_values.items()
    }, "market_value": round(total, 2)}


@app.post("/api/position-size")
@endpoint
def position_size():
    d = body()
    return risk_position(d.get("capital"), d.get("risk_pct", 1),
                         d.get("entry"), d.get("stop"))


@app.post("/api/fno-guard")
@endpoint
def fno_guard():
    d = body()
    trades = int(number(d.get("trades_per_day"), "trades_per_day", 0, 10000))
    loss = number(d.get("daily_loss"), "daily_loss", 0)
    capital = number(d.get("capital"), "capital", 0.01)
    margin = number(d.get("margin_used"), "margin_used", 0)
    score = min(100, max(0, trades * 3 + loss / capital * 100 + margin / capital * 30))
    return {"risk_score": round(score),
            "risk": "STOP AND REVIEW" if score >= 70 else "CAUTION" if score >= 35 else "WITHIN INPUT LIMITS",
            "margin_used_pct": round(margin / capital * 100, 2),
            "note": "Heuristic guardrail, not exchange margin monitoring."}


@app.post("/api/sip")
@endpoint
def sip_route():
    return sip(**{k: body()[k] for k in ("monthly", "annual_return", "years", "step_up")
                  if k in body()})


@app.post("/api/capital-gains")
@endpoint
def capital_gains():
    d = body()
    gain = number(d.get("gain"), "gain")
    asset = d.get("asset_type", "equity")
    holding = int(number(d.get("holding_days", 0), "holding_days", 0))
    if asset == "equity":
        rate = .20 if holding <= 365 else .125
    else:
        rate = number(d.get("tax_rate_pct", 30), "tax_rate_pct", 0, 100) / 100
    taxable = max(0, gain)
    return {"taxable_gain": round(taxable, 2), "assumed_rate_pct": rate * 100,
            "estimated_tax": round(taxable * rate, 2),
            "note": "Illustrative rates only; exemptions, thresholds, surcharge, cess, dates and asset-specific rules may change the result."}


@app.post("/api/dividend")
@endpoint
def dividend():
    d = body()
    shares = number(d.get("shares"), "shares", 0)
    dividend_per_share = number(d.get("dividend_per_share"), "dividend_per_share", 0)
    price = number(d.get("price"), "price", 0.01)
    annual = shares * dividend_per_share
    return {"annual_income": round(annual, 2),
            "yield_pct": round(dividend_per_share / price * 100, 2),
            "monthly_average": round(annual / 12, 2),
            "note": "Dividends are not guaranteed."}


@app.post("/api/scam-check")
@endpoint
def scam_route():
    result = scam_check(body().get("text", ""))
    audit("security", "scam_text_scan", "submitted text", result["risk"], details=result)
    return result


# ----------------------------- SECURITY / AUDIT --------------------------

@app.post("/api/pii-scan")
@endpoint
def pii_route():
    result = pii_scan(body().get("text", ""))
    audit("security", "dpdp_pii_scan", "payload", "BLOCKED" if result["blocked"] else "CLEAR", details=result)
    return result


@app.post("/api/rate-limit")
@endpoint
def rate_limit():
    d = body()
    ip = str(d.get("ip", "127.0.0.1"))
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        raise ValueError("Enter a valid IP address")
    count = int(number(d.get("requests", 1), "requests", 1, 1000000))
    limit = int(number(d.get("limit", 100), "limit", 1, 1000000))
    blocked = count > limit
    with STATE_LOCK:
        STATE["blocked_ips"][ip] = STATE["blocked_ips"].get(ip, 0) + (1 if blocked else 0)
    audit("security", "rate_limit_simulation", ip, "BLOCKED" if blocked else "ALLOWED",
          details={"requests": count, "limit": limit})
    return {"ip": ip, "requests": count, "limit": limit,
            "decision": "BLOCKED" if blocked else "ALLOWED",
            "blocked_events": STATE["blocked_ips"].get(ip, 0),
            "note": "Simulation only; this is not a production edge firewall."}


@app.get("/api/audit")
@endpoint
def audit_history():
    q = request.args.get("q", "").strip()[:100]
    if q:
        like = f"%{q}%"
        return rows("""SELECT * FROM audit WHERE category LIKE ? OR action LIKE ?
            OR subject LIKE ? OR risk LIKE ? OR details LIKE ?
            ORDER BY id DESC LIMIT 500""", (like, like, like, like, like))
    return rows("SELECT * FROM audit ORDER BY id DESC LIMIT 500")


@app.get("/api/export-csv")
def export_csv():
    kind = request.args.get("kind", "audit")
    if kind == "ledger":
        data = rows("SELECT * FROM ledger ORDER BY id DESC")
    elif kind == "invoices":
        data = rows("SELECT * FROM invoices ORDER BY id DESC")
    elif kind == "watchlist":
        data = rows("SELECT * FROM watchlist ORDER BY ticker")
    else:
        data = rows("SELECT * FROM audit ORDER BY id DESC")
    output = io.StringIO()
    if data:
        writer = csv.DictWriter(output, fieldnames=list(data[0].keys()))
        writer.writeheader()
        writer.writerows(data)
    response = make_response(output.getvalue())
    response.headers["Content-Type"] = "text/csv; charset=utf-8"
    response.headers["Content-Disposition"] = f"attachment; filename=finshield_{kind}.csv"
    return response


@app.get("/api/alerts")
@endpoint
def alerts():
    latest = rows("SELECT id,created_at,category,action,subject,risk,score FROM audit ORDER BY id DESC LIMIT 20")
    return latest


@app.post("/api/playground")
@endpoint
def playground():
    d = body()
    path = str(d.get("path", "/api/health"))
    method = str(d.get("method", "GET")).upper()
    allowed = {"/api/health", "/api/metrics", "/api/market", "/api/pulse",
               "/api/watchlist", "/api/alerts", "/api/audit"}
    if path.split("?")[0] not in allowed or method != "GET":
        raise ValueError("Playground permits GET requests only to read-only demo endpoints")
    started = time.perf_counter()
    with app.test_client() as client:
        response = client.get(path)
    elapsed = round((time.perf_counter() - started) * 1000, 2)
    try:
        result = response.get_json()
    except Exception:
        result = {"body": response.get_data(as_text=True)[:2000]}
    return {"status_code": response.status_code, "latency_ms": elapsed, "response": result}


@app.get("/api/postmortem")
@endpoint
def postmortem():
    with STATE_LOCK:
        crash = STATE["crash_mode"]
        nodes = STATE["nodes"]
        rate = 25000 if crash else 500
    return {
        "generated_at": now(),
        "incident_type": "Simulated market surge" if crash else "Routine system snapshot",
        "observed_requests_per_second": rate,
        "simulated_worker_nodes": nodes,
        "impact": "Analytics throttled in local simulation" if crash else "No simulated incident active",
        "actions": ["Prioritise order API", "Throttle non-critical analytics",
                    "Review upstream market-data provider", "Verify recovery and audit logs"],
        "limitations": "No real cloud telemetry, autoscaling event, exchange connection or production incident was observed."
    }


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=False, threaded=True)