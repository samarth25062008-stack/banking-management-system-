import os, sqlite3, secrets
from decimal import Decimal, InvalidOperation
from datetime import datetime
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, flash, session, g
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", secrets.token_hex(32))
DATABASE = os.environ.get("DATABASE_PATH", os.path.join(os.path.dirname(__file__), "banking.db"))

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db

@app.teardown_appcontext
def close_db(error=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()

def init_db():
    conn = sqlite3.connect(DATABASE)
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS accounts (
      account_no INTEGER PRIMARY KEY,
      name TEXT NOT NULL,
      pin_hash TEXT NOT NULL,
      balance_cents INTEGER NOT NULL CHECK(balance_cents >= 0),
      active INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS transactions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      account_no INTEGER NOT NULL,
      timestamp TEXT NOT NULL,
      type TEXT NOT NULL,
      amount_cents INTEGER NOT NULL,
      balance_cents INTEGER NOT NULL,
      FOREIGN KEY(account_no) REFERENCES accounts(account_no)
    );
    """)
    conn.commit()
    conn.close()

def now_ist():
    from datetime import timezone, timedelta
    return datetime.now(timezone(timedelta(hours=5, minutes=30))).strftime("%d-%m-%Y %H:%M:%S")

def to_cents(raw):
    try:
        value = Decimal(raw).quantize(Decimal("0.01"))
        if not value.is_finite() or value <= 0 or value > Decimal("10000000"):
            return None
        return int(value * 100)
    except (InvalidOperation, TypeError):
        return None

def logged_in(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if "account_no" not in session:
            flash("Please sign in to continue.", "error")
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapper

@app.route("/")
def index():
    account = None
    if "account_no" in session:
        account = db().execute("SELECT account_no,name,balance_cents,active FROM accounts WHERE account_no=?",
                               (session["account_no"],)).fetchone()
        if not account or not account["active"]:
            session.clear()
            account = None
    return render_template("index.html", account=account, clock=now_ist())

@app.route("/create", methods=["GET", "POST"])
def create_account():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        raw_no = request.form.get("account_no", "").strip()
        pin = request.form.get("pin", "").strip()
        opening = to_cents(request.form.get("opening_deposit", ""))
        if not name or len(name) > 29:
            flash("Enter a name (maximum 29 characters).", "error")
        elif not raw_no.isdigit() or int(raw_no) <= 0:
            flash("Account number must be a positive whole number.", "error")
        elif len(pin) != 4 or not pin.isdigit():
            flash("PIN must contain exactly 4 digits.", "error")
        elif opening is None or opening < 50000:
            flash("Opening deposit must be at least ₹500.", "error")
        else:
            try:
                conn = db()
                conn.execute("INSERT INTO accounts VALUES (?,?,?,?,1,?)",
                             (int(raw_no), name, generate_password_hash(pin), opening, now_ist()))
                conn.execute("INSERT INTO transactions(account_no,timestamp,type,amount_cents,balance_cents) VALUES(?,?,?,?,?)",
                             (int(raw_no), now_ist(), "OPEN", opening, opening))
                conn.commit()
                flash(f"Account created successfully. Your account number is {raw_no}.", "success")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("That account number already exists.", "error")
    return render_template("create.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        raw_no = request.form.get("account_no", "").strip()
        pin = request.form.get("pin", "").strip()
        account = None
        if raw_no.isdigit():
            account = db().execute("SELECT * FROM accounts WHERE account_no=?", (int(raw_no),)).fetchone()
        if not account or not account["active"] or not check_password_hash(account["pin_hash"], pin):
            flash("Invalid account number or PIN, or the account is closed.", "error")
        else:
            session.clear()
            session["account_no"] = account["account_no"]
            flash("Signed in successfully.", "success")
            return redirect(url_for("dashboard"))
    return render_template("login.html")

@app.route("/logout")
def logout():
    session.clear()
    flash("You have been signed out.", "success")
    return redirect(url_for("index"))

@app.route("/dashboard")
@logged_in
def dashboard():
    account = db().execute("SELECT account_no,name,balance_cents,active FROM accounts WHERE account_no=?",
                           (session["account_no"],)).fetchone()
    transactions = db().execute("SELECT * FROM transactions WHERE account_no=? ORDER BY id DESC LIMIT 8",
                                (session["account_no"],)).fetchall()
    return render_template("dashboard.html", account=account, transactions=transactions)

@app.route("/transaction/<kind>", methods=["POST"])
@logged_in
def transaction(kind):
    if kind not in ("deposit", "withdraw"):
        return redirect(url_for("dashboard"))
    amount = to_cents(request.form.get("amount", ""))
    if amount is None:
        flash("Enter a valid positive amount (maximum ₹10,000,000).", "error")
        return redirect(url_for("dashboard"))
    conn = db()
    account = conn.execute("SELECT * FROM accounts WHERE account_no=? AND active=1",
                           (session["account_no"],)).fetchone()
    if not account:
        session.clear()
        flash("Account unavailable.", "error")
        return redirect(url_for("index"))
    balance = account["balance_cents"]
    if kind == "withdraw" and amount > balance:
        flash("Insufficient balance.", "error")
        return redirect(url_for("dashboard"))
    new_balance = balance + amount if kind == "deposit" else balance - amount
    conn.execute("UPDATE accounts SET balance_cents=? WHERE account_no=?", (new_balance, account["account_no"]))
    conn.execute("INSERT INTO transactions(account_no,timestamp,type,amount_cents,balance_cents) VALUES(?,?,?,?,?)",
                 (account["account_no"], now_ist(), kind.upper(), amount, new_balance))
    conn.commit()
    flash(f"{kind.title()} successful. New balance: ₹{new_balance/100:,.2f}", "success")
    return redirect(url_for("dashboard"))

@app.route("/history")
@logged_in
def history():
    rows = db().execute("SELECT * FROM transactions WHERE account_no=? ORDER BY id DESC",
                        (session["account_no"],)).fetchall()
    return render_template("history.html", transactions=rows)

@app.route("/search", methods=["GET", "POST"])
def search():
    results = []
    if request.method == "POST":
        term = request.form.get("term", "").strip()
        if term:
            results = db().execute("SELECT account_no,name,active FROM accounts WHERE CAST(account_no AS TEXT)=? OR name LIKE ? ORDER BY name LIMIT 30",
                                   (term, f"%{term}%")).fetchall()
    return render_template("search.html", results=results)

@app.route("/close", methods=["POST"])
@logged_in
def close_account():
    pin = request.form.get("pin", "").strip()
    conn = db()
    account = conn.execute("SELECT * FROM accounts WHERE account_no=?", (session["account_no"],)).fetchone()
    if not account or not check_password_hash(account["pin_hash"], pin):
        flash("PIN did not match. Account was not closed.", "error")
        return redirect(url_for("dashboard"))
    payout = account["balance_cents"]
    conn.execute("UPDATE accounts SET balance_cents=0, active=0 WHERE account_no=?", (account["account_no"],))
    conn.execute("INSERT INTO transactions(account_no,timestamp,type,amount_cents,balance_cents) VALUES(?,?,?,?,0)",
                 (account["account_no"], now_ist(), "CLOSE", payout))
    conn.commit()
    session.clear()
    flash(f"Account closed. Recorded payout: ₹{payout/100:,.2f}", "success")
    return redirect(url_for("index"))

@app.template_filter("inr")
def inr(cents):
    return f"₹{cents/100:,.2f}"

@app.context_processor
def inject_clock():
    return {"clock": now_ist()}

with app.app_context():
    init_db()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=False)
