"""
The Kactus Vault - Consolidated App
======================================
Single Flask app serving stages 1-3. Stage 4's internal key-management
service runs SEPARATELY (internal_service/internal_service.py) since
it's meant to simulate a network-isolated host, reachable only via
this app's /report SSRF vector.

Deployment: Docker only. `docker compose up --build`, then visit
http://localhost:5001/. Both this app and the internal key service run
inside one container (see docker-entrypoint.sh); the internal service
is bound to localhost inside the container and never published to the
host, so it's reachable only via the /report SSRF vector.
"""

from flask import Flask, request, make_response, render_template, g, redirect, url_for, session
import jwt
import os
import sqlite3
import requests
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
# Session key for the cosmetic shopping cart only. Not security-relevant
# to the challenge (the JWT chain is what gates access); this just lets
# the cart persist across requests so the storefront feels real.
app.secret_key = "kactus-shop-cart-session-not-challenge-relevant"

DATA_DIR = os.path.join(os.path.dirname(__file__), "data")
INVOICES_DB = os.path.join(DATA_DIR, "prickly_pear.db")
TAPROOT_DB = os.path.join(DATA_DIR, "taproot.db")
USERS_DB = os.path.join(DATA_DIR, "users.db")
SECRET_FILE = os.path.join(DATA_DIR, "stage1_secret.txt")


def load_jwt_secret():
    with open(SECRET_FILE) as f:
        line = f.read().strip()
    return line.split("=", 1)[1]


JWT_SECRET = load_jwt_secret()
JWT_ALGO = "HS256"
# ---------------------------------------------------------------------
# The flag is KCTF{h0p3_U_d1dnt_g3t_4_5pl1nt3r}, split into four pieces
# the player collects across the four stages and concatenates:
#   Piece 1  — admin dashboard HTML (Stage 2, after JWT forgery)
#   Piece 2  — inside the XOR-decrypted plaintext (Stage 3)
#   Piece 3  — internal service JSON response (Stage 4, after SSRF+token)
#   Piece 4  — inside the RSA ciphertext (Stage 4, after Wiener's attack)
# ---------------------------------------------------------------------
FLAG_PIECE_1 = "KCTF{h0p3_"
FLAG_PIECE_3 = "g3t_4_"
# Piece 2 lives in the Taproot XOR plaintext (see generate_taproot_cipher.py)
# Piece 4 lives in the RSA-encrypted vault_key.json ciphertext


# ---------------------------------------------------------------------
# Database helpers
# ---------------------------------------------------------------------

def get_invoices_db():
    if "invoices_db" not in g:
        g.invoices_db = sqlite3.connect(INVOICES_DB)
        g.invoices_db.row_factory = sqlite3.Row
    return g.invoices_db


def get_taproot_db():
    if "taproot_db" not in g:
        g.taproot_db = sqlite3.connect(TAPROOT_DB)
        g.taproot_db.row_factory = sqlite3.Row
    return g.taproot_db


def get_users_db():
    if "users_db" not in g:
        g.users_db = sqlite3.connect(USERS_DB)
        g.users_db.row_factory = sqlite3.Row
    return g.users_db


@app.teardown_appcontext
def close_dbs(exception):
    for key in ("invoices_db", "taproot_db", "users_db"):
        db = g.pop(key, None)
        if db is not None:
            db.close()


# ---------------------------------------------------------------------
# Auth helpers
# ---------------------------------------------------------------------

def get_current_user():
    """
    Returns the decoded JWT payload if a valid, signature-verified
    session exists, else None. Does not enforce any particular role -
    just answers "is this a genuine signed session or not."
    """
    token = request.cookies.get("session_token")
    if not token:
        return None
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGO])
    except jwt.InvalidTokenError:
        return None


def require_login():
    """
    Any authenticated session, regardless of role. Used for routes
    that should be reachable by a logged-in customer (role=user) or
    an admin, but not by an anonymous visitor.
    """
    payload = get_current_user()
    if payload is None:
        return None, redirect(url_for("login"))
    return payload, None


def require_admin():
    token = request.cookies.get("session_token")
    if not token:
        return None, (render_template("bloom_denied.html", reason="No session token presented."), 401)

    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGO])
    except jwt.InvalidTokenError:
        return None, (render_template("bloom_denied.html", reason="Token signature invalid."), 401)

    if payload.get("role") != "admin":
        return None, (render_template("bloom_denied.html", reason="Guests may not enter the greenhouse."), 403)

    return payload, None


# ---------------------------------------------------------------------
# Cosmetic storefront: product catalog + cart.
# Purely for realism — none of this is security-relevant to the CTF.
# The cart lives in the Flask session; "checkout" is a no-op confirmation.
# ---------------------------------------------------------------------

PRODUCTS = [
    {"id": "saguaro",      "name": "Saguaro",              "price": 89.00, "tag": "Statement",   "blurb": "The desert icon. Slow-growing, architectural, unmistakable.", "emoji": "🌵"},
    {"id": "prickly-pear", "name": "Prickly Pear",         "price": 24.00, "tag": "Easy care",   "blurb": "Flat paddles, bright blooms, edible fruit. A forgiving classic.", "emoji": "🌵"},
    {"id": "golden-barrel","name": "Golden Barrel",        "price": 38.00, "tag": "Popular",     "blurb": "A perfect ribbed sphere crowned in golden spines.", "emoji": "🪴"},
    {"id": "moon-cactus",  "name": "Moon Cactus",          "price": 16.00, "tag": "Colorful",    "blurb": "Grafted neon tops in red, orange and pink. A windowsill favorite.", "emoji": "🌸"},
    {"id": "old-lady",     "name": "Old Lady Cactus",      "price": 21.00, "tag": "Blooming",    "blurb": "A soft-looking pincushion that rings itself in tiny flowers.", "emoji": "🌺"},
    {"id": "bunny-ears",   "name": "Bunny Ears",           "price": 19.00, "tag": "Easy care",   "blurb": "Paired pads like little ears. Charming, quick to clump.", "emoji": "🐰"},
    {"id": "fishhook",     "name": "Fishhook Barrel",      "price": 44.00, "tag": "Rare",        "blurb": "Wicked hooked spines and a coppery glow. For collectors.", "emoji": "🎣"},
    {"id": "star-cactus",  "name": "Star Cactus",          "price": 27.00, "tag": "Spineless",   "blurb": "A soft, spineless star flecked with white. Gentle on hands.", "emoji": "⭐"},
    {"id": "totem-pole",   "name": "Totem Pole",           "price": 72.00, "tag": "Statement",   "blurb": "Knobbly, smooth, sculptural columns. Living decor.", "emoji": "🗿"},
]
PRODUCTS_BY_ID = {p["id"]: p for p in PRODUCTS}


def cart_count():
    return sum(session.get("cart", {}).values())


@app.route("/shop")
def shop():
    payload, error = require_login()
    if error:
        return error
    if payload.get("role") == "admin":
        return redirect(url_for("admin_panel"))
    return render_template("shop.html", products=PRODUCTS,
                           current_user=payload.get("user"), cart_count=cart_count())


@app.route("/shop/<product_id>")
def product_detail(product_id):
    payload, error = require_login()
    if error:
        return error
    product = PRODUCTS_BY_ID.get(product_id)
    if not product:
        return render_template("404.html"), 404
    return render_template("product.html", product=product,
                           current_user=payload.get("user"), cart_count=cart_count())


@app.route("/cart/add/<product_id>", methods=["POST"])
def cart_add(product_id):
    payload, error = require_login()
    if error:
        return error
    if product_id in PRODUCTS_BY_ID:
        cart = session.get("cart", {})
        cart[product_id] = cart.get(product_id, 0) + 1
        session["cart"] = cart
    return redirect(url_for("cart"))


@app.route("/cart/remove/<product_id>", methods=["POST"])
def cart_remove(product_id):
    payload, error = require_login()
    if error:
        return error
    cart = session.get("cart", {})
    cart.pop(product_id, None)
    session["cart"] = cart
    return redirect(url_for("cart"))


@app.route("/cart")
def cart():
    payload, error = require_login()
    if error:
        return error
    cart_items = []
    total = 0.0
    for pid, qty in session.get("cart", {}).items():
        p = PRODUCTS_BY_ID.get(pid)
        if p:
            line = p["price"] * qty
            total += line
            cart_items.append({"product": p, "qty": qty, "line_total": line})
    return render_template("cart.html", cart_items=cart_items, total=total,
                           current_user=payload.get("user"), cart_count=cart_count())


@app.route("/checkout", methods=["POST"])
def checkout():
    payload, error = require_login()
    if error:
        return error

    username = payload.get("user")
    cart_data = session.get("cart", {})
    total = sum(PRODUCTS_BY_ID[pid]["price"] * qty for pid, qty in cart_data.items() if pid in PRODUCTS_BY_ID)

    conn = get_invoices_db()
    # Real order, tied to the real account. Assigned an ID near La Flame's
    # order (#90210) but deliberately NOT adjacent to it - the 90180-90220
    # band is skipped entirely, so a player's own order never sits close
    # enough to #90210 to find it by pure accident. They have to actually
    # walk the gap and explore, which is where the real IDOR discovery
    # happens rather than a trivial +/-1 accident.
    import random
    for _ in range(20):
        candidate = random.choice([
            random.randint(90170, 90179),
            random.randint(90221, 90230),
        ])
        exists = conn.execute("SELECT 1 FROM invoices WHERE id = ?", (candidate,)).fetchone()
        if not exists:
            new_id = candidate
            break
    else:
        new_id = conn.execute("SELECT COALESCE(MAX(id), 90000) + 1 FROM invoices").fetchone()[0]

    conn.execute(
        "INSERT INTO invoices (id, customer_name, amount, date, notes, username) "
        "VALUES (?, ?, ?, date('now'), '', ?)",
        (new_id, username, round(total, 2), username),
    )
    conn.commit()

    session["cart"] = {}
    session["last_order_id"] = new_id
    return render_template("checkout.html", current_user=username,
                           cart_count=0, order_id=new_id)


# ---------------------------------------------------------------------
# Stage 1: Kactus storefront (IDOR)
# Root route is now login-gated and role-aware: anonymous visitors go
# to /login, admin sessions are routed to Greenhouse Control, everyone
# else sees the customer order dashboard.
# ---------------------------------------------------------------------

@app.route("/")
def dashboard():
    payload, error = require_login()
    if error:
        return error

    if payload.get("role") == "admin":
        return redirect(url_for("admin_panel"))

    # Dashboard landing — the first thing a customer sees after login.
    # A quick overview with links onward to the shop and to their own
    # order history. Deliberately scoped to THIS account only - a
    # customer account has no legitimate reason to see other people's
    # order counts or previews, even in summary form.
    conn = get_invoices_db()
    username = payload.get("user")
    order_total = conn.execute(
        "SELECT COUNT(*) FROM invoices WHERE username = ?", (username,)
    ).fetchone()[0]
    recent = conn.execute(
        "SELECT id, customer_name, amount, date FROM invoices "
        "WHERE username = ? ORDER BY date DESC, id DESC LIMIT 5", (username,)
    ).fetchall()
    return render_template("dashboard.html", current_user=username,
                           order_total=order_total, recent=recent,
                           product_count=len(PRODUCTS), cart_count=cart_count())


@app.route("/orders")
def orders():
    payload, error = require_login()
    if error:
        return error
    if payload.get("role") == "admin":
        return redirect(url_for("admin_panel"))

    conn = get_invoices_db()
    username = payload.get("user")
    # Scoped to THIS account's own orders only. A customer account has
    # no legitimate reason to browse other customers' order history -
    # that would just be an open listing, not an IDOR. The actual IDOR
    # is that /invoice/<id> doesn't check ownership, so a player who
    # notices their own order's ID can explore the gap between it and
    # nearby IDs, eventually reaching La Flame's order (#90210) - an
    # order that was never meant to be visible to them at all.
    cur = conn.execute(
        "SELECT id, customer_name, amount, date FROM invoices "
        "WHERE username = ? ORDER BY date DESC, id DESC LIMIT 25", (username,)
    )
    invoices = cur.fetchall()
    return render_template("orders.html", invoices=invoices,
                           current_user=username, cart_count=cart_count())


@app.route("/invoice/<int:invoice_id>")
def view_invoice(invoice_id):
    payload, error = require_login()
    if error:
        return error

    conn = get_invoices_db()
    cur = conn.execute("SELECT * FROM invoices WHERE id = ?", (invoice_id,))
    invoice = cur.fetchone()

    if invoice is None:
        return render_template("404.html"), 404

    # Logged in as SOME user is now required, but there is still no
    # ownership check tying the invoice to the logged-in account -
    # any authenticated user can view any invoice ID. That gap is
    # still the IDOR.
    return render_template("invoice.html", invoice=invoice)


# ---------------------------------------------------------------------
# Signup / Login
# Real accounts, real hashed passwords (werkzeug's PBKDF2-based
# generate_password_hash/check_password_hash). New signups always get
# role="user" - there is no way to self-register as admin. The only
# path to role="admin" is forging a JWT with the leaked Stage 1
# secret, same exploit as before - this just wraps a believable
# front door around it.
# ---------------------------------------------------------------------

@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "GET":
        return render_template("signup.html", error=None)

    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")

    if not username or not password:
        return render_template("signup.html", error="Username and password required.")

    conn = get_users_db()
    existing = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
    if existing:
        return render_template("signup.html", error="That username is already taken.")

    # Real hashing, but tuned for a CTF: the default (scrypt, high work
    # factor) added ~650ms per signup, which felt like lag. PBKDF2 at a
    # modest iteration count keeps passwords genuinely hashed while
    # bringing signup/login back to near-instant. The password store is
    # NOT the vulnerability here (JWT forgery is), so this trade is safe.
    password_hash = generate_password_hash(password, method="pbkdf2:sha256:60000")
    conn.execute(
        "INSERT INTO users (username, password, role) VALUES (?, ?, 'user')",
        (username, password_hash),
    )
    conn.commit()

    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html", error=None)

    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")

    conn = get_users_db()
    user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()

    if user is None or not check_password_hash(user["password"], password):
        return render_template("login.html", error="Invalid username or password.")

    # Legitimately issued token - role always "user" for real accounts.
    token = jwt.encode(
        {"user": user["username"], "role": user["role"]},
        JWT_SECRET,
        algorithm=JWT_ALGO,
    )
    resp = make_response(redirect(url_for("dashboard")))
    resp.set_cookie("session_token", token)
    return resp


@app.route("/logout")
def logout():
    resp = make_response(redirect(url_for("dashboard")))
    resp.delete_cookie("session_token")
    return resp


# ---------------------------------------------------------------------
# Stage 2: Night Bloom (JWT forgery -> admin access)
# ---------------------------------------------------------------------

@app.route("/admin")
def admin_panel():
    payload, error = require_admin()
    if error:
        return error

    return render_template("admin_panel.html", flag_piece=FLAG_PIECE_1, user=payload.get("user", "unknown"))


# ---------------------------------------------------------------------
# Stage 3: Taproot (SQLi)
# ---------------------------------------------------------------------

@app.route("/search")
def search():
    payload, error = require_admin()
    if error:
        return error

    query = request.args.get("q", "")
    conn = get_taproot_db()

    # String-concatenated into the query - this is the SQLi.
    sql = f"SELECT id, label, system, created_date FROM legacy_backups WHERE label LIKE '%{query}%'"

    try:
        cur = conn.execute(sql)
        results = cur.fetchall()
        error_msg = None
    except sqlite3.Error as e:
        results = []
        error_msg = str(e)

    return render_template("search.html", query=query, results=results, error_msg=error_msg)


# ---------------------------------------------------------------------
# Stage 4 entry point: Partner Feed Report Generator (SSRF)
# The actual Wiener's-attack key material lives on the separate
# internal_service process - this route is only the SSRF vector.
# ---------------------------------------------------------------------

@app.route("/report", methods=["GET", "POST"])
def generate_report():
    payload, error = require_admin()
    if error:
        return error

    if request.method == "GET":
        return render_template("report.html", content=None, error_msg=None)

    source_url = request.form.get("source_url", "")
    internal_token = request.form.get("internal_token", "")

    try:
        headers = {}
        if internal_token:
            headers["X-Internal-Token"] = internal_token
        resp = requests.get(source_url, headers=headers, timeout=2)
        content = resp.text
        error_msg = None
    except requests.RequestException as e:
        content = None
        error_msg = str(e)

    return render_template("report.html", content=content, error_msg=error_msg, source_url=source_url)


if __name__ == "__main__":
    # threaded=True so a single in-flight /report request (which makes a
    # server-side outbound call) doesn't block every other request. For
    # production, run under gunicorn instead (see Dockerfile / README).
    app.run(debug=False, port=5001, use_reloader=False, threaded=True)
