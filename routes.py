import io, os, qrcode, pyotp
from flask import Blueprint, render_template_string, request, redirect, url_for, flash, send_file, session
from flask_login import login_user, logout_user, login_required, current_user
from authlib.integrations.flask_client import OAuth
from . import db
from .models import User
from .security import hash_password, verify_password, new_totp_secret, totp_verify, aes_encrypt, aes_decrypt

bp = Blueprint("auth", __name__)
oauth = OAuth()
google = oauth.register(
    name="google",
    client_id=os.getenv("GOOGLE_CLIENT_ID"),
    client_secret=os.getenv("GOOGLE_CLIENT_SECRET"),
    server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
    client_kwargs={"scope": "openid email profile"},
)

T_BASE = """
<!doctype html><title>{{ title }}</title>
<link rel="stylesheet" href="https://unpkg.com/mvp.css">
<div style="max-width:720px;margin:auto;padding:24px">
  <header><h2>{{ title }}</h2></header>
  {% with messages = get_flashed_messages() %}
    {% if messages %}
      <aside>{% for m in messages %}<p>{{ m }}</p>{% endfor %}</aside>
    {% endif %}
  {% endwith %}
  {{ body|safe }}
</div>
"""

@bp.record
def init_oauth(setup_state):
    app = setup_state.app
    oauth.init_app(app)

@bp.route("/")
def home():
    extra = ""
    if current_user.is_authenticated:
        extra = (
            f"<p>Logged in as <b>{current_user.email}</b>. "
            f"<a href='/dashboard'>Dashboard</a> • <a href='/logout'>Logout</a></p>"
        )
    body = (
        "<p><a href='/register'>Register</a> • <a href='/login'>Login</a> • "
        "<a href='/auth/google'>Login with Google</a></p>" + extra
    )
    return render_template_string(T_BASE, title="Secure Auth Demo", body=body)

@bp.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        email = request.form["email"].strip().lower()
        password = request.form["password"]
        if User.query.filter_by(email=email).first():
            flash("Email already registered")
        else:
            u = User(email=email, pw_hash=hash_password(password))
            # store a sample encrypted PII
            ct, nonce = aes_encrypt(b"fake-ssn-123-45-6789")
            u.pii_ciphertext, u.pii_nonce = ct, nonce
            db.session.add(u)
            db.session.commit()
            flash("Account created. Please log in.")
            return redirect(url_for("auth.login"))
    body = """
    <form method="post">
      <label>Email <input name="email" type="email" required></label>
      <label>Password <input name="password" type="password" required></label>
      <button>Register</button>
    </form>
    """
    return render_template_string(T_BASE, title="Register", body=body)

@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form["email"].strip().lower()
        password = request.form["password"]
        u = User.query.filter_by(email=email).first()
        if u and u.pw_hash and verify_password(u.pw_hash, password):
            if u.is_2fa_enabled:
                session["pending_uid"] = u.id
                return redirect(url_for("auth.verify_2fa"))
            login_user(u)
            return redirect(url_for("auth.dashboard"))
        flash("Invalid credentials")
    body = """
    <form method="post">
      <label>Email <input name="email" type="email" required></label>
      <label>Password <input name="password" type="password" required></label>
      <button>Login</button>
    </form>
    <p>Or <a href="/auth/google">Login with Google</a></p>
    """
    return render_template_string(T_BASE, title="Login", body=body)

@bp.route("/2fa/setup")
@login_required
def setup_2fa():
    if not current_user.otp_secret:
        current_user.otp_secret = new_totp_secret()
        db.session.commit()
    # show the secret directly; QR comes from /2fa/qr
    body = (
        "<p>Scan this QR with Google Authenticator:</p>"
        "<img src='/2fa/qr' alt='QR'>"
        f"<p>Or secret: <code>{current_user.otp_secret}</code></p>"
        "<form action='/2fa/verify-enable' method='post'>"
        "<label>Enter 6-digit code <input name='code' pattern='\\d{6}' required></label>"
        "<button>Enable 2FA</button>"
        "</form>"
    )
    return render_template_string(T_BASE, title="Enable 2FA", body=body)

@bp.route("/2fa/qr")
@login_required
def twofa_qr():
    issuer = "SecureAuthDemo"
    uri = pyotp.totp.TOTP(current_user.otp_secret).provisioning_uri(
        name=current_user.email, issuer_name=issuer
    )
    img = qrcode.make(uri)
    bio = io.BytesIO()
    img.save(bio, format="PNG")
    bio.seek(0)
    return send_file(bio, mimetype="image/png")

@bp.route("/2fa/verify-enable", methods=["POST"])
@login_required
def verify_enable():
    code = request.form["code"]
    if totp_verify(current_user.otp_secret, code):
        current_user.is_2fa_enabled = True
        db.session.commit()
        flash("2FA enabled!")
        return redirect(url_for("auth.dashboard"))
    flash("Invalid code")
    return redirect(url_for("auth.setup_2fa"))

@bp.route("/2fa/verify", methods=["GET", "POST"])
def verify_2fa():
    uid = session.get("pending_uid")
    if not uid:
        return redirect(url_for("auth.login"))
    if request.method == "POST":
        code = request.form["code"]
        u = User.query.get(uid)
        if u and totp_verify(u.otp_secret, code):
            login_user(u)
            session.pop("pending_uid", None)
            return redirect(url_for("auth.dashboard"))
        flash("Invalid code")
    body = """
    <form method="post">
      <label>Enter 6-digit code <input name="code" pattern="\\d{6}" required></label>
      <button>Verify</button>
    </form>
    """
    return render_template_string(T_BASE, title="Two-Factor Verification", body=body)

@bp.route("/auth/google")
def auth_google():
    redirect_uri = os.getenv("OAUTH_REDIRECT_URI")
    return oauth.google.authorize_redirect(redirect_uri)

@bp.route("/auth/google/callback")
def auth_google_cb():
    token = oauth.google.authorize_access_token()
    userinfo = token.get("userinfo")
    if not userinfo:
        flash("Google login failed")
        return redirect(url_for("auth.login"))
    email = userinfo["email"].lower()
    u = User.query.filter_by(email=email).first()
    if not u:
        u = User(email=email, provider="google")
        db.session.add(u)
        db.session.commit()
    login_user(u)
    return redirect(url_for("auth.dashboard"))

@bp.route("/dashboard")
@login_required
def dashboard():
    pii = None
    if current_user.pii_ciphertext and current_user.pii_nonce:
        try:
            pii = aes_decrypt(current_user.pii_ciphertext, current_user.pii_nonce).decode()
        except Exception:
            pii = "[decrypt failed]"
    twofa_status = "ON" if current_user.is_2fa_enabled else "OFF"
    enable_link = "" if current_user.is_2fa_enabled else ' <a href="/2fa/setup">Enable now</a>'
    safe_pii = pii or "N/A"
    body = (
        f"<p>Welcome, <b>{current_user.email}</b></p>"
        f"<p>2FA: <b>{twofa_status}</b>{enable_link}</p>"
        f"<p>Sample encrypted PII (decrypted): <code>{safe_pii}</code></p>"
        "<p><a href='/'>Home</a> • <a href='/logout'>Logout</a></p>"
    )
    return render_template_string(T_BASE, title="Dashboard", body=body)

@bp.route("/logout")
@login_required
def logout():
    logout_user()
    return redirect("/")

