from . import db, login_manager
from flask_login import UserMixin
from sqlalchemy import func

class User(db.Model, UserMixin):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(255), unique=True, nullable=False, index=True)
    pw_hash = db.Column(db.String(255), nullable=True)           # local password login
    otp_secret = db.Column(db.String(32), nullable=True)         # TOTP secret
    is_2fa_enabled = db.Column(db.Boolean, default=False)
    provider = db.Column(db.String(20), nullable=True)           # 'google' or None
    created_at = db.Column(db.DateTime(timezone=True), server_default=func.now())

    # example “sensitive” data stored encrypted (AES-256-GCM)
    pii_ciphertext = db.Column(db.LargeBinary, nullable=True)
    pii_nonce = db.Column(db.LargeBinary, nullable=True)

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))
