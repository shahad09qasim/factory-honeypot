"""نحتفظ بطول كلمة المرور وجزء من بصمتها فقط."""

from hashlib import sha256


def password_metadata(password):
    return {
        "password_sha256_prefix": sha256(password.encode("utf-8")).hexdigest()[:12],
        "password_length": len(password),
    }
