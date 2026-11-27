"""Create the admin user and the default whitelist (sensor, backend, analyst workstation)."""

import secrets
import sys

sys.path.insert(0, "backend")
from app.core.security import hash_password
from app.db.models import User, WhitelistEntry
from app.db.session import SessionLocal


def main():
    db = SessionLocal()
    if not db.query(User).filter_by(username="admin").first():
        pwd = secrets.token_urlsafe(10)
        db.add(User(username="admin", password_hash=hash_password(pwd), role="ADMIN"))
        print(f"admin password: {pwd}   (change it after first login)")
    for cidr, desc in (
        ("192.168.56.30/32", "sensor / engine VM"),
        ("192.168.56.1/32", "analyst workstation"),
    ):
        if not db.query(WhitelistEntry).filter_by(ip_or_cidr=cidr).first():
            db.add(WhitelistEntry(ip_or_cidr=cidr, description=desc))
    db.commit()
    print("seed complete")


if __name__ == "__main__":
    main()
