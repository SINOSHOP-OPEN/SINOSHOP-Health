# -*- coding: utf-8 -*-
"""生成管理员口令哈希（PBKDF2-HMAC-SHA256 / 100000 次 / 16B 盐 / base64url(salt)$base64url(hash)）。

用法：
    python scripts/seed_admin.py '你的口令'
    python scripts/seed_admin.py '你的口令' --email you@example.com --name admin

输出为可直接执行到 D1 的 INSERT 语句。哈希在本地生成，不经网络、不入库库代码。
"""
import argparse
import base64
import hashlib
import secrets


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100_000, dklen=32)
    return "%s$%s" % (b64url(salt), b64url(dk))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("password")
    ap.add_argument("--email", default="")
    ap.add_argument("--name", default="admin")
    ap.add_argument("--role", default="admin")
    ap.add_argument("--uid", default="")
    args = ap.parse_args()

    uid = args.uid or secrets.token_hex(16)
    stored = hash_password(args.password)
    print("-- 以下语句执行到目标 D1（health-prod）：")
    print(
        "INSERT INTO users (id, email, display_name, password_hash, role, status) "
        "VALUES ('%s', '%s', '%s', '%s', '%s', 'active');"
        % (uid, args.email.replace("'", "''"), args.name.replace("'", "''"),
           stored, args.role)
    )
    print("-- 若该邮箱已存在，请改用 UPDATE 语句并同步提升 token_version：")
    print(
        "UPDATE users SET password_hash = '%s', token_version = token_version + 1 "
        "WHERE email = '%s';" % (stored, args.email.replace("'", "''"))
    )


if __name__ == "__main__":
    main()
