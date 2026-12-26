# -*- coding: utf-8 -*-
"""公开资料发布门禁 C：凭据与基础设施指纹零命中。

公开仓库不得携带任何可用于直接访问线上资产的凭据，也不得携带退役主机的指纹。
命中即 FAIL（退出码 2）。
"""
import io
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SELF = os.path.abspath(__file__)
TEXT_EXT = (".html", ".md", ".txt", ".json", ".py", ".ts", ".js", ".toml", ".yml", ".yaml", ".sql", ".css")

# (标签, 正则)
PATTERNS = [
    ("CF_API_TOKEN", r"cfat_[A-Za-z0-9_\-]{20,}"),
    ("R2_ACCESS_KEY", r"\b[0-9a-f]{32}\b"),
    ("RESEND_KEY", r"\bre_[A-Za-z0-9_\-]{16,}"),
    ("ARTIFACT_CRED", r"art_v2_[A-Za-z0-9_\-]{16,}"),
    ("JWT_SECRET_LITERAL", r"JWT_SECRET\s*=\s*['\"][A-Za-z0-9+/=_\-]{16,}['\"]"),
    ("PBKDF2_HASH", r"\$G1[A-Za-z0-9+/]{20,}"),
    ("RETIRED_HOST_IP", r"47\.113\.116\.77"),
    ("ACCOUNT_ID", r"\b2018fff29a3afab6e16fd9ae5ae7c54a\b"),
]


def scope_files():
    out = []
    for base, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in {".git", "__pycache__", "node_modules", ".wrangler"}]
        for name in files:
            if not name.lower().endswith(TEXT_EXT):
                continue
            full = os.path.join(base, name)
            if os.path.abspath(full) == SELF:
                continue
            out.append(os.path.relpath(full, ROOT).replace(os.sep, "/"))
    return sorted(out)


def main():
    files = scope_files()
    hits = []
    for rel in files:
        path = os.path.join(ROOT, rel.replace("/", os.sep))
        try:
            text = io.open(path, encoding="utf-8", errors="ignore").read()
        except OSError:
            continue
        for label, pat in PATTERNS:
            for match in re.finditer(pat, text):
                line = text[: match.start()].count("\n") + 1
                hits.append((rel, line, label))
    print("SECRET_SCAN=" + ("PASS" if not hits else "FAIL"))
    print("SCANNED_FILES=" + str(len(files)))
    print("ERRORS=" + str(len(hits)))
    for rel, line, label in hits[:40]:
        print("  SECRET_HIT:%s:%d:%s" % (rel, line, label))
    return 0 if not hits else 2


if __name__ == "__main__":
    raise SystemExit(main())
