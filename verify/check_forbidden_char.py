# -*- coding: utf-8 -*-
"""公开资料发布门禁 B：禁字与内部代号零命中。

禁字依据：船长 2026-11-24 下发「全系统禁字铁律」——所有对外文案、文档、网页、
代码注释、commit message 禁止出现该字；命中即 FAIL（退出码 2）。
同时对铁三角内部代号做零命中校验（公开层禁词）。
"""
import io
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SELF = os.path.abspath(__file__)
TEXT_EXT = (".html", ".md", ".txt", ".json", ".py", ".ts", ".js", ".toml", ".yml", ".yaml", ".sql", ".css")

FORBIDDEN_CHARS = [("U+6B7B", chr(0x6B7B))]
FORBIDDEN_WORDS = [("内部代号A", "\u5c0f\u5170"), ("内部代号B", "\u5c0f\u8fea")]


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
        for label, ch in FORBIDDEN_CHARS:
            for match in __import__("re").finditer(__import__("re").escape(ch), text):
                line = text[: match.start()].count("\n") + 1
                hits.append((rel, line, label))
        for label, w in FORBIDDEN_WORDS:
            for match in __import__("re").finditer(__import__("re").escape(w), text):
                line = text[: match.start()].count("\n") + 1
                hits.append((rel, line, label))
    print("FORBIDDEN_CHAR=" + ("PASS" if not hits else "FAIL"))
    print("SCANNED_FILES=" + str(len(files)))
    print("ERRORS=" + str(len(hits)))
    for rel, line, label in hits[:40]:
        print("  FORBIDDEN_HIT:%s:%d:%s" % (rel, line, label))
    return 0 if not hits else 2


if __name__ == "__main__":
    raise SystemExit(main())
