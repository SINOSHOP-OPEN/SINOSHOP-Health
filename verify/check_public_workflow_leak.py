# -*- coding: utf-8 -*-
"""公开资料发布门禁 A：内部工作流程图文不得进入公开材料。

依据：统帅部 2026-12-07 裁定 —— 公开资料不得公布有关内部工作流程的任何图文信息。
判定：命中任一内部流程词即 FAIL（退出码 2），由 CI 卡点，不接受人工放行。

扫描范围＝仓库内全部文本文件（源码、前端、文档、脚本、配置）。
不在范围：.git/、node_modules/、二进制资源。
"""
import io
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SELF = os.path.abspath(__file__)
TEXT_EXT = (".html", ".md", ".txt", ".json", ".py", ".ts", ".js", ".toml", ".yml", ".yaml", ".sql", ".css")

# 内部流程词表（高置信）：内部指令链、内部状态流转、内部审批链、内部处理动作
FORBIDDEN = [
    ("统帅部", "统帅" + "部"),
    ("总指挥部", "总指挥" + "部"),
    ("待回填", "待回" + "填"),
    ("待下发", "待下" + "发"),
    ("申请中", "申请" + "中"),
    ("版式稿", "版式" + "稿"),
    ("内部封存", "内部封" + "存"),
    ("封存版本", "封存版" + "本"),
    ("撤回公开", "撤回公" + "开"),
    ("一并挂出", "一并挂" + "出"),
    ("上线流程", "上线流" + "程"),
    ("脱敏审查状态", "脱敏审查状" + "态"),
    ("脱敏审查结论", "脱敏审查结" + "论"),
    ("待命清单", "待命清" + "单"),
    ("内部工作流程", "内部工作流" + "程"),
    ("内部流程", "内部流" + "程"),
    ("内部留存", "内部留" + "存"),
    # 铁三角内部称呼（公开层禁词）
    ("codename_A", "\u5c0f\u5170"),
    ("codename_B", "\u5c0f\u8fea"),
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
        for label, token in FORBIDDEN:
            for match in re.finditer(re.escape(token), text):
                line = text[: match.start()].count("\n") + 1
                hits.append((rel, line, label))
    print("PUBLIC_WORKFLOW_LEAK=" + ("PASS" if not hits else "FAIL"))
    print("SCANNED_FILES=" + str(len(files)))
    print("ERRORS=" + str(len(hits)))
    for rel, line, label in hits[:40]:
        print("  INTERNAL_WORKFLOW_LEAK:%s:%d:%s" % (rel, line, label))
    return 0 if not hits else 2


if __name__ == "__main__":
    raise SystemExit(main())
