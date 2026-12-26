# -*- coding: utf-8 -*-
"""公开仓库三道门禁统一入口：任一失败即退出码 2（CI 卡点，不接受人工放行）。

用法：python verify/run_gates.py
"""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
GATES = [
    ("公开内容流程泄露", "check_public_workflow_leak.py"),
    ("禁字与内部代号", "check_forbidden_char.py"),
    ("凭据与主机指纹", "check_secrets.py"),
]


def main():
    failed = []
    for title, script in GATES:
        print("=" * 60)
        print("GATE: %s (%s)" % (title, script))
        r = subprocess.run([sys.executable, os.path.join(HERE, script)],
                           capture_output=True, text=True)
        sys.stdout.write(r.stdout or "")
        if r.stderr:
            sys.stderr.write(r.stderr)
        print("GATE_EXIT=%d" % r.returncode)
        if r.returncode != 0:
            failed.append(title)
    print("=" * 60)
    if failed:
        print("GATES=FAIL (%s)" % ", ".join(failed))
        return 2
    print("GATES=PASS (%d/%d)" % (len(GATES), len(GATES)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
