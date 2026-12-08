#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Authoritative evaluation runner (Linux only).

For every scenario in eval/scenarios.json, it injects the scenario's "system
state" through PATH shims (fake sshd / ufw / ss / apt / apt-get), executes the
REAL checker.sh, collects the structured findings it produces, and maps them to
the same condition vocabulary as the oracle.

Run on Linux (or GitHub Actions ubuntu runner):

    python3 eval/run_eval.py
    python3 eval/compute_metrics.py
"""
import json
import os
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent

FINDING_TO_COND = {
    "SSH-001": "ssh_password_auth",
    "SSH-002": "ssh_root_login",
    "FW-001": "firewall",
    "UPD-001": "updates",
}

SHIMS = {
    # sshd -t -> ok ; sshd -T -> print the scenario config
    "sshd": "#!/bin/bash\nif [ \"$1\" = \"-T\" ]; then cat \"$EVAL_SSHD_OUT\"; fi\nexit 0\n",
    "ssh-keygen": "#!/bin/bash\nexit 0\n",
    "ufw": "#!/bin/bash\nif [ \"$1\" = \"status\" ]; then cat \"$EVAL_UFW_OUT\"; fi\nexit 0\n",
    "ss": "#!/bin/bash\nif [ \"$1\" = \"-lntupH\" ]; then cat \"$EVAL_SS_OUT\"; fi\nexit 0\n",
    "apt": "#!/bin/bash\nif [ \"$1\" = \"list\" ]; then cat \"$EVAL_APT_OUT\"; fi\nexit 0\n",
    "apt-get": "#!/bin/bash\nexit 0\n",
    "systemctl": "#!/bin/bash\nexit 1\n",
    "ping": "#!/bin/bash\nexit 0\n",
}


def sshd_output(sshd):
    lines = [
        "passwordauthentication %s" % sshd.get("PasswordAuthentication", "no"),
        "permitrootlogin %s" % sshd.get("PermitRootLogin", "no"),
        "permitemptypasswords %s" % sshd.get("PermitEmptyPasswords", "no"),
    ]
    return "\n".join(lines) + "\n"


def ufw_output(ufw):
    return "Status: %s\n" % ufw


def ss_output(ports):
    lines = []
    for p in ports:
        addr, _, port = p.rpartition(":")
        lines.append("tcp LISTEN 0 128 %s:%s 0.0.0.0:* users:((\"svc\",pid=1,fd=6))" % (addr, port))
    return "\n".join(lines) + ("\n" if lines else "")


def apt_output(updates):
    lines = []
    for i in range(updates):
        lines.append("pkg%d/jammy-updates 1.0.%d amd64 [upgradable from: 1.0.%d]" % (i, i, i - 1))
    return "\n".join(lines) + ("\n" if lines else "")


def detected_conditions(findings_file):
    if not findings_file.exists():
        return []
    conds = []
    for line in findings_file.read_text().splitlines():
        line = line.strip()
        if not line:
            continue
        f = json.loads(line)
        fid = f.get("finding_id", "")
        if fid in FINDING_TO_COND:
            conds.append(FINDING_TO_COND[fid])
        elif fid.startswith("NET-"):
            conds.append("public_port")
    return sorted(set(conds))


def main():
    sys.path.insert(0, str(HERE))
    import generate_fixtures
    scenarios = generate_fixtures.generate(50)

    out_root = HERE / "out"
    out_root.mkdir(exist_ok=True)

    results = []
    for s in scenarios:
        sid = s["id"]
        run_dir = out_root / sid
        run_dir.mkdir(exist_ok=True)

        bin_dir = run_dir / "bin"
        bin_dir.mkdir(exist_ok=True)

        # write input files
        (run_dir / "sshd.out").write_text(sshd_output(s["sshd"]))
        (run_dir / "ufw.out").write_text(ufw_output(s["ufw"]))
        (run_dir / "ss.out").write_text(ss_output(s["ports"]))
        (run_dir / "apt.out").write_text(apt_output(s["updates"]))

        # write shims
        for name, script in SHIMS.items():
            p = bin_dir / name
            p.write_text(script)
            os.chmod(p, 0o755)

        findings_file = run_dir / "findings.jsonl"
        env = dict(os.environ)
        env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
        env["STRUCTURED_FINDINGS_FILE"] = str(findings_file)
        env["EVAL_SSHD_OUT"] = str(run_dir / "sshd.out")
        env["EVAL_UFW_OUT"] = str(run_dir / "ufw.out")
        env["EVAL_SS_OUT"] = str(run_dir / "ss.out")
        env["EVAL_APT_OUT"] = str(run_dir / "apt.out")

        proc = subprocess.run(["bash", "checker.sh"], cwd=str(REPO), env=env,
                              capture_output=True, text=True)
        log = run_dir / "checker.log"
        log.write_text(proc.stdout + "\n--- stderr ---\n" + proc.stderr)

        detected = detected_conditions(findings_file)
        results.append({"id": sid, "oracle_violations": s["oracle_violations"],
                        "detected": detected})

    (HERE / "results.json").write_text(json.dumps(results, indent=2, ensure_ascii=False) + "\n")
    print("[+] ran %d scenarios -> eval/results.json" % len(results))


if __name__ == "__main__":
    main()
