#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
PREVIEW ONLY — does not run the real checker.

Faithfully transcribes the detection rules of the Linux Security Checker's bash
scripts (ssh_check.sh, firewall_check.sh, ports_check.sh, updates_check.sh) so
that you can sanity-check the corpus and see expected metrics without Linux.

The authoritative numbers come from `eval/run_eval.py`, which executes the real
bash checker against these same fixtures.
"""
import json
import pathlib

from generate_fixtures import generate
import compute_metrics


def checker_detect(sshd, ufw, ports, updates):
    det = []
    if sshd.get("PasswordAuthentication") == "yes":
        det.append("ssh_password_auth")
    # faithful: checker greps `permitrootlogin (yes|without-password)`
    if sshd.get("PermitRootLogin") in ("yes", "without-password"):
        det.append("ssh_root_login")
    if ufw != "active":
        det.append("firewall")
    for p in ports:
        if p.startswith(("0.0.0.0:", "[::]:")):
            port = p.rsplit(":", 1)[1]
            if port != "22" and port.isdigit():
                det.append("public_port")
    if updates > 0:
        det.append("updates")
    return det


def main():
    here = pathlib.Path(__file__).resolve().parent
    scenarios = generate(50)
    results = []
    for s in scenarios:
        det = checker_detect(s["sshd"], s["ufw"], s["ports"], s["updates"])
        results.append({"id": s["id"], "oracle_violations": s["oracle_violations"],
                        "detected": det})
    (here / "results.json").write_text(json.dumps(results, indent=2, ensure_ascii=False) + "\n")
    m = compute_metrics.compute(results)
    (here / "metrics.json").write_text(json.dumps(m, indent=2, ensure_ascii=False) + "\n")
    print(compute_metrics.render(m))
    print("\n[+] PREVIEW results written (run eval/run_eval.py on Linux for authoritative numbers)")


if __name__ == "__main__":
    main()
