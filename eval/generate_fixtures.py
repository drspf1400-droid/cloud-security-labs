#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Generates a labeled evaluation corpus for the Linux Security Checker.

Each scenario is a synthetic "system state" plus an independent ground-truth
label (the ORACLE). The oracle follows standard hardening practice (CIS/STIG),
NOT the checker's own code, so that detection metrics are meaningful:

  - ssh_password_auth : violation iff PasswordAuthentication == yes
  - ssh_root_login    : violation iff PermitRootLogin == yes
                        (prohibit-password / no are compliant per CIS 5.2.10)
  - ssh_empty_password: violation iff PermitEmptyPasswords == yes
                        (the checker does NOT check this -> expected FN)
  - firewall          : violation iff ufw is not active
  - public_port       : violation iff a non-22/80/443 port is bound to 0.0.0.0/[::]
                        (80/443 are treated as intended web ports -> expected FP)
  - updates           : violation iff upgradable packages > 0
"""
import json
import random
import pathlib

TYPES = ["ssh_password_auth", "ssh_root_login", "ssh_empty_password",
         "firewall", "public_port", "updates"]


def oracle(sshd, ufw, ports, updates):
    v = []
    if sshd.get("PasswordAuthentication") == "yes":
        v.append("ssh_password_auth")
    if sshd.get("PermitRootLogin") == "yes":
        v.append("ssh_root_login")
    if sshd.get("PermitEmptyPasswords") == "yes":
        v.append("ssh_empty_password")
    if ufw != "active":
        v.append("firewall")
    for p in ports:
        if p.startswith(("0.0.0.0:", "[::]:")):
            port = p.rsplit(":", 1)[1]
            if port not in ("22", "80", "443") and port.isdigit():
                v.append("public_port")
    if updates > 0:
        v.append("updates")
    return v


def make_scenario(i, sshd, ufw, ports, updates):
    return {
        "id": "S%03d" % i,
        "sshd": sshd,
        "ufw": ufw,
        "ports": ports,
        "updates": updates,
        "oracle_violations": oracle(sshd, ufw, ports, updates),
    }


def generate(n=50, seed=42):
    rnd = random.Random(seed)
    scenarios = []

    # ---- forced edge cases (guarantee FN/FP coverage) ----
    # 1) PermitEmptyPasswords=yes -> oracle flags, checker misses (FN)
    scenarios.append(make_scenario(1, dict(PasswordAuthentication="no", PermitRootLogin="no",
                                           PermitEmptyPasswords="yes"), "active", ["0.0.0.0:22"], 0))
    # 2) public 443 on a web server -> checker flags, oracle compliant (FP)
    scenarios.append(make_scenario(2, dict(PasswordAuthentication="no", PermitRootLogin="no",
                                           PermitEmptyPasswords="no"), "active", ["0.0.0.0:443"], 0))
    # 3) public 80 (FP) + empty passwords (FN) together
    scenarios.append(make_scenario(3, dict(PasswordAuthentication="yes", PermitRootLogin="prohibit-password",
                                           PermitEmptyPasswords="yes"), "active", ["0.0.0.0:80"], 0))
    # 4) clean, fully hardened host (all TN)
    scenarios.append(make_scenario(4, dict(PasswordAuthentication="no", PermitRootLogin="no",
                                           PermitEmptyPasswords="no"), "active", ["0.0.0.0:22"], 0))
    # 5) everything wrong at once (many TP)
    scenarios.append(make_scenario(5, dict(PasswordAuthentication="yes", PermitRootLogin="yes",
                                           PermitEmptyPasswords="yes"), "inactive",
                                   ["0.0.0.0:8080", "127.0.0.1:3306"], 12))
    # 6) prohibit-password only -> compliant, checker must NOT flag (TN)
    scenarios.append(make_scenario(6, dict(PasswordAuthentication="no", PermitRootLogin="prohibit-password",
                                           PermitEmptyPasswords="no"), "active", [], 0))
    # 7) public non-web port 8080 -> violation (TP)
    scenarios.append(make_scenario(7, dict(PasswordAuthentication="no", PermitRootLogin="no",
                                           PermitEmptyPasswords="no"), "active", ["0.0.0.0:8080"], 0))
    # 8) updates available only -> TP
    scenarios.append(make_scenario(8, dict(PasswordAuthentication="no", PermitRootLogin="no",
                                           PermitEmptyPasswords="no"), "active", ["0.0.0.0:22"], 5))

    # ---- randomized remainder ----
    while len(scenarios) < n:
        password = rnd.choice(["yes", "no"])
        root = rnd.choice(["no", "no", "prohibit-password", "yes"])
        empty = "yes" if rnd.random() < 0.18 else "no"
        ufw = rnd.choice(["active", "active", "inactive"])
        updates = rnd.choice([0, 0, 0, rnd.randint(1, 15)])
        port_choices = [
            [],
            ["0.0.0.0:22"],
            ["0.0.0.0:8080"],
            ["0.0.0.0:443"],
            ["0.0.0.0:80"],
            ["127.0.0.1:3306"],
            ["0.0.0.0:22", "0.0.0.0:8080"],
            ["0.0.0.0:22", "0.0.0.0:443"],
        ]
        ports = rnd.choice(port_choices)
        scenarios.append(make_scenario(len(scenarios) + 1,
                                       dict(PasswordAuthentication=password, PermitRootLogin=root,
                                            PermitEmptyPasswords=empty), ufw, ports, updates))

    scenarios.sort(key=lambda s: s["id"])
    return scenarios


def main():
    out_dir = pathlib.Path(__file__).resolve().parent / "out"
    out_dir.mkdir(exist_ok=True)
    scenarios = generate(50)
    path = pathlib.Path(__file__).resolve().parent / "scenarios.json"
    path.write_text(json.dumps(scenarios, indent=2, ensure_ascii=False) + "\n")
    print(f"[+] wrote {len(scenarios)} scenarios to {path}")


if __name__ == "__main__":
    main()
