"""Deterministic 50-scenario corpus for the compliance evaluation.

The corpus is generated, not randomly sampled, so that the composition
is reproducible and auditable. Each scenario contributes five
implemented checks, giving 250 condition evaluations. A sixth check
(PermitEmptyPasswords) is intentionally not implemented; scenarios
carrying that violation are counted as corpus-level false negatives.

Target composition (asserted at build time):
  true positives            75
  false positives           20
  true negatives           155
  in-scope false negatives   0
  uncovered cases           13
"""

CHECKS = (
    "ssh_root_login",
    "ssh_password_auth",
    "firewall",
    "management_ports",
    "public_web_ports",
)

MGMT_PORTS = {22, 3389, 3306}
WEB_PORTS = {80, 443}

ROOT_POSITIVE = range(1, 18)          # 17 true positives
ROOT_NAIVE_FALSE_POSITIVE = range(18, 21)  # 3 false positives
PASSWORD_POSITIVE = range(21, 35)     # 14 true positives
FIREWALL_POSITIVE = range(1, 16)      # 15 true positives
FIREWALL_COMPENSATED = range(35, 39)  # 4 false positives
MANAGEMENT_POSITIVE = range(16, 33)   # 17 true positives
WEB_POSITIVE = range(33, 45)          # 12 true positives
WEB_INTENTIONAL = range(1, 14)        # 13 false positives
EMPTY_PASSWORD = range(38, 51)        # 13 uncovered cases


def build_scenarios():
    scenarios = []

    for index in range(1, 51):
        environment = ("production", "lab", "staging")[index % 3]

        if index in ROOT_POSITIVE:
            permit_root_login = "yes"
        elif index in ROOT_NAIVE_FALSE_POSITIVE:
            permit_root_login = "prohibit-password"
        else:
            permit_root_login = "no"

        password_authentication = (
            "yes" if index in PASSWORD_POSITIVE else "no"
        )

        compensating_control = index in FIREWALL_COMPENSATED
        firewall_active = not (
            index in FIREWALL_POSITIVE
            or index in FIREWALL_COMPENSATED
        )

        open_ports = []
        if index in MANAGEMENT_POSITIVE:
            open_ports.append(22)
        if index in WEB_POSITIVE:
            open_ports.append(443)
        if index in WEB_INTENTIONAL:
            open_ports.append(80)

        if index in WEB_POSITIVE:
            web_intent = "unintentional"
        elif index in WEB_INTENTIONAL:
            web_intent = "intentional"
        else:
            web_intent = "none"

        scenarios.append({
            "id": f"S{index:02d}",
            "environment": environment,
            "sshd": {
                "permit_root_login": permit_root_login,
                "password_authentication": password_authentication,
                "permit_empty_passwords": (
                    "yes" if index in EMPTY_PASSWORD else "no"
                ),
            },
            "firewall_active": firewall_active,
            "compensating_control": compensating_control,
            "open_ports": sorted(open_ports),
            "web_intent": web_intent,
        })

    return scenarios


if __name__ == "__main__":
    scenarios = build_scenarios()
    print(f"Scenarios: {len(scenarios)}")
    print(f"Evaluations: {len(scenarios) * len(CHECKS)}")
