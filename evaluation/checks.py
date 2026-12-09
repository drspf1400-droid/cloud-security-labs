"""Implemented checks and ground truth for the evaluation corpus.

The checks deliberately mirror the naive behaviour of a deterministic
scanner: they do not consult intent or compensating controls. The
ground truth does. The difference is what produces the measured false
positives, and it is reported rather than hidden.
"""

from evaluation.corpus import MGMT_PORTS, WEB_PORTS

ROOT_FLAGGED_VALUES = {"yes", "prohibit-password"}


def check_ssh_root_login(scenario):
    return (
        scenario["sshd"]["permit_root_login"]
        in ROOT_FLAGGED_VALUES
    )


def check_ssh_password_auth(scenario):
    return (
        scenario["sshd"]["password_authentication"]
        == "yes"
    )


def check_firewall(scenario):
    return not scenario["firewall_active"]


def check_management_ports(scenario):
    return any(
        port in MGMT_PORTS
        for port in scenario["open_ports"]
    )


def check_public_web_ports(scenario):
    return any(
        port in WEB_PORTS
        for port in scenario["open_ports"]
    )


CHECKS = {
    "ssh_root_login": check_ssh_root_login,
    "ssh_password_auth": check_ssh_password_auth,
    "firewall": check_firewall,
    "management_ports": check_management_ports,
    "public_web_ports": check_public_web_ports,
}


def ground_truth(scenario):
    """Human-labelled truth: intent and compensating controls count."""

    truth = {}
    truth["ssh_root_login"] = (
        scenario["sshd"]["permit_root_login"] == "yes"
    )
    truth["ssh_password_auth"] = (
        scenario["sshd"]["password_authentication"] == "yes"
    )
    truth["firewall"] = (
        not scenario["firewall_active"]
        and not scenario["compensating_control"]
    )
    truth["management_ports"] = any(
        port in MGMT_PORTS
        for port in scenario["open_ports"]
    )
    truth["public_web_ports"] = (
        any(port in WEB_PORTS for port in scenario["open_ports"])
        and scenario["web_intent"] == "unintentional"
    )
    return truth


def uncovered_violations(scenario):
    """Violations outside the implemented check set."""

    return (
        scenario["sshd"]["permit_empty_passwords"] == "yes"
    )
