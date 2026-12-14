"""Review simplified firewall rules for overly broad allow entries."""

import argparse
import json
from ipaddress import ip_network
from pathlib import Path


DEMO_RULES = [
    {
        "name": "Office HTTPS",
        "action": "allow",
        "source": "192.0.2.0/24",
        "destination": "198.51.100.10/32",
        "port": 443,
    },
    {
        "name": "Open SSH",
        "action": "allow",
        "source": "0.0.0.0/0",
        "destination": "198.51.100.20/32",
        "port": 22,
    },
    {
        "name": "Temporary exception",
        "action": "allow",
        "source": "any",
        "destination": "::/0",
        "port": "any",
    },
    {
        "name": "Default deny",
        "action": "deny",
        "source": "any",
        "destination": "any",
        "port": "any",
    },
]


def is_unrestricted(address):
    if not isinstance(address, str):
        raise ValueError("addresses must be CIDR strings or 'any'")
    return address == "any" or ip_network(address).prefixlen == 0


def audit_rules(rules):
    if not isinstance(rules, list):
        raise ValueError("expected a JSON array of rules")

    findings = []
    for position, rule in enumerate(rules, start=1):
        try:
            if not isinstance(rule, dict):
                raise ValueError("expected a rule object")
            name = rule["name"]
            if not isinstance(name, str) or not name.strip():
                raise ValueError("name must be a non-empty string")
            action = rule["action"]
            if action not in ("allow", "deny"):
                raise ValueError("action must be 'allow' or 'deny'")

            source_is_any = is_unrestricted(rule["source"])
            destination_is_any = is_unrestricted(rule["destination"])
            port = rule["port"]
            if port != "any" and (type(port) is not int or not 1 <= port <= 65535):
                raise ValueError("port must be an integer from 1 to 65535 or 'any'")
        except KeyError as error:
            raise ValueError(f"rule {position} is missing {error.args[0]!r}") from error
        except ValueError as error:
            raise ValueError(f"rule {position}: {error}") from error

        if action == "deny":
            continue
        reasons = []
        if source_is_any:
            reasons.append("unrestricted source")
        if destination_is_any:
            reasons.append("unrestricted destination")
        if port == "any":
            reasons.append("unrestricted destination port")
        if reasons:
            findings.append((position, name, reasons))
    return findings


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rules", type=Path, nargs="?", help="JSON file; omit for demo")
    args = parser.parse_args()
    try:
        rules = DEMO_RULES if args.rules is None else json.loads(
            args.rules.read_text(encoding="utf-8")
        )
        findings = audit_rules(rules)
    except (OSError, ValueError) as error:
        parser.error(str(error))

    for position, name, reasons in findings:
        print(f"Rule {position} ({name}): {', '.join(reasons)}")
    print(f"Reviewed {len(rules)} rule(s). Flagged {len(findings)} for review.")


if __name__ == "__main__":
    main()
