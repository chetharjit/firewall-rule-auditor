# Firewall Rule Auditor

A small Python CLI that reviews simplified firewall policies and highlights allow rules with an unrestricted source, destination, or destination port. It runs locally with synthetic data and uses only Python’s standard library.

## Run the demo

With Python 3 installed, run this from the repository folder.

```bash
python3 audit_firewall.py
```

Expected output

```text
Rule 2 (Open SSH): unrestricted source
Rule 3 (Temporary exception): unrestricted source, unrestricted destination, unrestricted destination port
Reviewed 4 rule(s). Flagged 2 for review.
```

## Review a JSON file

Save a JSON array of rules as `rules.json`.

```json
[
  {
    "name": "Open HTTPS",
    "action": "allow",
    "source": "0.0.0.0/0",
    "destination": "198.51.100.10/32",
    "port": 443
  }
]
```

```bash
python3 audit_firewall.py rules.json
```

Use `allow` or `deny` for the action. For source and destination, use IPv4 or IPv6 CIDR notation or `"any"`. A `/0` network is unrestricted for its address family. For ports, use an integer from 1 to 65535 or `"any"`.

Each allow rule is reviewed independently. Findings are prompts for manual review. The tool does not calculate effective access from rule order, zones, address groups, or NAT.
