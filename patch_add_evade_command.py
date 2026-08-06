#!/usr/bin/env python3
"""
Patch: add `evade` subcommand to main.py (Phase 4.5 -- WAF Evasion).
Run from PhantomStrike project root: python3 patch_add_evade_command.py
"""

path = "main.py"

with open(path, "r") as f:
    content = f.read()

# --- Patch 1: cmd_evade() function -----------------------------------

old_1 = "def cmd_report(args):"

new_1 = '''def cmd_evade(args):
    from phantomstrike.vuln.waf_evasion import WAFEvasionTester

    extra_params = {}
    if args.extra_params:
        # "Submit=Submit,foo=bar" -> {"Submit": "Submit", "foo": "bar"}
        for pair in args.extra_params.split(","):
            key, _, value = pair.partition("=")
            extra_params[key.strip()] = value.strip()

    tester = WAFEvasionTester(
        args.target,
        args.param,
        session_cookie=args.cookie,
        extra_params=extra_params,
        rate_limit_ms=args.rate_limit_ms,
    )
    tester.run()


def cmd_report(args):'''

assert old_1 in content, "PATCH 1 FAILED: cmd_report anchor not found -- aborting, no changes written"
content = content.replace(old_1, new_1)

# --- Patch 2: `evade` argparse subparser -------------------------------

old_2 = '''    # report
    p_report = subparsers.add_parser("report", help="Generate a PDF report from saved JSON results")'''

new_2 = '''    # evade
    p_evade = subparsers.add_parser("evade", help="Test WAF-evasion variants of existing SQLi payloads against a single target/param")
    p_evade.add_argument("--target", required=True, help="Full target URL, e.g. http://localhost/dvwa/vulnerabilities/sqli/")
    p_evade.add_argument("--param", required=True, help="Parameter name to test, e.g. id")
    p_evade.add_argument("--cookie", default=None, help="Raw cookie header string for authenticated testing, e.g. \\"PHPSESSID=xxx; security=low\\"")
    p_evade.add_argument("--extra-params", default=None, help="Extra static form params as key=value,key2=value2 -- e.g. \\"Submit=Submit\\" for DVWA's SQLi page")
    p_evade.add_argument("--rate-limit-ms", type=int, default=200, help="Delay between requests in ms (default: 200)")
    p_evade.set_defaults(func=cmd_evade)

    # report
    p_report = subparsers.add_parser("report", help="Generate a PDF report from saved JSON results")'''

assert old_2 in content, "PATCH 2 FAILED: report subparser anchor not found -- aborting, no changes written"
content = content.replace(old_2, new_2)

with open(path, "w") as f:
    f.write(content)

print("Patch applied successfully to", path)
