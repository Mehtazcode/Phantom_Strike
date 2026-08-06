#!/usr/bin/env python3
"""
PhantomStrike — main.py
CLI entry point. Dispatches to each module based on the subcommand.

Usage:
    python main.py recon --target example.com
    python main.py scan --target 192.168.1.10 --ports 1-1000
    python main.py vuln --target http://localhost/dvwa --param id
    python main.py payload --type reverse_shell --lhost 10.0.0.5 --lport 4444 --lang python
    python main.py report --target example.com

As you build out each phase, the corresponding subcommand here will
start actually working. Right now, every subcommand runs but the
underlying module methods raise NotImplementedError with guidance on
what to build next — that's intentional, it's your TODO list made
executable.
"""

import argparse
from phantomstrike.core.banner import show_banner
from phantomstrike.utils import logger


def cmd_discover(args):
    from phantomstrike.discovery.endpoint_crawler import EndpointCrawler
    import json
    import os

    crawler = EndpointCrawler(
        args.target,
        cookie=args.cookie,
        max_depth=args.depth,
        max_pages=args.max_pages,
        rate_limit_ms=args.rate_limit_ms,
    )
    crawler.crawl()
    profile = crawler.build_profile()

    if not profile["endpoints"]:
        logger.warning(
            "No testable endpoints found -- if the target is a JS-heavy "
            "SPA (React/Angular/Vue), this crawler can't see anything "
            "loaded via client-side fetch/AJAX; a manually-written "
            "profile is still the way to cover those."
        )
        return

    output_path = args.output or f"profiles/discovered_{urlparse_netloc(args.target)}.json"
    os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
    with open(output_path, "w") as f:
        json.dump(profile, f, indent=2)

    logger.success(
        f"Discovered {len(profile['endpoints'])} testable endpoint(s), "
        f"profile saved to {output_path}"
    )
    logger.info(
        "Review the profile before running it -- especially 'auth' "
        "(left empty; discovery can't infer your login flow) and any "
        "fields the classifier may have guessed wrong on."
    )
    logger.info(f"Next: python3 main.py vuln --profile {output_path}")


def urlparse_netloc(url: str) -> str:
    """Small helper so cmd_discover can build a sane default output filename."""
    from urllib.parse import urlparse
    netloc = urlparse(url).netloc or url
    return netloc.replace(":", "_").replace(".", "_")


def cmd_recon(args):
    from phantomstrike.recon.recon_engine import ReconEngine
    engine = ReconEngine(args.target)
    engine.run_all(run_dorks=args.dorks)


def cmd_scan(args):
    from phantomstrike.scanner.port_scanner import PortScanner

    ports = None
    if args.ports:
        # supports "1-1000" or "22,80,443"
        if "-" in args.ports:
            start, end = args.ports.split("-")
            ports = list(range(int(start), int(end) + 1))
        else:
            ports = [int(p) for p in args.ports.split(",")]

    scanner = PortScanner(args.target, ports=ports)
    results = scanner.run()

    open_ports = [r for r in results if r["status"] == "open"]
    if open_ports:
        logger.success(f"Found {len(open_ports)} open port(s):")
        for r in open_ports:
            service = r.get("service", "unknown")
            banner = r.get("banner", "")
            preview = f" -- {banner[:60]}" if banner else ""
            logger.info(f"  {r['port']}/tcp  {service}{preview}")
    else:
        logger.warning("No open ports found")


def cmd_vuln(args):
    from phantomstrike.vuln.vuln_detector import VulnDetector

    if args.profile:
        # Profile-driven mode -- one JSON file describes every endpoint,
        # its params, and the auth flow, so a whole engagement runs from
        # a single flag instead of one --target/--param call per param
        # per endpoint. See profiles/dvwa_example.json for the shape.
        from phantomstrike.core.target_profile import TargetProfile, TargetProfileError
        try:
            profile = TargetProfile.from_file(args.profile)
        except TargetProfileError as e:
            logger.error(f"Failed to load profile: {e}")
            return

        if args.check_creds:
            # Credential check uses profile.auth directly -- it isn't
            # tied to any one endpoint, so no endpoint/loop needed.
            detector = VulnDetector(profile.target, profile=profile)
            detector.check_default_creds()
            return

        for endpoint in profile.endpoints:
            logger.info(f"--- Testing endpoint: {endpoint.url} ---")
            detector = VulnDetector(endpoint.url, profile=profile, endpoint=endpoint)
            detector.run_all()
        return

    # Legacy mode -- unchanged from the original implementation.
    if not args.target or not args.param:
        logger.error("--target and --param are required unless --profile is given")
        return

    extra_params = {}
    if args.extra_params:
        # "Submit=Submit,foo=bar" -> {"Submit": "Submit", "foo": "bar"}
        for pair in args.extra_params.split(","):
            key, _, value = pair.partition("=")
            extra_params[key.strip()] = value.strip()
    detector = VulnDetector(args.target, session_cookie=args.cookie, extra_params=extra_params)

    if args.check_creds:
        # Login-form mode -- args.target is treated as the login page
        # URL, not a vulnerable param page. Mutually exclusive with the
        # SQLi/XSS/LFI scan since a login page has no --param to test.
        detector.check_default_creds(args.target)
    else:
        detector.run_all(args.param)


def cmd_payload(args):
    from phantomstrike.payload.payload_gen import PayloadGenerator
    import os
    generator = PayloadGenerator(args.lhost, args.lport)
    payload = generator.generate(args.lang, encode=args.encode)

    if args.output:
        # Explicit path given -- write exactly there, no auto-naming.
        out_path = args.output
        with open(out_path, "w") as f:
            f.write(payload)
        logger.success(f"Payload saved to {out_path}")
    else:
        # No path given -- unchanged legacy behavior, print to stdout.
        print(payload)


def cmd_evade(args):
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


def cmd_report(args):
    from phantomstrike.report.report_gen import ReportGenerator
    generator = ReportGenerator(args.target)
    generator.generate(output_path=args.output)


def build_parser():
    parser = argparse.ArgumentParser(
        prog="phantomstrike",
        description="PhantomStrike — Modular Automated Red Team Framework",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # discover
    p_discover = subparsers.add_parser("discover", help="Crawl a target and auto-generate a vuln-scan profile JSON")
    p_discover.add_argument("--target", required=True, help="Base URL to crawl, e.g. http://127.0.0.1/dvwa")
    p_discover.add_argument("--cookie", default=None, help="Raw cookie header string, e.g. \"PHPSESSID=xxx; security=low\" -- needed to crawl pages behind login")
    p_discover.add_argument("--depth", type=int, default=2, help="Max crawl depth from --target (default: 2)")
    p_discover.add_argument("--max-pages", type=int, default=50, help="Max total pages to fetch, safety cap (default: 50)")
    p_discover.add_argument("--rate-limit-ms", type=int, default=100, help="Delay between requests in ms (default: 100)")
    p_discover.add_argument("--output", default=None, help="Output profile path (default: profiles/discovered_<host>.json)")
    p_discover.set_defaults(func=cmd_discover)

    # recon
    p_recon = subparsers.add_parser("recon", help="Run recon module against a target domain")
    p_recon.add_argument("--target", required=True, help="Target domain, e.g. example.com")
    p_recon.add_argument("--dorks", action="store_true", help="Also generate Google dork queries for this target")
    p_recon.set_defaults(func=cmd_recon)

    # scan
    p_scan = subparsers.add_parser("scan", help="Run port scanner against a target host")
    p_scan.add_argument("--target", required=True, help="Target IP or hostname")
    p_scan.add_argument("--ports", default=None, help="e.g. 1-1000 or 22,80,443")
    p_scan.set_defaults(func=cmd_scan)

    # vuln
    p_vuln = subparsers.add_parser("vuln", help="Run vulnerability detector against a target URL")
    p_vuln.add_argument("--target", default=None, help="Full target URL, e.g. http://localhost/dvwa (ignored if --profile is given)")
    p_vuln.add_argument("--param", default=None, help="Parameter name to test, e.g. id (ignored if --profile is given)")
    p_vuln.add_argument("--profile", default=None, help="Path to a target profile JSON -- runs every endpoint/param defined there instead of a single --target/--param call, e.g. profiles/dvwa_example.json")
    p_vuln.add_argument("--cookie", default=None, help="Raw cookie header string for authenticated testing, e.g. \"PHPSESSID=xxx; security=low\"")
    p_vuln.add_argument("--extra-params", default=None, help="Extra static form params as key=value,key2=value2 -- e.g. \"Submit=Submit\" for DVWA's SQLi page")
    p_vuln.add_argument("--check-creds", action="store_true", help="Test default credentials instead of the SQLi/XSS/LFI scan -- against --target as a login page in legacy mode, or against profile.auth in --profile mode")
    p_vuln.set_defaults(func=cmd_vuln)

    # payload
    p_payload = subparsers.add_parser("payload", help="Generate a reverse shell payload")
    p_payload.add_argument("--type", default="reverse_shell", choices=["reverse_shell"])
    p_payload.add_argument("--lhost", required=True, help="Attacker listener IP")
    p_payload.add_argument("--lport", required=True, type=int, help="Attacker listener port")
    p_payload.add_argument("--lang", required=True, choices=["bash", "python", "powershell", "php", "perl"])
    p_payload.add_argument("--encode", default=None, choices=["base64", "url"])
    p_payload.add_argument("--output", default=None, help="Save payload to this file path instead of printing to stdout")
    p_payload.set_defaults(func=cmd_payload)

    # evade
    p_evade = subparsers.add_parser("evade", help="Test WAF-evasion variants of existing SQLi payloads against a single target/param")
    p_evade.add_argument("--target", required=True, help="Full target URL, e.g. http://localhost/dvwa/vulnerabilities/sqli/")
    p_evade.add_argument("--param", required=True, help="Parameter name to test, e.g. id")
    p_evade.add_argument("--cookie", default=None, help="Raw cookie header string for authenticated testing, e.g. \"PHPSESSID=xxx; security=low\"")
    p_evade.add_argument("--extra-params", default=None, help="Extra static form params as key=value,key2=value2 -- e.g. \"Submit=Submit\" for DVWA's SQLi page")
    p_evade.add_argument("--rate-limit-ms", type=int, default=200, help="Delay between requests in ms (default: 200)")
    p_evade.set_defaults(func=cmd_evade)

    # report
    p_report = subparsers.add_parser("report", help="Generate a PDF report from saved JSON results")
    p_report.add_argument("--target", required=True, help="Target name used to find saved JSON results")
    p_report.add_argument("--output", default=None, help="Output PDF path")
    p_report.set_defaults(func=cmd_report)

    return parser


def main():
    show_banner()
    parser = build_parser()
    args = parser.parse_args()

    try:
        args.func(args)
    except NotImplementedError as e:
        logger.error(f"This module isn't built yet: {e}")
        logger.info("Check the module's docstrings for what to implement next.")


if __name__ == "__main__":
    main()
