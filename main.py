"""
WebSec Scanner — CLI Entry Point

Usage:
  python main.py scan   --target https://example.com
  python main.py server
  python main.py --help
"""
import asyncio
import sys
import os
import time

# Ensure project root on path
sys.path.insert(0, os.path.dirname(__file__))


def print_banner():
    print("""
\033[96m╔══════════════════════════════════════════════════════╗
║      WebSec Scanner v1.0  —  Security Testing Tool   ║
║      Educational Use Only | Authorized Targets Only   ║
╚══════════════════════════════════════════════════════╝\033[0m
""")


def print_disclaimer():
    print("""\033[93m⚠️  LEGAL DISCLAIMER
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  This tool is for EDUCATIONAL PURPOSES and AUTHORIZED
  SECURITY TESTING ONLY.

  Scanning systems without explicit written permission
  is ILLEGAL and may result in criminal prosecution.

  Only use this tool on:
    • Systems you own
    • Systems with explicit written authorization
    • Dedicated test environments (DVWA, WebGoat, etc.)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\033[0m
""")


async def run_scan(args):
    from config.settings import ScanConfig
    from scanner.orchestrator import ScanOrchestrator, ScanPhase
    from reports.reporter import Reporter

    config = ScanConfig(
        target=args.target,
        max_depth=args.depth,
        max_urls=args.max_urls,
        rate_limit=args.rate_limit,
        plugins=args.plugins.split(",") if args.plugins else [
            "headers", "cors", "redirect", "xss", "sqli", "sensitive_files"
        ],
        concurrency=args.concurrency,
        output_format=args.format,
        output_file=args.output,
    )

    print(f"\033[94m[~]\033[0m Target:     {config.target}")
    print(f"\033[94m[~]\033[0m Max depth:  {config.max_depth}")
    print(f"\033[94m[~]\033[0m Max URLs:   {config.max_urls}")
    print(f"\033[94m[~]\033[0m Rate limit: {config.rate_limit} req/s")
    print(f"\033[94m[~]\033[0m Plugins:    {', '.join(config.plugins)}")
    print()

    last_message = ""

    def on_progress(progress):
        nonlocal last_message
        msg = f"\r\033[94m[{progress.phase.value.upper():12}]\033[0m  {progress.message}   "
        if msg != last_message:
            print(msg, end="", flush=True)
            last_message = msg

    orchestrator = ScanOrchestrator(config, progress_callback=on_progress)
    result = await orchestrator.run()

    print("\n")

    # ── Print summary ──────────────────────────────────────────────────
    b = result.severity_breakdown()
    duration = round(result.progress.elapsed_seconds, 1)

    print("━" * 56)
    print(f"  Scan complete in {duration}s")
    print(f"  Endpoints discovered:  {len(result.endpoints)}")
    print(f"  Total findings:        {len(result.findings)}")
    print(f"  Risk score:            {result.risk_score}/100")
    print()
    print(f"  \033[91mCritical\033[0m  {b['critical']}")
    print(f"  \033[93mHigh    \033[0m  {b['high']}")
    print(f"  \033[33mMedium  \033[0m  {b['medium']}")
    print(f"  \033[92mLow     \033[0m  {b['low']}")
    print(f"  \033[94mInfo    \033[0m  {b['info']}")
    print("━" * 56)

    # Technologies
    if result.technologies:
        print("\n\033[94mTechnologies detected:\033[0m")
        for t in result.technologies:
            label = f"{t.name} {t.version or ''}".strip()
            print(f"  [{t.category}] {label}")

    # Top findings preview
    if result.findings:
        print("\n\033[94mTop findings:\033[0m")
        for f in result.findings[:10]:
            sev_colors = {
                "critical": "\033[91m",
                "high":     "\033[93m",
                "medium":   "\033[33m",
                "low":      "\033[92m",
                "info":     "\033[94m",
            }
            color = sev_colors.get(f.severity, "")
            print(f"  {color}[{f.severity.upper():8}]\033[0m {f.title}")
            print(f"           {f.endpoint}")
            if f.parameter:
                print(f"           Parameter: {f.parameter}")
            print()

    # ── Generate report ────────────────────────────────────────────────
    reporter = Reporter(result)
    output_file = args.output

    if args.format == "json":
        content = reporter.to_json()
        output_file = output_file or "report.json"
    elif args.format == "markdown":
        content = reporter.to_markdown()
        output_file = output_file or "report.md"
    else:
        content = reporter.to_html()
        output_file = output_file or "report.html"

    os.makedirs(os.path.dirname(os.path.abspath(output_file)), exist_ok=True) if os.path.dirname(os.path.abspath(output_file)) else None

    with open(output_file, "w", encoding="utf-8") as fh:
        fh.write(content)

    print(f"\033[92m[✓]\033[0m Report saved: {output_file}")


def main():
    import argparse

    print_banner()
    print_disclaimer()

    parser = argparse.ArgumentParser(
        description="WebSec Scanner — Professional Web Security Testing Tool"
    )
    subparsers = parser.add_subparsers(dest="command")

    # ── scan subcommand ──────────────────────────────────────────────
    scan_parser = subparsers.add_parser("scan", help="Run a security scan")
    scan_parser.add_argument("--target",      required=True, help="Target URL (e.g. https://example.com)")
    scan_parser.add_argument("--depth",       type=int,   default=3,   help="Crawl depth (default: 3)")
    scan_parser.add_argument("--max-urls",    type=int,   default=200, help="Max URLs to crawl (default: 200)")
    scan_parser.add_argument("--rate-limit",  type=float, default=5.0, help="Requests per second (default: 5)")
    scan_parser.add_argument("--concurrency", type=int,   default=5,   help="Concurrent workers (default: 5)")
    scan_parser.add_argument("--plugins",     type=str,   default="",  help="Comma-separated plugin list")
    scan_parser.add_argument("--format",      choices=["html","json","markdown"], default="html")
    scan_parser.add_argument("--output",      type=str,   default="report.html", help="Output file path")

    # ── server subcommand ────────────────────────────────────────────
    server_parser = subparsers.add_parser("server", help="Start the API server")
    server_parser.add_argument("--host", default="0.0.0.0")
    server_parser.add_argument("--port", type=int, default=8000)
    server_parser.add_argument("--reload", action="store_true")

    args = parser.parse_args()

    if args.command == "scan":
        # Confirm authorization
        print(f"\033[93mYou are about to scan: {args.target}\033[0m")
        confirm = input("Do you confirm you have authorization to scan this target? [y/N] ").strip().lower()
        if confirm != "y":
            print("Scan cancelled.")
            sys.exit(0)
        print()
        asyncio.run(run_scan(args))

    elif args.command == "server":
        import uvicorn
        print(f"\033[92m[✓]\033[0m Starting API server at http://{args.host}:{args.port}")
        print(f"\033[92m[✓]\033[0m API docs: http://localhost:{args.port}/docs")
        print(f"\033[92m[✓]\033[0m Open dashboard/index.html for the web dashboard\n")
        uvicorn.run(
            "api.app:app",
            host=args.host,
            port=args.port,
            reload=args.reload,
        )

    else:
        parser.print_help()


if __name__ == "__main__":
    main()
