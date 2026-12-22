from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

from config import ENGINE_VERSION
from utils.doctor import render_doctor_report, run_doctor
from utils.io_helpers import ensure_utf8_console


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=f"Xray Proxy Engine {ENGINE_VERSION} — Environment Health Doctor (Windows 11 & Unrooted Android 16 / Termux)"
    )
    parser.add_argument(
        "--platform",
        choices=["auto", "android", "windows", "linux"],
        default="auto",
        help="Target OS profile (default: auto-detect)",
    )
    parser.add_argument("-i", "--input", type=Path, default=None, help="Optional proxy input file to verify")
    parser.add_argument("-s", "--sub", type=Path, default=None, help="Optional subscription file to verify")
    parser.add_argument("-o", "--output-dir", type=Path, default=Path("output"), help="Output directory to probe")
    parser.add_argument("--xray", type=Path, default=None, help="Explicit path to xray binary")
    parser.add_argument("--singbox", type=Path, default=None, help="Explicit path to sing-box binary")
    parser.add_argument("--upstream", type=str, default="", help="Optional upstream proxy URL for --network probe")
    parser.add_argument("--network", action="store_true", help="Also probe live DoH endpoints & anti-leak host public IP")
    parser.add_argument("--no-binary-smoke", action="store_true", help="Skip live `xray -test` / `sing-box check` execution probe")
    parser.add_argument("--json", action="store_true", help="Output structured JSON report")
    parser.add_argument("--strict", action="store_true", help="Exit with code 1 on warnings as well as failures")
    return parser.parse_args()


def main() -> None:
    ensure_utf8_console()
    args = _parse_args()
    try:
        report = asyncio.run(
            run_doctor(
                platform_override=args.platform,
                xray_path=args.xray,
                singbox_path=args.singbox,
                output_dir=args.output_dir,
                input_file=args.input,
                sub_file=args.sub,
                upstream_url=args.upstream,
                check_network=args.network,
                run_binary_smoke=not args.no_binary_smoke,
            )
        )
    except KeyboardInterrupt:
        sys.exit(130)
    render_doctor_report(report, as_json=args.json)
    sys.exit(report.exit_code(strict=args.strict))


if __name__ == "__main__":
    main()
