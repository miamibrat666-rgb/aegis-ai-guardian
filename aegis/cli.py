"""Command-line interface for AEGIS AI Guardian."""
import argparse
from .guardian import Guardian


def main():
    parser = argparse.ArgumentParser(description="AEGIS AI Guardian prototype")
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("check", help="inspect text")
    check.add_argument("text")
    reset = sub.add_parser("reset", help="reset gateway isolation")
    reset.add_argument("--admin-confirm", action="store_true")
    args = parser.parse_args()
    guardian = Guardian()
    if args.command == "check":
        result = guardian.inspect(args.text)
        print(f"{result.decision.value}: {result.rule_id} — {result.reason}")
        return 0 if result.decision.value == "ALLOW" else 2
    guardian.reset(admin_confirm=args.admin_confirm)
    print("AEGIS gateway isolation state reset.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
