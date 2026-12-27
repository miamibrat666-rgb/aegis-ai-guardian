"""Run a local Child Safety Watch demonstration with synthetic signals only."""
import json

from aegis.child_safety_watch import SignalCode, SignalSource, create_advisory


def main() -> None:
    examples = (
        (SignalCode.SUSPICIOUS_LINK_REPORTED, SignalSource.CHILD_OR_ADULT_REPORT),
        (SignalCode.CYBERBULLYING_REPORTED, SignalSource.CHILD_OR_ADULT_REPORT),
        (SignalCode.SMOKE_ALARM, SignalSource.APPROVED_HOME_SENSOR),
        (SignalCode.CARBON_MONOXIDE_ALARM, SignalSource.APPROVED_HOME_SENSOR),
        (SignalCode.WATER_LEAK, SignalSource.APPROVED_HOME_SENSOR),
    )
    print("AEGIS Child Safety Watch — SYNTHETIC DEMO ONLY")
    print("No devices, accounts, sensors, or personal data are accessed.\n")
    for code, source in examples:
        print(json.dumps(create_advisory(code, source).to_dict(), indent=2))
        print()


if __name__ == "__main__":
    main()
