from .compatibility import collect_compatibility


def generate_readiness_report():
    results = collect_compatibility()

    print("\n========== WIRELESSLAB ==========")
    print("         READINESS REPORT")
    print("================================")

    print("\n[PLATFORM]")
    print(f"System: {results['platform']}")
    print(f"Architecture: {results['architecture']}")

    print("\n[ENVIRONMENT]")
    print(f"Root access: {results['root_access']}")
    print(f"Network access: {results['network_access']}")

    print("\n[UTILITIES]")

    for name, status in results["utilities"].items():
        print(f"{name}: {status}")

    print("\n[WIRELESS CAPABILITIES]")

    for name, status in results["wireless_capabilities"].items():
        print(f"{name}: {status}")

    print("\n[OVERALL STATUS]")

    ready = (
        results["root_access"] == "AVAILABLE"
        and results["network_access"] == "AVAILABLE"
    )

    if ready:
        print("BASIC ENVIRONMENT CHECKS PASSED.")
        print("Wireless hardware verification is still required.")
    else:
        print("NOT READY FOR ACTIVE WIRELESS TESTING.")

    print("\n================================")
    print("Readiness report completed.")
    print("================================")

    return results


if __name__ == "__main__":
    generate_readiness_report()
