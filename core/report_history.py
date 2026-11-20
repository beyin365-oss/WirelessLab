import json
from pathlib import Path


def get_reports_directory():
    project_directory = Path(__file__).resolve().parent.parent
    return project_directory / "reports"


def list_reports():
    reports_directory = get_reports_directory()
    reports_directory.mkdir(exist_ok=True)

    reports = sorted(
        reports_directory.glob("diagnostic_*.json"),
        key=lambda file: file.stat().st_mtime,
        reverse=True
    )

    return reports


def view_saved_reports():
    reports = list_reports()

    print("\n========== WIRELESSLAB ==========")
    print("         REPORT HISTORY")
    print("================================")

    if not reports:
        print("\nNo saved reports found.")
        return

    print(f"\nTotal reports: {len(reports)}")

    for index, report in enumerate(reports, start=1):
        print(f"\n{index}. {report.name}")
        print(f"   Size: {report.stat().st_size} bytes")

    print("\n================================")


def open_latest_report():
    reports = list_reports()

    if not reports:
        print("\nNo saved reports available.")
        return

    latest = reports[0]

    try:
        with latest.open("r", encoding="utf-8") as file:
            data = json.load(file)

        print("\n========== LATEST REPORT ==========")
        print(f"Filename: {latest.name}")
        print(f"Generated: {data.get('generated_at', 'Unknown')}")

        print("\n[DEVICE]")
        for key, value in data.get("hardware", {}).items():
            print(f"{key}: {value}")

        print("\n[COMPATIBILITY]")
        compatibility = data.get("compatibility", {})

        for key, value in compatibility.items():
            if isinstance(value, dict):
                print(f"\n{key}:")
                for item, status in value.items():
                    print(f"  {item}: {status}")
            else:
                print(f"{key}: {value}")

        print("\n===================================")

    except (OSError, json.JSONDecodeError) as error:
        print(f"\nCould not open report: {error}")


if __name__ == "__main__":
    view_saved_reports()
