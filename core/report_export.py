import shutil
from pathlib import Path

from .report_history import list_reports


def export_reports():
    reports = list_reports()

    if not reports:
        print("\nNo reports available to export.")
        return

    export_directory = Path.home() / "storage" / "shared" / "Download" / "WirelessLab"
    export_directory.mkdir(parents=True, exist_ok=True)

    exported = 0

    for report in reports:
        destination = export_directory / report.name
        shutil.copy2(report, destination)
        exported += 1

    print("\n========== WIRELESSLAB ==========")
    print("         REPORT EXPORT")
    print("================================")
    print(f"\nReports exported: {exported}")
    print(f"Destination: {export_directory}")
    print("\nExport completed successfully.")
    print("================================")


if __name__ == "__main__":
    export_reports()
