import json
from pathlib import Path


def import_reports():
    project_directory = Path(__file__).resolve().parent.parent
    reports_directory = project_directory / "reports"

    import_directory = (
        Path.home()
        / "storage"
        / "shared"
        / "Download"
        / "WirelessLab"
    )

    reports_directory.mkdir(exist_ok=True)

    print("\n========== WIRELESSLAB ==========")
    print("         REPORT IMPORT")
    print("================================")

    if not import_directory.exists():
        print("\nNo exported reports directory found.")
        return

    reports = sorted(import_directory.glob("diagnostic_*.json"))

    if not reports:
        print("\nNo exported reports found.")
        return

    imported = 0
    skipped = 0

    for report in reports:
        try:
            with report.open("r", encoding="utf-8") as file:
                data = json.load(file)

            if (
                not isinstance(data, dict)
                or not isinstance(data.get("hardware"), dict)
                or not isinstance(data.get("compatibility"), dict)
            ):
                print(f"\nSkipped invalid report: {report.name}")
                skipped += 1
                continue

            destination = reports_directory / report.name

            if destination.exists():
                print(f"\nSkipped existing report: {report.name}")
                skipped += 1
                continue

            with destination.open("w", encoding="utf-8") as file:
                json.dump(data, file, indent=4, ensure_ascii=False)

            print(f"\nImported: {report.name}")
            imported += 1

        except (OSError, json.JSONDecodeError) as error:
            print(f"\nCould not import {report.name}: {error}")
            skipped += 1

    print("\n================================")
    print(f"Reports imported: {imported}")
    print(f"Reports skipped: {skipped}")
    print("Import completed.")
    print("================================")


if __name__ == "__main__":
    import_reports()
