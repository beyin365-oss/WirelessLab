import json
from pathlib import Path
from datetime import datetime


def save_report(report):
    project_directory = Path(__file__).resolve().parent.parent
    reports_directory = project_directory / "reports"

    reports_directory.mkdir(exist_ok=True)

    timestamp = datetime.now().astimezone()

    filename = timestamp.strftime("diagnostic_%Y%m%d_%H%M%S.json")

    report_data = dict(report)
    report_data["generated_at"] = timestamp.isoformat()

    report_path = reports_directory / filename

    with report_path.open("w", encoding="utf-8") as file:
        json.dump(report_data, file, indent=4, ensure_ascii=False)

    return report_path
