from core.hardware_detection import detect_hardware
from core.compatibility import check_compatibility
from core.readiness_report import generate_readiness_report
from core.diagnostics import display_diagnostics
from core.report_storage import save_report
from core.report_history import view_saved_reports, open_latest_report
from core.report_export import export_reports
from core.report_import import import_reports
from wireless.usb_detection import display_usb_information, detect_usb_devices
from wireless.usb_identification import identify_detected_devices
from wireless.usb_descriptor_bridge import display_usb_descriptor_results
from wireless.capability_assessment import collect_capability_assessment, display_capability_assessment
from wireless.driver_detection import display_driver_information
from wireless.chipset_identification import identify_chipset, display_chipset_identification
from auditing.menu import show_audit_menu


def show_menu():
    while True:
        print("\n========== WIRELESSLAB ==========")
        print("       WIRELESS SECURITY TOOL")
        print("================================")
        print("1. Hardware Detection")
        print("2. Compatibility Check")
        print("3. Readiness Report")
        print("4. Refresh All Checks")
        print("5. Central Diagnostics")
        print("6. View Saved Reports")
        print("7. Open Latest Report")
        print("8. Export Diagnostic Reports")
        print("9. Import Diagnostic Reports")
        print("10. USB Detection")
        print("11. USB Identification")
        print("12. USB Descriptor Inspection")
        print("13. Wireless Capability Assessment")
        print("14. Wireless Driver Detection")
        print("15. Chipset Identification")
        print("16. Audit Workflow")
        print("17. Exit")
        print("================================")

        choice = input("Select an option: ").strip()

        if choice == "1":
            detect_hardware()

        elif choice == "2":
            check_compatibility()

        elif choice == "3":
            generate_readiness_report()

        elif choice == "4":
            detect_hardware()
            check_compatibility()
            generate_readiness_report()

        elif choice == "5":
            report = display_diagnostics()
            saved_path = save_report(report)
            print(f"\nReport saved: {saved_path}")

        elif choice == "6":
            view_saved_reports()

        elif choice == "7":
            open_latest_report()

        elif choice == "8":
            export_reports()

        elif choice == "9":
            import_reports()

        elif choice == "10":
            display_usb_information()

        elif choice == "11":
            report = detect_usb_devices()
            identify_detected_devices(report)

        elif choice == "12":
            display_usb_descriptor_results()

        elif choice == "13":
            report = collect_capability_assessment()
            display_capability_assessment(report)

        elif choice == "14":
            display_driver_information()

        elif choice == "15":
            usb_report = detect_usb_devices()
            devices = usb_report.get("devices", []) if isinstance(usb_report, dict) else []
            if devices:
                for device in devices:
                    display_chipset_identification(identify_chipset(device))
            else:
                print("\nNo USB devices available for chipset identification.")
                print("Chipset: UNKNOWN")
                print("Driver Support: NOT_VERIFIED")

        elif choice == "16":
            show_audit_menu()

        elif choice == "17":
            print("\nWirelessLab closed.")
            break

        else:
            print("\nInvalid option. Please try again.")


if __name__ == "__main__":
    show_menu()
