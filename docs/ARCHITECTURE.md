# Architecture

## Main entry point
Run the application from the repository root with:

```bash
python main.py
```

The main menu connects diagnostics, report management, USB and wireless hardware inspection, and the auditing workflow.

## Main areas

### `core/`
Platform compatibility, hardware detection, diagnostics, readiness reporting, and report-related functionality.

### `wireless/`
Network-interface discovery, driver detection, USB discovery and identification, chipset identification, and capability assessment.

### `wireless/injection/`
Injection capability verification, readiness assessment, preparation logic, and result recording. This layer gates readiness; it must not be treated as proof of successful packet transmission.

### `auditing/`
Audit menu, session management, capture reading, and audit workflow support. Capture parsing uses Scapy.

### `tests/`
Automated unit tests for adapter capabilities, inventory, and injection readiness gates.

### `usb_descriptor_reader.c`
A native C utility that uses libusb 1.0 to read USB device descriptor fields, including vendor ID, product ID, manufacturer, product name, USB version, and device class.

## Evidence and status vocabulary
- `AVAILABLE`: a command or operation was found and returned successfully.
- `DRIVER_REPORTED`: a driver report indicates a capability; it is not a runtime validation.
- `NOT_VERIFIED`: available evidence is insufficient.
- `BLOCKED`: readiness requirements are not met.
- `ELIGIBLE_FOR_MANUAL_REVIEW`: software gates passed, but a human must review authorization and lab conditions.
- `NOT_TESTED`: no actual test has been performed.

Never collapse these states into a generic “supported” label.
