# WirelessLab — Project Context

## Mission
WirelessLab is a modular wireless diagnostics and authorized wireless security auditing toolkit. It aims to make hardware, driver, operating-system, and test-readiness information understandable before any active lab test is considered.

## Primary goal
The long-term primary technical goal is packet injection in an explicitly authorized, controlled lab environment. The current project must not confuse readiness assessment with actual packet transmission.

## Current implemented areas
Based on the current repository inspection:
- Hardware and platform detection.
- Environment compatibility checks.
- Network-interface and driver inspection.
- USB device discovery and identification.
- USB descriptor reading through a small C program using libusb 1.0.
- Chipset identification using local project data.
- Wireless capability assessment.
- Offline packet-capture reading and 802.11 frame analysis using Scapy.
- Audit-session and scope handling.
- Diagnostic reports, report history, import, and export.
- Injection readiness gating and preparation status reporting.

Feature availability depends on platform, permissions, drivers, and hardware.

## Current injection status
The readiness gate can return `BLOCKED` or `ELIGIBLE_FOR_MANUAL_REVIEW`. Eligibility is not proof that injection works. The current preparation path does not transmit packets. Execution and transmission must remain untested until a safe, authorized hardware test is designed and performed.

## Verified development environment
The project has been developed in Android Termux on a TECNO Android device.
Observed versions and utilities during the latest inspection:
- Python 3.13
- Scapy 2.8.0
- GCC available
- pkg-config available
- `ip` available
- `lsusb` and `lspci` available through Android system paths
- `iw`, `rfkill`, and `libusb-1.0` command lookup unavailable in that Termux environment

The C source includes `<libusb-1.0/libusb.h>` and links against libusb 1.0. The actual laptop build command must use the distribution's libusb development package.

## Known platform caveats
- Termux's Android sandbox does not imply access to low-level Wi-Fi operations.
- USB descriptor access in the current C program expects a file descriptor supplied through `TERMUX_USB_FD`; this is a Termux-specific handoff convention and is not a general Linux USB access method.
- `core/compatibility.py` currently checks for `su` to assess root access. Kali commonly uses `sudo`, so this check may report an inaccurate result on Kali until adjusted and tested.
- A driver-reported monitor-mode capability is not the same as a successful runtime test.
- A compatible adapter is not guaranteed merely because a laptop has built-in Wi-Fi.

## Source of truth
The repository code and tests are authoritative. Documentation must be updated whenever implementation changes.
