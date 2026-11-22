# WirelessLab

WirelessLab is a modular toolkit for wireless hardware diagnostics, compatibility assessment, offline packet-capture analysis, and authorized security auditing.

Its long-term primary technical goal is carefully controlled packet-injection capability in an explicitly authorized lab. Readiness checks do not transmit packets and do not prove that injection works.

## Current areas
- Hardware and platform detection
- Environment and utility compatibility checks
- Network-interface and driver inspection
- USB discovery and identification
- USB descriptor reader source using libusb 1.0
- Chipset identification
- Wireless capability assessment
- Offline packet-capture reading and 802.11 frame analysis with Scapy
- Audit sessions and scope handling
- Diagnostic reports, history, import, and export
- Injection readiness gating and preparation status

Actual capabilities depend on the operating system, kernel, permissions, drivers, firmware, and connected hardware.

## Requirements
- Python 3
- Scapy 2.8.0
- Git
- For building `usb_descriptor_reader`: GCC or another C compiler, pkg-config, and libusb 1.0 development files
- Linux wireless and hardware utilities for the corresponding diagnostics

## Quick start

```bash
git clone https://github.com/beyin365-oss/WirelessLab.git
cd WirelessLab
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
python main.py
```

## Build the USB descriptor reader on Linux

```bash
gcc usb_descriptor_reader.c -o usb_descriptor_reader $(pkg-config --cflags --libs libusb-1.0)
```

The current USB bridge uses a Termux-specific USB file-descriptor handoff. A successful Linux build does not by itself make that bridge Linux-compatible.

## Documentation
- [Project context](docs/PROJECT_CONTEXT.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Development guide](docs/DEVELOPMENT.md)
- [Kali Linux laptop setup](docs/KALI_SETUP.md)
- [Portability and laptop migration](docs/PORTABILITY.md)
- [Safety and scope](docs/SAFETY_AND_SCOPE.md)
- [Roadmap](docs/ROADMAP.md)
- [AI coding-agent instructions](AGENTS.md)

## Platform notes
Kali Linux is the primary planned laptop environment. Termux is useful for development and limited diagnostics but does not guarantee low-level Wi-Fi access, monitor mode, or packet injection.

Kali commonly uses `sudo`; the current compatibility check looks for `su`, so its root-status result needs correction before being relied on under Kali.

## Development status
WirelessLab is under active development. Automated tests validate software logic, not physical adapter behavior. Hardware support must be verified on the actual laptop, adapter, kernel, and driver.

## Safety
Use only equipment and networks you own or are explicitly authorized to test. Diagnostics and readiness checks must remain non-transmitting. Any future active lab test must be scoped, authorized, and human-reviewed.
