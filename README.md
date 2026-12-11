# WirelessLab

WirelessLab is a unified wireless diagnostics and authorized wireless security auditing toolkit.

It combines hardware discovery, compatibility assessment, wireless capability evaluation, offline capture analysis, authorization-controlled auditing, password security assessment, router configuration auditing, and legitimate saved-credential recovery.

The project is under active development.

## Core capabilities

### 1. Hardware diagnostics
- Hardware and platform detection.
- USB discovery and identification.
- USB descriptor inspection.
- Chipset and driver identification.
- Compatibility assessment.
- Diagnostic reports, history, import and export.

### 2. Wireless capability assessment
- Read-only environment preflight checks.
- Wireless interface discovery.
- Monitor-mode capability assessment.
- Driver and chipset evidence collection.
- Permission and environment restriction detection.
- Injection readiness reporting.

### 3. Controlled hardware verification
Software preparation and readiness assessment are implemented. Physical verification requires compatible Linux hardware, drivers, firmware, permissions and an explicitly authorized lab.

Readiness does not prove that packet injection works.

### 4. Wireless capture analysis
- Offline PCAP and PCAPNG inspection.
- 802.11 management, control and data frame analysis.
- BSSID and SSID extraction.
- Advertised wireless security analysis.
- WPA/WPA2/WPA3 observations.
- Passive EAPOL-Key message-type observations.

Observing all four EAPOL message types does not prove they belong to one verified handshake. Sensitive key material is not included in capture audit findings.

### 5. Security auditing
Authorization-controlled workflows include:

- Passive diagnostics.
- Injection readiness assessment.
- Offline capture analysis.
- Password security assessment.
- Router configuration auditing.
- Saved credential recovery from user-provided exports.

Audit sessions define a target, scope, authorization declaration, permitted tests and expiration.

Password assessments store assessment results, not the entered password.

Router auditing supports JSON, TXT, CONF, CFG and INI configuration files. Detection depends on supported configuration patterns.

Credential recovery supports user-provided JSON, INI, CONF, CFG, TXT and NetworkManager exports. It does not bypass Android's protected credential storage.

## Requirements

- Python 3.
- Scapy 2.8.0.
- Git.
- Linux wireless and hardware utilities where required.

Optional USB descriptor reader compilation requires GCC, pkg-config and libusb 1.0 development files.

## Installation

Clone the repository:

    git clone https://github.com/beyin365-oss/WirelessLab.git
    cd WirelessLab

Create a virtual environment:

    python3 -m venv .venv
    source .venv/bin/activate

Install dependencies:

    python -m pip install --upgrade pip
    python -m pip install -r requirements.txt

Run tests:

    python -m unittest discover -s tests -v

Launch:

    python main.py

Choose option 16, Audit Workflow, to access the auditing features.

## Platform compatibility

Linux is the primary planned environment for full hardware diagnostics and future controlled wireless verification.

Termux supports development, Python workflows and available diagnostics. Android restrictions may prevent access to wireless kernel interfaces, generic netlink, USB device information, monitor mode, low-level packet operations and protected credential stores.

An environment permission restriction is not proof of hardware incompatibility.

Scapy's Android live-I/O warning does not prevent supported offline capture parsing.

## Authorization and safety

Only assess equipment and networks you own or have explicit permission to test.

- Define the authorized target and scope.
- Grant only the permissions required.
- Respect authorization expiration.
- Keep passive diagnostics non-transmitting.
- Require human confirmation for authorized active lab verification.
- Never interpret readiness as proof of successful injection.

Authorization records are operator declarations, not independent proof of ownership.

## Testing

The current automated integration baseline is 183 passing tests.

Tests cover authorization, session management, capability assessment, environment restrictions, capture parsing, wireless frame analysis, password assessment, router auditing, credential recovery and menu-level workflows.

Automated tests validate software behavior, not physical hardware compatibility.

## Documentation

- Project context: docs/PROJECT_CONTEXT.md
- Architecture: docs/ARCHITECTURE.md
- Development guide: docs/DEVELOPMENT.md
- Kali Linux setup: docs/KALI_SETUP.md
- Portability: docs/PORTABILITY.md
- Safety and scope: docs/SAFETY_AND_SCOPE.md
- Roadmap: docs/ROADMAP.md
- AI coding instructions: AGENTS.md

## Development status

Authorization and injection-readiness foundations are implemented.

Wireless capture analysis and Stage 5 auditing workflows have software-level implementations and automated tests.

Physical hardware verification remains pending testing with compatible Linux wireless hardware.

WirelessLab is actively evolving toward a unified authorized wireless diagnostics and security auditing toolkit.

Copyright and Usage

Copyright © 2026 beyin365-oss. All rights reserved.

WirelessLab is proprietary software. Its source code is publicly available for review and evaluation purposes only.

No permission is granted to copy, modify, distribute, reproduce, sublicense, or commercially use any part of this project without prior written permission from the copyright holder.

Recruiters and reviewers are welcome to inspect the project for evaluation purposes. Suggestions and feedback are welcome, but do not grant permission to use or redistribute the source code.
