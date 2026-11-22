# Instructions for AI coding agents

## Project purpose
WirelessLab is a modular toolkit for hardware discovery, wireless diagnostics, offline capture analysis, and authorized security auditing.

The long-term technical goal includes carefully controlled packet-injection capability verification and, only after explicit authorization and hardware validation, scoped lab testing.

## Non-negotiable engineering rules
- Inspect existing code and tests before changing behavior. Avoid duplicate modules and parallel implementations.
- Preserve the distinction between detected, reported, verified, eligible, and tested capabilities.
- Never claim monitor-mode or injection support from chipset names, utility availability, or simulated tests alone.
- Do not silently convert `NOT_VERIFIED` into a positive status.
- Do not transmit packets during diagnostics, readiness checks, or preparation.
- Keep offline capture analysis offline.
- Require an explicit authorized session and scope before any future active test.
- Do not add deauthentication, arbitrary-target attacks, credential cracking, evasion, or automated exploitation workflows.
- Treat USB descriptor data as hardware-identification evidence, not proof of wireless capability.
- Keep changes testable, documented, and portable across supported Linux systems.
- Do not commit local audit records, reports, captures, secrets, or compiled binaries.

## Development workflow
1. Read `docs/PROJECT_CONTEXT.md`, `docs/ARCHITECTURE.md`, and relevant module code.
2. Make the smallest coherent change.
3. Add or update unit tests.
4. Run:
   - `python -m py_compile <changed Python files>`
   - `python -m unittest discover -s tests -v`
   - `git diff --check`
5. Report what was tested in software separately from what was tested on real hardware.

## Platform notes
- Kali Linux is the primary planned laptop environment.
- Android Termux is a development and limited diagnostics environment; do not assume access to monitor mode, low-level Wi-Fi controls, or packet injection.
- Kali's normal privilege workflow commonly uses `sudo`; the current compatibility check looks for `su`. Do not claim its root-status result is accurate on Kali until the code supports and tests the appropriate privilege detection.
