# Roadmap

This roadmap distinguishes implemented software from future hardware validation.

## Current foundation
- [x] Platform and hardware diagnostics.
- [x] Interface and driver inspection.
- [x] USB discovery and descriptor-reading source.
- [x] Chipset identification data.
- [x] Scapy-based offline capture reading and frame analysis.
- [x] Audit-session and scope workflow.
- [x] Injection readiness gate and preparation status.
- [x] Automated unit tests for readiness and adapter assessment.

## Next engineering priorities
1. Make privilege detection work correctly on Kali (`sudo`/effective UID) and test it.
2. Separate Termux USB descriptor handoff from a Linux-native USB access path.
3. Add a reproducible dependency and build check to automated tests or setup validation.
4. Review every readiness input for evidence quality and clear status semantics.
5. Improve diagnostic reporting for missing firmware, blocked radios, missing utilities, and unavailable interfaces.
6. Complete laptop setup and portability validation on real Kali hardware.
7. Design any future active lab test with explicit scope, human confirmation, and non-disruptive constraints.

## Hardware validation still outstanding
- Real adapter enumeration on the target laptop.
- Actual driver identification and firmware availability.
- Runtime monitor-mode test.
- Separate, controlled packet-injection verification on an authorized lab setup.

Do not mark hardware milestones complete based only on simulated tests.
