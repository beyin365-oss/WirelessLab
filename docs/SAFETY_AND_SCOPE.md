# Safety and Scope

WirelessLab is intended for equipment and networks owned by the operator or explicitly authorized for testing.

## Safe operating boundaries
- Keep diagnostics read-only.
- Analyze local packet captures without transmitting.
- Define the authorized target, time window, operator, and permitted test actions before any active test.
- Require an explicit audit session and scope.
- Do not automatically attack discovered networks.
- Do not add deauthentication, disruption, credential theft, evasion, or arbitrary-target workflows.
- Stop if authorization or scope is unclear.

## Status integrity
- A detected adapter is not necessarily supported.
- A driver-reported capability is not a runtime test.
- Readiness eligibility is not successful injection.
- A software unit test is not a hardware test.
- Do not report successful packet transmission until it has been observed and validated in a controlled lab.

## Radio effects
Passive monitoring receives frames, but device and operating-system background activity may still occur. Active testing transmits and may be observable or affect the network. Do not promise that testing leaves no radio traces.

## USB descriptor reader
The USB descriptor reader identifies descriptor fields. It does not establish wireless chipset capability, driver support, or packet-injection support.
