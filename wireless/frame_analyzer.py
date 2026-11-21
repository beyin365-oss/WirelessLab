from pathlib import Path

from scapy.config import conf
from scapy.utils import PcapReader
from scapy.layers.dot11 import (
    RadioTap,
    Dot11,
    Dot11Beacon,
    Dot11ProbeResp,
    Dot11Elt,
    Dot11EltRSN,
    Dot11EltMicrosoftWPA
)


# Register Radiotap captures (link type 127).
conf.l2types.register(127, RadioTap)


def classify_security(rsn_akms, wpa_akms, privacy):
    if rsn_akms:
        if 12 in rsn_akms:
            return "WPA3-Enterprise-192"

        if 11 in rsn_akms:
            return "WPA3-Enterprise"

        has_sae = bool({8, 9} & rsn_akms)
        has_psk = bool({2, 4, 6} & rsn_akms)

        if has_sae and has_psk:
            return "WPA2/WPA3-Personal-Transition"

        if has_sae:
            return "WPA3-Personal"

        if 18 in rsn_akms:
            return "Enhanced-Open-OWE"

        if has_psk:
            return "WPA2-Personal"

        if {1, 3, 5} & rsn_akms:
            return "WPA2-Enterprise"

        return "RSN-ADVERTISED-UNCLASSIFIED"

    if wpa_akms:
        if 2 in wpa_akms:
            return "WPA-Personal"

        if 1 in wpa_akms:
            return "WPA-Enterprise"

        return "WPA-ADVERTISED-UNCLASSIFIED"

    if privacy:
        return "WEP-OR-LEGACY-PRIVACY"

    return "OPEN-OR-UNCONFIRMED"


def assess_security_warnings(security, mfp_capable, mfp_required):
    warnings = []

    if security == "WPA3-Personal" and not (mfp_capable and mfp_required):
        warnings.append({
            "code": "WPA3_PMF_NOT_REQUIRED",
            "severity": "HIGH",
            "status": "CONFIGURATION_INCONSISTENCY",
            "message": "WPA3-Personal advertises SAE, but PMF is not required.",
            "recommendation": "The network administrator should review WPA3 and PMF configuration."
        })

    elif security == "WEP-OR-LEGACY-PRIVACY":
        warnings.append({
            "code": "LEGACY_PRIVACY_SECURITY",
            "severity": "MEDIUM",
            "status": "LEGACY_SECURITY_ADVERTISED",
            "message": "The network advertises privacy without a recognized modern RSN or WPA security suite.",
            "recommendation": "The network administrator should verify the encryption configuration and use modern security where supported."
        })

    elif security in ("WPA-Personal", "WPA-Enterprise"):
        warnings.append({
            "code": "LEGACY_WPA_SECURITY",
            "severity": "MEDIUM",
            "status": "LEGACY_WPA_ADVERTISED",
            "message": "The network advertises the older WPA security protocol.",
            "recommendation": "The network administrator should consider migrating to WPA2 or WPA3 where supported."
        })

    elif security == "OPEN-OR-UNCONFIRMED":
        warnings.append({
            "code": "OPEN_NETWORK_ADVERTISED",
            "severity": "INFO",
            "status": "NO_ENCRYPTION_ADVERTISED",
            "message": "The beacon advertises no recognized wireless encryption.",
            "recommendation": "The network administrator should enable appropriate wireless security if encryption is required."
        })

    return warnings


def analyze_wireless_capture(file_path):
    path = Path(file_path)

    if not path.is_file():
        return {
            "status": "FILE_NOT_FOUND",
            "reason": "Capture file does not exist."
        }

    if path.suffix.lower() not in (".pcap", ".pcapng"):
        return {
            "status": "UNSUPPORTED_FORMAT"
        }

    counts = {
        "management": 0,
        "control": 0,
        "data": 0,
        "beacons": 0,
        "probe_responses": 0
    }

    networks = {}

    try:
        with PcapReader(str(path)) as capture:
            for packet in capture:
                if not packet.haslayer(Dot11):
                    continue

                frame = packet[Dot11]

                if frame.type == 0:
                    counts["management"] += 1
                elif frame.type == 1:
                    counts["control"] += 1
                elif frame.type == 2:
                    counts["data"] += 1

                if not (
                    packet.haslayer(Dot11Beacon)
                    or packet.haslayer(Dot11ProbeResp)
                ):
                    continue

                if packet.haslayer(Dot11Beacon):
                    counts["beacons"] += 1
                else:
                    counts["probe_responses"] += 1

                bssid = frame.addr3

                if not bssid:
                    continue

                ssid = ""
                rsn_akms = set()
                wpa_akms = set()
                mfp_capable = False
                mfp_required = False

                element = packet.getlayer(Dot11Elt)

                while isinstance(element, Dot11Elt):

                    if element.ID == 0:
                        ssid = element.info.decode(
                            "utf-8", errors="replace"
                        )

                    elif isinstance(element, Dot11EltRSN):
                        rsn_akms.update(
                            int(item.suite)
                            for item in (element.akm_suites or [])
                        )

                        mfp_capable = bool(
                            element.mfp_capable
                        )
                        mfp_required = bool(
                            element.mfp_required
                        )

                    elif isinstance(element, Dot11EltMicrosoftWPA):
                        wpa_akms.update(
                            int(item.suite)
                            for item in (element.akm_suites or [])
                        )

                    element = element.payload

                beacon = packet.getlayer(Dot11Beacon)

                privacy = False

                if beacon:
                    privacy = "privacy" in beacon.cap

                security = classify_security(
                    rsn_akms,
                    wpa_akms,
                    privacy
                )

                networks[bssid] = {
                    "bssid": bssid,
                    "ssid": ssid,
                    "security": security,
                    "rsn_akm_suites": sorted(rsn_akms),
                    "wpa_akm_suites": sorted(wpa_akms),
                    "management_frame_protection_capable": mfp_capable,
                    "management_frame_protection_required": (
                        mfp_required
                    ),
                    "security_warnings": assess_security_warnings(
                        security, mfp_capable, mfp_required
                    )
                }

        return {
            "status": "ANALYZED",
            "filename": path.name,
            "frame_counts": counts,
            "network_count": len(networks),
            "networks": list(networks.values())
        }

    except Exception as error:
        return {
            "status": "READ_ERROR",
            "reason": str(error)
        }
