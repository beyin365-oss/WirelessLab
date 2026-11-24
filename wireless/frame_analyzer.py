from pathlib import Path

from scapy.config import conf
from scapy.utils import PcapReader
from scapy.layers.eap import EAPOL_KEY
from scapy.layers.dot11 import (
    RadioTap,
    Dot11,
    Dot11Beacon,
    Dot11ProbeResp,
    Dot11Elt,
    Dot11EltRSN,
    Dot11EltMicrosoftWPA
)


MANAGEMENT_SUBTYPES = {
    0: "association_requests",
    1: "association_responses",
    2: "reassociation_requests",
    3: "reassociation_responses",
    4: "probe_requests",
    5: "probe_responses",
    8: "beacons",
    9: "atim",
    10: "disassociation",
    11: "authentication",
    12: "deauthentication",
    13: "action",
    14: "action_no_ack",
}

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


def is_valid_bssid(value):
    """Accept only valid, nonzero, unicast MAC addresses."""
    if not isinstance(value, str):
        return False

    parts = value.lower().split(":")
    if len(parts) != 6:
        return False

    if not all(
        len(part) == 2
        and all(char in "0123456789abcdef" for char in part)
        for part in parts
    ):
        return False

    first_octet = int(parts[0], 16)
    return (
        value.lower() not in (
            "00:00:00:00:00:00",
            "ff:ff:ff:ff:ff:ff",
        )
        and not (first_octet & 1)
    )



def classify_eapol_key(key):
    """Classify WPA/WPA2 pairwise EAPOL-Key messages conservatively."""
    if not bool(key.key_type):
        return None

    ack = bool(key.key_ack)
    mic = bool(key.has_key_mic)
    install = bool(key.install)
    secure = bool(key.secure)

    if ack and not mic and not install:
        return "M1"

    if not ack and mic and not install and not secure:
        return "M2"

    if ack and mic and install:
        return "M3"

    if not ack and mic and secure and not install:
        return "M4"

    return None


def get_eapol_bssid(frame):
    """Determine the AP BSSID from the 802.11 DS direction flags."""
    flags = int(frame.FCfield)
    to_ds = bool(flags & 0x01)
    from_ds = bool(flags & 0x02)

    if to_ds and not from_ds:
        candidate = frame.addr1
    elif from_ds and not to_ds:
        candidate = frame.addr2
    else:
        candidate = frame.addr3

    if is_valid_bssid(candidate):
        return candidate.lower()

    return None


def analyze_wireless_capture(file_path):
    path = Path(file_path)

    if not path.is_file():
        return {
            "status": "FILE_NOT_FOUND",
            "reason": "Capture file does not exist."
        }

    if path.suffix.lower() not in (".pcap", ".pcapng"):
        return {
            "status": "UNSUPPORTED_FORMAT",
            "reason": "Only PCAP and PCAPNG files are supported."
        }

    counts = {
        "management": 0,
        "control": 0,
        "data": 0,
        "beacons": 0,
        "probe_responses": 0,
        "management_subtypes": {
            name: 0 for name in MANAGEMENT_SUBTYPES.values()
        },
        "other_management_subtypes": 0,
    }

    networks = {}
    bssid_subtypes = {}

    handshake_data = {
        "total_eapol_key_frames": 0,
        "unassociated_frames": 0,
        "unclassified_frames": 0,
        "networks": {},
    }


    try:
        with PcapReader(str(path)) as capture:
            for packet in capture:
                if not packet.haslayer(Dot11):
                    continue

                frame = packet[Dot11]

                if packet.haslayer(EAPOL_KEY):
                    handshake_data["total_eapol_key_frames"] += 1

                    key = packet[EAPOL_KEY]
                    message = classify_eapol_key(key)
                    bssid = get_eapol_bssid(frame)

                    if message is None:
                        handshake_data["unclassified_frames"] += 1

                    if bssid is None:
                        handshake_data["unassociated_frames"] += 1
                    else:
                        report = handshake_data["networks"].setdefault(
                            bssid,
                            {
                                "message_counts": {
                                    "M1": 0,
                                    "M2": 0,
                                    "M3": 0,
                                    "M4": 0,
                                },
                                "unclassified_frames": 0,
                            },
                        )

                        if message:
                            report["message_counts"][message] += 1
                        else:
                            report["unclassified_frames"] += 1

                if frame.type == 0:
                    counts["management"] += 1

                    subtype_name = MANAGEMENT_SUBTYPES.get(
                        frame.subtype
                    )

                    if subtype_name:
                        counts["management_subtypes"][subtype_name] += 1
                    else:
                        counts["other_management_subtypes"] += 1

                    bssid = frame.addr3
                    if is_valid_bssid(bssid):
                        observed = bssid_subtypes.setdefault(
                            bssid.lower(), {}
                        )
                        key = subtype_name or "other"
                        observed[key] = observed.get(key, 0) + 1

                elif frame.type == 1:
                    counts["control"] += 1
                elif frame.type == 2:
                    counts["data"] += 1

                # Management subtype is authoritative for frame counting.
                if frame.type != 0:
                    continue

                subtype = int(frame.subtype)

                if subtype == 8:
                    counts["beacons"] += 1
                elif subtype == 5:
                    counts["probe_responses"] += 1
                else:
                    continue

                bssid = frame.addr3
                if not is_valid_bssid(bssid):
                    continue

                bssid = bssid.lower()

                ssid = ""
                rsn_akms = set()
                wpa_akms = set()
                mfp_capable = False
                mfp_required = False

                element = packet.getlayer(Dot11Elt)

                while isinstance(element, Dot11Elt):
                    if element.ID == 0:
                        ssid = element.info.decode(
                            "utf-8",
                            errors="replace"
                        )

                    elif isinstance(element, Dot11EltRSN):
                        rsn_akms.update(
                            int(item.suite)
                            for item in (element.akm_suites or [])
                        )
                        mfp_capable = bool(element.mfp_capable)
                        mfp_required = bool(element.mfp_required)

                    elif isinstance(element, Dot11EltMicrosoftWPA):
                        wpa_akms.update(
                            int(item.suite)
                            for item in (element.akm_suites or [])
                        )

                    element = element.payload

                management_frame = (
                    packet.getlayer(Dot11Beacon)
                    or packet.getlayer(Dot11ProbeResp)
                )
                privacy = bool(
                    management_frame
                    and "privacy" in management_frame.cap
                )

                security = classify_security(
                    rsn_akms,
                    wpa_akms,
                    privacy
                )

                networks[bssid] = {
                    "bssid": bssid,
                    "ssid": ssid,
                    "security": security,
                    "security_evidence": "ADVERTISED_IN_CAPTURE",
                    "security_verification": "NOT_VERIFIED",
                    "rsn_akm_suites": sorted(rsn_akms),
                    "wpa_akm_suites": sorted(wpa_akms),
                    "management_frame_protection_capable": mfp_capable,
                    "management_frame_protection_required": mfp_required,
                    "management_subtypes": {},
                    "security_warnings": assess_security_warnings(
                        security,
                        mfp_capable,
                        mfp_required
                    )
                }

        for bssid, network in networks.items():
            network["management_subtypes"] = bssid_subtypes.get(
                bssid, {}
            )

        handshake_networks = []

        for bssid, details in handshake_data["networks"].items():
            observed = sorted(
                message
                for message, count in details["message_counts"].items()
                if count > 0
            )

            missing = sorted(
                set(("M1", "M2", "M3", "M4")) - set(observed)
            )

            all_four = len(observed) == 4

            handshake_networks.append({
                "bssid": bssid,
                "message_counts": details["message_counts"],
                "message_types_observed": observed,
                "message_types_missing": missing,
                "all_four_message_types_observed": all_four,
                "assessment": (
                    "ALL_FOUR_TYPES_OBSERVED_NOT_CORRELATED"
                    if all_four
                    else "PARTIAL_HANDSHAKE_EVIDENCE"
                ),
                "unclassified_frames": details["unclassified_frames"],
            })

        handshake_analysis = {
            "status": (
                "EAPOL_KEY_FRAMES_FOUND"
                if handshake_data["total_eapol_key_frames"]
                else "NO_EAPOL_KEY_FRAMES"
            ),
            "total_eapol_key_frames": handshake_data[
                "total_eapol_key_frames"
            ],
            "unassociated_frames": handshake_data["unassociated_frames"],
            "unclassified_frames": handshake_data["unclassified_frames"],
            "networks": handshake_networks,
            "completeness_note": (
                "Message types are detected independently. Observing M1-M4 "
                "does not prove they belong to the same handshake."
            ),
        }

        return {
            "status": "ANALYZED",
            "filename": path.name,
            "frame_counts": counts,
            "network_count": len(networks),
            "networks": list(networks.values()),
            "handshake_analysis": handshake_analysis,
            "evidence_note": (
                "Security classifications describe information advertised "
                "in captured frames. They do not verify the live network "
                "configuration."
            )
        }

    except Exception as error:
        return {
            "status": "READ_ERROR",
            "reason": str(error)
        }
