import re

from scapy.all import sniff
from scapy.layers.eap import EAPOL_KEY

from wireless.frame_analyzer import (
    classify_eapol_key,
    get_eapol_bssid,
)


def monitor_live_handshakes(interface, duration_seconds=30):
    if not isinstance(interface, str) or not re.fullmatch(
        r"[A-Za-z0-9_.:-]{1,32}", interface
    ):
        return {
            "status": "INVALID_INPUT",
            "reason": "Invalid wireless interface name.",
        }

    if (
        isinstance(duration_seconds, bool)
        or not isinstance(duration_seconds, int)
        or not 1 <= duration_seconds <= 300
    ):
        return {
            "status": "INVALID_INPUT",
            "reason": "Duration must be between 1 and 300 seconds.",
        }

    totals = {
        "total_eapol_key_frames": 0,
        "unassociated_frames": 0,
        "unclassified_frames": 0,
    }
    networks = {}

    def observe_packet(packet):
        try:
            key = packet.getlayer(EAPOL_KEY)
            if key is None:
                return

            totals["total_eapol_key_frames"] += 1

            bssid = get_eapol_bssid(packet)
            if not bssid:
                totals["unassociated_frames"] += 1
                return

            network = networks.setdefault(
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

            message = classify_eapol_key(key)

            if message in network["message_counts"]:
                network["message_counts"][message] += 1
            else:
                network["unclassified_frames"] += 1
                totals["unclassified_frames"] += 1

        except Exception:
            totals["unclassified_frames"] += 1

    try:
        sniff(
            iface=interface,
            timeout=duration_seconds,
            store=False,
            lfilter=lambda packet: packet.haslayer(EAPOL_KEY),
            prn=observe_packet,
        )

    except Exception as exc:
        reason = str(exc)
        restricted_markers = (
            "permission",
            "operation not permitted",
            "netlink",
            "android",
            "not permitted",
            "access denied",
        )

        restricted = any(
            marker in reason.lower()
            for marker in restricted_markers
        )

        return {
            "status": (
                "ENVIRONMENT_RESTRICTED"
                if restricted else "UNAVAILABLE"
            ),
            "reason": reason[:300],
            "interface": interface,
            "raw_payload_stored": False,
            "sensitive_key_material_stored": False,
        }

    observations = []

    for bssid, details in networks.items():
        observed = sorted(
            message
            for message, count in details["message_counts"].items()
            if count > 0
        )

        missing = sorted(
            set(("M1", "M2", "M3", "M4")) - set(observed)
        )

        observations.append({
            "bssid": bssid,
            "message_counts": details["message_counts"],
            "message_types_observed": observed,
            "message_types_missing": missing,
            "all_four_message_types_observed": len(observed) == 4,
            "assessment": (
                "ALL_FOUR_TYPES_OBSERVED_NOT_CORRELATED"
                if len(observed) == 4
                else "PARTIAL_HANDSHAKE_EVIDENCE"
            ),
            "unclassified_frames": details["unclassified_frames"],
        })

    return {
        "status": (
            "EAPOL_KEY_FRAMES_FOUND"
            if totals["total_eapol_key_frames"]
            else "NO_EAPOL_KEY_FRAMES"
        ),
        "interface": interface,
        "duration_seconds": duration_seconds,
        **totals,
        "networks": observations,
        "raw_payload_stored": False,
        "sensitive_key_material_stored": False,
        "completeness_note": (
            "Live message types are observed independently. "
            "Observing M1-M4 does not prove they belong to the same "
            "handshake or establish that a password is recoverable."
        ),
    }
