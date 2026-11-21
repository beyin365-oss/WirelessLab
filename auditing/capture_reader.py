from pathlib import Path
from scapy.utils import PcapReader
from scapy.layers.dot11 import Dot11


def inspect_capture(file_path):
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

    try:
        packet_count = 0
        wireless_count = 0

        with PcapReader(str(path)) as capture:
            for packet in capture:
                packet_count += 1

                if packet.haslayer(Dot11):
                    wireless_count += 1

        return {
            "status": "ANALYZED",
            "filename": path.name,
            "file_size": path.stat().st_size,
            "packet_count": packet_count,
            "wireless_frame_count": wireless_count,
            "format": path.suffix.lower()
        }

    except Exception as error:
        return {
            "status": "READ_ERROR",
            "reason": str(error)
        }
