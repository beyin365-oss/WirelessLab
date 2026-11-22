import re


def extract_usb_ids(output):
    if not isinstance(output, str):
        return None

    vendor = re.search(
        r"Vendor ID:\s*(?:0x)?([0-9a-fA-F]{4})",
        output
    )

    product = re.search(
        r"Product ID:\s*(?:0x)?([0-9a-fA-F]{4})",
        output
    )

    if not vendor or not product:
        return None

    return {
        "vendor_id": vendor.group(1),
        "product_id": product.group(1)
    }
