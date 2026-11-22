# Portability and Moving to Another Laptop

## What moves with the repository
The Python source, tests, JSON databases, and documentation are portable. Clone the Git repository on the new machine and recreate the local environment.

## Standard migration

On the new compatible Linux laptop:

```bash
sudo apt update
sudo apt install -y git python3 python3-venv python3-pip build-essential pkg-config libusb-1.0-0-dev iproute2 iw aircrack-ng usbutils pciutils rfkill
git clone https://github.com/beyin365-oss/WirelessLab.git
cd WirelessLab
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
gcc usb_descriptor_reader.c -o usb_descriptor_reader $(pkg-config --cflags --libs libusb-1.0)
python -m unittest discover -s tests -v
python main.py
```

These package commands are for Kali/Debian-based systems. Other distributions use different package managers and package names.

## What does not automatically move
- The `.venv` directory: recreate it on each machine.
- Compiled native binaries: rebuild them on the target machine.
- Local reports, audit sessions, and capture files: these may be intentionally excluded from Git.
- Hardware support: re-evaluate the new laptop's Wi-Fi chipset, driver, firmware, kernel, permissions, and USB support.

## Hardware portability
Wireless capability belongs to the actual adapter/driver/kernel combination, not just the laptop brand or model. A different laptop may need a different external adapter and driver. Never label a device injection-capable based only on a chipset database or utility presence.

## Other Linux distributions
The source is Python-based and should be adaptable to compatible Linux distributions, but only Kali/Debian package installation is documented here. Verify system utilities, Python version, libusb development packages, permissions, and wireless drivers on each distribution.

## Android Termux
Termux is useful for code development and some diagnostics. It is not a substitute for a Linux laptop when low-level Wi-Fi features are required. Android kernel, driver, USB permission, and application sandbox restrictions may prevent monitor mode and packet injection even when an external adapter is connected.
