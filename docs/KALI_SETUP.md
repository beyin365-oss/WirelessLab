# Kali Linux Laptop Setup

Kali Linux is the primary planned laptop environment. These instructions install the currently identified project dependencies and diagnostic utilities. They do not guarantee that a particular Wi-Fi adapter supports monitor mode or packet injection.

## 1. Update Kali

Open a terminal:

```bash
sudo apt update
sudo apt full-upgrade -y
```

Restart if the system or kernel was upgraded and asks you to do so.

## 2. Install packages

```bash
sudo apt install -y git python3 python3-venv python3-pip build-essential pkg-config libusb-1.0-0-dev iproute2 iw aircrack-ng usbutils pciutils rfkill
```

Package purposes:
- `git`: clone and update WirelessLab.
- `python3`, `python3-venv`, `python3-pip`: Python runtime and isolated environment.
- `build-essential`: GCC and standard build tools.
- `pkg-config`: supplies libusb compiler/linker flags.
- `libusb-1.0-0-dev`: libusb headers and development library.
- `iproute2`: provides `ip`.
- `iw`: wireless interface/driver information.
- `aircrack-ng`: provides tools including `airmon-ng`; utility presence is not hardware proof.
- `usbutils`: provides `lsusb`.
- `pciutils`: provides `lspci`.
- `rfkill`: reports and manages radio block state.

## 3. Clone the repository

```bash
git clone https://github.com/beyin365-oss/WirelessLab.git
cd WirelessLab
```

If the repository already exists:

```bash
cd WirelessLab
git pull
```

## 4. Create the Python environment

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Activate the environment again whenever opening a new terminal:

```bash
cd WirelessLab
source .venv/bin/activate
```

## 5. Build the USB descriptor reader

```bash
gcc usb_descriptor_reader.c -o usb_descriptor_reader $(pkg-config --cflags --libs libusb-1.0)
```

Confirm the binary exists:

```bash
file usb_descriptor_reader
```

The current USB bridge uses a Termux-specific `termux-usb`/`TERMUX_USB_FD` workflow. Compiling the C program on Kali alone does not make that bridge work on Kali. A Linux-native USB access implementation and permission handling may be needed before this feature is portable.

## 6. Check installed utilities

```bash
for x in python3 gcc pkg-config ip iw airmon-ng aircrack-ng lsusb lspci rfkill; do
  printf '%-14s' "$x"
  command -v "$x" || echo NOT_INSTALLED
done
```

## 7. Run tests and launch

```bash
python -m unittest discover -s tests -v
python main.py
```

Run from the repository root with `.venv` activated.

## 8. Check hardware separately

Useful read-only inspection commands include:

```bash
ip -brief link
iw dev
iw list
lsusb
lspci -nnk
rfkill list
```

These commands provide evidence about the current machine. They do not prove that packet injection works.

Kali commonly uses `sudo` for privilege elevation. The current WirelessLab compatibility module checks for `su`, so its root-status result may be inaccurate on Kali. Do not interpret that field as definitive until the implementation is updated and tested.

## 9. Troubleshooting

### `python3 -m venv` fails
Install `python3-venv` and retry.

### `pkg-config` cannot find libusb
Check that `libusb-1.0-0-dev` is installed:

```bash
sudo apt install libusb-1.0-0-dev pkg-config
pkg-config --modversion libusb-1.0
```

### `iw` shows no wireless PHY
The kernel may not expose a supported wireless device, or the driver/firmware may be missing. Check `lspci -nnk`, `lsusb`, and `dmesg` output. Do not assume a USB adapter will work without checking its chipset and Linux driver support.

### Monitor mode is not verified
Check the exact adapter chipset, driver, kernel, and `iw list` output. A driver report is not a successful runtime test.

### Packet injection is not verified
This is expected until the specific adapter and driver have been tested in an explicitly authorized lab. Installing Aircrack-ng does not itself enable injection.

## Important
Do not run active tests against networks or devices without explicit authorization. Keep initial laptop setup to installation, diagnostics, and offline capture analysis.
