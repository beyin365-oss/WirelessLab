# Development Guide

## Requirements
- Python 3.
- Scapy 2.8.0 for packet-capture parsing and 802.11 frame analysis.
- Git.
- For building the USB descriptor reader: a C compiler, pkg-config, and libusb 1.0 development headers/library.

The Python source scan found Scapy as the external Python package currently imported by the project. Recheck imports before adding dependencies.

## Create an isolated Python environment

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

## Run

From the repository root, with the virtual environment activated:

```bash
python main.py
```

## Run tests

```bash
python -m py_compile main.py
python -m unittest discover -s tests -v
git diff --check
```

For a focused test file:

```bash
python -m unittest tests.test_injection_readiness_gate -v
```

If the `tests` directory is not a Python package in a particular checkout, use discovery instead:

```bash
python -m unittest discover -s tests -p 'test_injection_readiness_gate.py' -v
```

## Build the USB descriptor reader on Linux

After installing the libusb development package:

```bash
gcc usb_descriptor_reader.c -o usb_descriptor_reader $(pkg-config --cflags --libs libusb-1.0)
```

This creates a local binary named `usb_descriptor_reader`. The binary is ignored by Git and should be rebuilt on each target machine. Building it does not grant USB device permissions or supply the file descriptor expected by the current Termux-oriented bridge.

## Before committing
- Add tests for changed behavior.
- Run the full test suite.
- Check `git diff --check`.
- Review `git status --short`.
- Do not commit generated reports, private audit records, capture files, secrets, or compiled binaries.
