# Setup Instructions for Packet-Grabber

## Problem: Scapy Not Detected

The system Python (managed by Homebrew) has PEP 668 restrictions that prevent pip from installing packages directly. The solution is to use a **virtual environment**.

## Solution: Create and Use a Virtual Environment

### Step 1: Create the virtual environment

```bash
cd "/Users/ICT/Desktop/Online Stuff/Schoo/Years/Final Year Plis/Network ShiftKey/Couse Project Milestone/Packet-Grabber"
python3 -m venv .venv
```

### Step 2: Activate the virtual environment

```bash
source .venv/bin/activate
```

You'll see `(.venv)` appear in your terminal prompt when activated.

### Step 3: Install dependencies

```bash
pip install -r requirements.txt
```

Or just install scapy:

```bash
pip install scapy
```

### Step 4: Run the packet grabber

Now you can run the script while the venv is activated:

```bash
python3 capture_logger.py --pcap basic_http.pcapng --out capture_log.jsonl
```

### Step 5: Deactivate when done

```bash
deactivate
```

## Quick Reference

**To activate the venv in the future:**
```bash
source "/Users/ICT/Desktop/Online Stuff/Schoo/Years/Final Year Plis/Network ShiftKey/Couse Project Milestone/Packet-Grabber/.venv/bin/activate"
```

**Or create an alias** in your shell profile (`~/.zshrc`):
```bash
alias pgrabber='source "/Users/ICT/Desktop/Online Stuff/Schoo/Years/Final Year Plis/Network ShiftKey/Couse Project Milestone/Packet-Grabber/.venv/bin/activate"'
```

Then just run:
```bash
pgrabber
```

## Notes

- The `.venv/` directory is created in the project folder and contains all isolated dependencies.
- Each time you open a new terminal, you'll need to activate the venv.
- This approach avoids conflicts with your system Python.
