# iSCSI Target Fuzzer

A [boofuzz](https://github.com/jtpereyda/boofuzz)-based fuzzer for testing iSCSI target (server) implementations.

## What This Does

This fuzzer acts as a malicious iSCSI initiator, sending malformed Protocol Data Units (PDUs) to an iSCSI target to discover:

- Buffer overflows in PDU parsing
- Integer overflows in length handling
- State machine vulnerabilities
- Memory corruption in key=value parsing
- Crashes from malformed headers
- Denial of service conditions

## iSCSI Protocol Overview

iSCSI (RFC 7143) is a stateful protocol:

```
┌──────────────────┐     ┌──────────────────┐
│    Initiator     │     │      Target      │
│   (this fuzzer)  │     │  (your server)   │
└────────┬─────────┘     └────────┬─────────┘
         │                        │
         │  ──── Login Req ────►  │
         │  ◄─── Login Rsp ─────  │
         │                        │
         │  (Full Feature Phase)  │
         │                        │
         │  ──── SCSI Cmd ─────►  │
         │  ◄─── SCSI Rsp ──────  │
         │                        │
```

All PDUs have a 48-byte Basic Header Segment (BHS) followed by optional data.

## Installation

### On Debian

```bash
# Install Python and pip
sudo apt update
sudo apt install python3 python3-pip python3-venv

# Create virtual environment
python3 -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

### Quick Start

```bash
# Test connectivity first
python3 iscsi_fuzzer.py -t 192.168.1.100 --test-connection

# Start fuzzing
python3 iscsi_fuzzer.py -t 192.168.1.100

# Fuzz only login phase (faster, good for initial testing)
python3 iscsi_fuzzer.py -t 192.168.1.100 --login-only
```

## Usage

```
usage: iscsi_fuzzer.py [-h] -t TARGET [-p PORT] [-w WEB_PORT]
                       [--test-connection] [--login-only]

iSCSI Target Fuzzer using boofuzz

options:
  -h, --help            show this help message and exit
  -t TARGET, --target TARGET
                        Target iSCSI server IP address or hostname
  -p PORT, --port PORT  Target iSCSI port (default: 3260)
  -w WEB_PORT, --web-port WEB_PORT
                        boofuzz web interface port (default: 26000)
  --test-connection     Test connection to target and exit
  --login-only          Only fuzz the login phase
```

## Web Interface

While fuzzing, open http://localhost:26000 to see:

- Current test case being executed
- Number of test cases completed
- Crash/failure statistics
- Test case history

## PDUs Fuzzed

| PDU Type | Opcode | Description |
|----------|--------|-------------|
| Login Request | 0x03 | Session establishment, parameter negotiation |
| Text Request | 0x04 | Discovery, additional negotiation |
| NOP-Out | 0x00 | Keepalive, ping |
| Logout Request | 0x06 | Session termination |
| Malformed BHS | Various | Completely broken headers |
| Oversized PDU | 0x03 | Length field manipulation |

## What Gets Fuzzed

For each PDU type, the fuzzer mutates:

- **Opcodes** - Invalid/unexpected command types
- **Flags** - Invalid state transitions
- **Length fields** - Integer overflows, mismatches
- **ISID/TSIH** - Session identifiers
- **Task tags** - Command tracking values
- **Sequence numbers** - CmdSN, ExpStatSN
- **Key=value pairs** - String parsing in data segments

## Interpreting Results

Results are stored in `./boofuzz-results/` as SQLite databases.

### Reviewing with boofuzz CLI

```bash
# List test cases
boo open boofuzz-results/run-YYYY-MM-DD_HH-MM-SS.db

# Export failures to CSV
# (check boofuzz documentation for current commands)
```

### Common Findings

1. **Crash on specific mutation** - Likely exploitable vulnerability
2. **Connection refused after N tests** - Server crashed and restarted (or didn't restart)
3. **Timeout patterns** - Possible infinite loop or resource exhaustion

## Extending the Fuzzer

### Adding SCSI Commands

To fuzz actual SCSI commands (requires successful login):

```python
def define_scsi_command():
    """SCSI Command PDU - test your target's SCSI handling."""
    
    s_initialize("scsi_cmd")
    
    with s_block("bhs"):
        s_byte(value=0x01, name="opcode")  # SCSI Command
        # ... see RFC 7143 section 11.3
```

### Adding CHAP Authentication Fuzzing

```python
def define_chap_login():
    """Fuzz CHAP authentication handling."""
    
    s_initialize("chap_login")
    
    with s_block("data_segment"):
        s_string(value="CHAP_A=5", name="chap_algorithm")
        s_static(b"\x00")
        s_string(value="CHAP_I=1", name="chap_identifier")
        s_static(b"\x00")
        s_string(value="CHAP_C=", name="chap_challenge_key")
        s_bytes(value=b"\x41" * 16, name="chap_challenge", fuzzable=True)
        s_static(b"\x00")
```

## Monitoring Your Target

While fuzzing, monitor your target for:

```bash
# Watch system logs (Linux target)
tail -f /var/log/syslog | grep -i iscsi

# Watch for crashes
dmesg -w

# Monitor memory usage
watch -n 1 'ps aux | grep iscsi'
```

If your target has a procmon available, boofuzz can use it for automatic crash detection.

## Security Considerations

⚠️ **Only fuzz systems you own or have explicit permission to test.**

This tool sends malformed network traffic that may:
- Crash the target system
- Corrupt data
- Cause denial of service

## References

- [RFC 7143](https://datatracker.ietf.org/doc/html/rfc7143) - iSCSI Protocol (Consolidated)
- [boofuzz Documentation](https://boofuzz.readthedocs.io/)
- [Black Duck Defensics iSCSI](https://www.blackduck.com/fuzz-testing/defensics/protocols/iscsi-server.html) - Commercial alternative

## Licence

MIT - Do what you want, but don't blame us if your storage array catches fire.
