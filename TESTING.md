# iSCSI Fuzzer Testing Guide

This guide covers testing the iSCSI fuzzer against QEMU virtual machines running iSCSI targets.

## Test Environment

```
┌─────────────────────────────────────────────────────────────────┐
│  Host Machine (Fuzzer)                                          │
│  ┌─────────────────────┐                                        │
│  │  boofuzz fuzzer     │                                        │
│  │  (iscsi_fuzzer.py)  │                                        │
│  └─────────┬───────────┘                                        │
│            │                                                    │
│            │ TCP :3260                                          │
│  ┌─────────┴─────────────────────────────────────┐              │
│  │              QEMU Bridge Network              │              │
│  └─────────┬─────────────────────────┬───────────┘              │
│            │                         │                          │
│  ┌─────────▼───────────┐   ┌─────────▼───────────┐              │
│  │  Debian VM          │   │  Alpine VM          │              │
│  │  iSCSI Target       │   │  iSCSI Target       │              │
│  │  (targetcli/LIO)    │   │  (targetcli/LIO)    │              │
│  │  192.168.122.10     │   │  192.168.122.20     │              │
│  └─────────────────────┘   └─────────────────────┘              │
└─────────────────────────────────────────────────────────────────┘
```

**Why two distros?**
- Easily distinguish which target crashed in logs
- Different package versions may expose different bugs
- Validates fuzzer works against multiple implementations

## VM Setup

### Debian VM - iSCSI Target

```bash
# Install iSCSI target packages
apt update
apt install -y targetcli-fb

# Create a backing store (1GB file-backed LUN)
mkdir -p /var/iscsi
dd if=/dev/zero of=/var/iscsi/disk0.img bs=1M count=1024

# Configure target using targetcli
targetcli <<EOF
/backstores/fileio create disk0 /var/iscsi/disk0.img
/iscsi create iqn.2024-01.com.debian:storage
/iscsi/iqn.2024-01.com.debian:storage/tpg1/luns create /backstores/fileio/disk0
/iscsi/iqn.2024-01.com.debian:storage/tpg1/acls create iqn.2024-01.com.fuzzer:initiator
/iscsi/iqn.2024-01.com.debian:storage/tpg1 set attribute authentication=0
/iscsi/iqn.2024-01.com.debian:storage/tpg1 set attribute generate_node_acls=1
/iscsi/iqn.2024-01.com.debian:storage/tpg1 set attribute demo_mode_write_protect=0
saveconfig
EOF

# Verify listening
ss -tlnp | grep 3260
```

### Alpine VM - iSCSI Target

```bash
# Install iSCSI target packages
apk add targetcli-fb

# Create backing store
mkdir -p /var/iscsi
dd if=/dev/zero of=/var/iscsi/disk0.img bs=1M count=1024

# Configure target
targetcli <<EOF
/backstores/fileio create disk0 /var/iscsi/disk0.img
/iscsi create iqn.2024-01.com.alpine:storage
/iscsi/iqn.2024-01.com.alpine:storage/tpg1/luns create /backstores/fileio/disk0
/iscsi/iqn.2024-01.com.alpine:storage/tpg1/acls create iqn.2024-01.com.fuzzer:initiator
/iscsi/iqn.2024-01.com.alpine:storage/tpg1 set attribute authentication=0
/iscsi/iqn.2024-01.com.alpine:storage/tpg1 set attribute generate_node_acls=1
saveconfig
EOF

# Start on boot (OpenRC)
rc-update add targetcli
rc-service targetcli start
```

## Running the Fuzzer

### Basic connectivity test

```bash
# Test connection to each target
python3 iscsi_fuzzer.py -t 192.168.122.10 --test-connection
python3 iscsi_fuzzer.py -t 192.168.122.20 --test-connection
```

### Fuzz login phase only

Good starting point - tests parser without needing valid session:

```bash
# Against Debian
python3 iscsi_fuzzer.py -t 192.168.122.10 --login-only -w 26000

# Against Alpine (different web port)
python3 iscsi_fuzzer.py -t 192.168.122.20 --login-only -w 26001
```

### Full protocol fuzzing

```bash
python3 iscsi_fuzzer.py -t 192.168.122.10 -w 26000
```

### Stateful fuzzing (post-login)

For fuzzing SCSI commands after establishing a valid session:

```bash
# Test login works first
python3 iscsi_stateful_fuzzer.py -t 192.168.122.10 --test-login

# Run stateful fuzzer
python3 iscsi_stateful_fuzzer.py -t 192.168.122.10 -w 26002
```

## Monitoring for Crashes

### On the VMs

```bash
# Watch kernel messages for crashes/oops
dmesg -w

# Or follow syslog
tail -f /var/log/syslog      # Debian
tail -f /var/log/messages    # Alpine

# Monitor iSCSI target specifically
journalctl -u targetcli -f   # Debian with systemd
```

### Watch for segfaults

```bash
# On VM - catch any segfaults
dmesg -w | grep -iE "segfault|general protection|kernel panic|oops"
```

### From QEMU console

If the VM becomes unresponsive, check QEMU monitor:

```
# In QEMU monitor (Ctrl+Alt+2)
info status
info cpus
```

## Building Targets with AddressSanitizer

For better crash detection, rebuild the iSCSI target kernel module with ASAN (if doing kernel fuzzing) or run userspace components under ASAN.

```bash
# For userspace targets (if applicable)
export CFLAGS="-fsanitize=address -g -O1"
export LDFLAGS="-fsanitize=address"
```

## Results Analysis

Fuzzing results are stored in `./boofuzz-results/`:

```bash
# List results
ls -la boofuzz-results/

# Open web UI for specific run
boo open boofuzz-results/run-2024-01-15_10-30-00.db

# Query crashes directly
sqlite3 boofuzz-results/run-*.db "SELECT * FROM cases WHERE type LIKE '%fail%'"
```

## Test Matrix

| Target | Test | Command |
|--------|------|---------|
| Debian | Login fuzz | `python3 iscsi_fuzzer.py -t 192.168.122.10 --login-only` |
| Debian | Full fuzz | `python3 iscsi_fuzzer.py -t 192.168.122.10` |
| Debian | Stateful | `python3 iscsi_stateful_fuzzer.py -t 192.168.122.10` |
| Alpine | Login fuzz | `python3 iscsi_fuzzer.py -t 192.168.122.20 --login-only` |
| Alpine | Full fuzz | `python3 iscsi_fuzzer.py -t 192.168.122.20` |
| Alpine | Stateful | `python3 iscsi_stateful_fuzzer.py -t 192.168.122.20` |

## Reproducing Crashes

When boofuzz reports a crash:

1. Note the test case number from the web UI or logs
2. Export the crashing input:
   ```bash
   # From boofuzz results DB
   sqlite3 boofuzz-results/run-*.db \
     "SELECT hex(data) FROM cases WHERE id=<case_id>"
   ```
3. Replay against target with monitoring enabled
4. Capture core dump if possible (`ulimit -c unlimited` on target)

## Troubleshooting

**Connection refused**
- Check target is listening: `ss -tlnp | grep 3260`
- Check firewall: `iptables -L -n`

**Login always fails**
- Verify ACL includes fuzzer initiator name
- Check `dmesg` on target for auth errors
- Try `authentication=0` and `generate_node_acls=1`

**VM hangs during fuzzing**
- Good sign - likely found a bug
- Check QEMU monitor for CPU state
- May need to snapshot/restore VM
