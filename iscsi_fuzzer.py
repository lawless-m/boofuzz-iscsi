#!/usr/bin/env python3
"""
iSCSI Target Fuzzer using boofuzz

Based on RFC 7143 (Internet Small Computer System Interface Protocol)
This fuzzer targets iSCSI servers (targets) by sending malformed PDUs.

The iSCSI protocol is stateful:
1. Login Phase (security negotiation, operational parameter negotiation)
2. Full Feature Phase (SCSI commands, data transfer)

This fuzzer starts with the Login Phase, which is required before any
SCSI commands can be sent. It's also where many parsing vulnerabilities
tend to live.

Author: Your Security Team
License: MIT
"""

from boofuzz import (
    Session,
    Target,
    TCPSocketConnection,
    s_initialize,
    s_static,
    s_byte,
    s_word,
    s_dword,
    s_bytes,
    s_string,
    s_size,
    s_block,
    s_block_start,
    s_block_end,
    s_group,
    LITTLE_ENDIAN,
    BIG_ENDIAN,
)
import struct
import argparse
import sys


# =============================================================================
# iSCSI Constants (from RFC 7143)
# =============================================================================

# Initiator Opcodes (sent by us, the fuzzer acting as initiator)
ISCSI_OP_NOP_OUT = 0x00
ISCSI_OP_SCSI_CMD = 0x01
ISCSI_OP_SCSI_TASK_MGT_REQ = 0x02
ISCSI_OP_LOGIN_REQ = 0x03
ISCSI_OP_TEXT_REQ = 0x04
ISCSI_OP_SCSI_DATA_OUT = 0x05
ISCSI_OP_LOGOUT_REQ = 0x06
ISCSI_OP_SNACK_REQ = 0x10

# Target Opcodes (responses we might receive)
ISCSI_OP_NOP_IN = 0x20
ISCSI_OP_SCSI_RSP = 0x21
ISCSI_OP_SCSI_TASK_MGT_RSP = 0x22
ISCSI_OP_LOGIN_RSP = 0x23
ISCSI_OP_TEXT_RSP = 0x24
ISCSI_OP_SCSI_DATA_IN = 0x25
ISCSI_OP_LOGOUT_RSP = 0x26
ISCSI_OP_R2T = 0x31
ISCSI_OP_ASYNC_MSG = 0x32
ISCSI_OP_REJECT = 0x3f

# Login stage codes
ISCSI_SECURITY_NEGOTIATION = 0
ISCSI_LOGIN_OPERATIONAL_NEGOTIATION = 1
ISCSI_FULL_FEATURE_PHASE = 3

# Default iSCSI port
ISCSI_DEFAULT_PORT = 3260


# =============================================================================
# PDU Definitions
# =============================================================================

def define_login_request():
    """
    Define an iSCSI Login Request PDU.
    
    Login Request BHS (Basic Header Segment) - 48 bytes:
    
    Byte/     0       |       1       |       2       |       3       |
         0 1 2 3 4 5 6 7 0 1 2 3 4 5 6 7 0 1 2 3 4 5 6 7 0 1 2 3 4 5 6 7
        +---------------+---------------+---------------+---------------+
       0|.|I| 0x03      |T|C|.|.|CSG|NSG| Version-max   | Version-min   |
        +---------------+---------------+---------------+---------------+
       4|TotalAHSLength | DataSegmentLength                             |
        +---------------+---------------+---------------+---------------+
       8| ISID                                                          |
        +                               +---------------+---------------+
      12|                               | TSIH                          |
        +---------------+---------------+---------------+---------------+
      16| Initiator Task Tag                                            |
        +---------------+---------------+---------------+---------------+
      20| CID                           | Reserved                      |
        +---------------+---------------+---------------+---------------+
      24| CmdSN                                                         |
        +---------------+---------------+---------------+---------------+
      28| ExpStatSN                                                     |
        +---------------+---------------+---------------+---------------+
      32| Reserved                                                      |
        +---------------+---------------+---------------+---------------+
      36| Reserved                                                      |
        +---------------+---------------+---------------+---------------+
      40| Reserved                                                      |
        +---------------+---------------+---------------+---------------+
      44| Reserved                                                      |
        +---------------+---------------+---------------+---------------+
    
    Followed by Data Segment containing key=value pairs.
    """
    
    s_initialize("login_request")
    
    # --- Basic Header Segment (48 bytes) ---
    
    with s_block("bhs"):
        # Byte 0: Immediate bit (0) + Opcode (0x03 for Login Request)
        # The 'I' bit (immediate) is bit 6, opcode is bits 0-5
        s_byte(
            value=ISCSI_OP_LOGIN_REQ,  # 0x03
            name="opcode",
            fuzzable=True,
            fuzz_values=[0x00, 0x01, 0x02, 0x04, 0x05, 0x06, 0x10, 0x20, 0x3f, 0x7f, 0xff]
        )
        
        # Byte 1: T|C|Reserved|CSG|NSG
        # T (Transit) = bit 7, C (Continue) = bit 6
        # CSG (Current Stage) = bits 3-2, NSG (Next Stage) = bits 1-0
        # For initial login: T=1, C=0, CSG=0 (SecurityNeg), NSG=1 (LoginOperational)
        # Value: 0x81 = 1000 0001 = T=1, CSG=0, NSG=1
        s_byte(
            value=0x87,  # T=1, CSG=0, NSG=3 (skip to full feature phase)
            name="flags",
            fuzzable=True,
            fuzz_values=[0x00, 0x01, 0x03, 0x80, 0x81, 0x83, 0x87, 0xc0, 0xff]
        )
        
        # Byte 2: Version-max (current version is 0x00)
        s_byte(value=0x00, name="version_max", fuzzable=True)
        
        # Byte 3: Version-min
        s_byte(value=0x00, name="version_min", fuzzable=True)
        
        # Byte 4: TotalAHSLength (usually 0, no additional header segments)
        s_byte(value=0x00, name="total_ahs_length", fuzzable=True)
        
        # Bytes 5-7: DataSegmentLength (24-bit, big-endian)
        # This needs to match the actual data segment length
        # We'll use s_size to calculate this automatically
        s_size(
            block_name="data_segment",
            length=3,
            endian=BIG_ENDIAN,
            name="data_segment_length",
            fuzzable=True,
            fuzz_values=[0x000000, 0x000001, 0xffffff, 0x7fffff]
        )
        
        # Bytes 8-13: ISID (Initiator Session ID) - 6 bytes
        # Format: T (1 byte) + A (2 bytes) + B (1 byte) + C (2 bytes)
        # or:     T (1 byte) + A (2 bytes) + B (1 byte) + D (2 bytes)
        s_bytes(
            value=b"\x00\x02\x3d\x00\x00\x01",  # Example ISID
            name="isid",
            size=6,
            fuzzable=True,
            max_len=6
        )
        
        # Bytes 14-15: TSIH (Target Session Identifying Handle)
        # 0x0000 for new session
        s_word(
            value=0x0000,
            name="tsih",
            endian=BIG_ENDIAN,
            fuzzable=True
        )
        
        # Bytes 16-19: Initiator Task Tag
        s_dword(
            value=0x00000001,
            name="initiator_task_tag",
            endian=BIG_ENDIAN,
            fuzzable=True
        )
        
        # Bytes 20-21: CID (Connection ID)
        s_word(
            value=0x0000,
            name="cid",
            endian=BIG_ENDIAN,
            fuzzable=True
        )
        
        # Bytes 22-23: Reserved
        s_static(value=b"\x00\x00", name="reserved1")
        
        # Bytes 24-27: CmdSN (Command Sequence Number)
        s_dword(
            value=0x00000001,
            name="cmdsn",
            endian=BIG_ENDIAN,
            fuzzable=True
        )
        
        # Bytes 28-31: ExpStatSN (Expected Status Sequence Number)
        s_dword(
            value=0x00000000,
            name="expstatsn",
            endian=BIG_ENDIAN,
            fuzzable=True
        )
        
        # Bytes 32-47: Reserved (16 bytes)
        s_static(value=b"\x00" * 16, name="reserved2")
    
    # --- Data Segment (key=value pairs, null-terminated) ---
    
    with s_block("data_segment"):
        # InitiatorName is mandatory for first login PDU
        s_string(
            value="InitiatorName=iqn.2024-01.com.fuzzer:initiator",
            name="initiator_name",
            fuzzable=True,
            max_len=255
        )
        s_static(value=b"\x00", name="initiator_name_null")
        
        # TargetName (optional, but commonly used)
        s_string(
            value="TargetName=iqn.2024-01.com.target:storage",
            name="target_name",
            fuzzable=True,
            max_len=255
        )
        s_static(value=b"\x00", name="target_name_null")
        
        # SessionType
        s_string(
            value="SessionType=Normal",
            name="session_type",
            fuzzable=True,
            max_len=64
        )
        s_static(value=b"\x00", name="session_type_null")
        
        # AuthMethod (security negotiation)
        s_string(
            value="AuthMethod=None",
            name="auth_method",
            fuzzable=True,
            max_len=64
        )
        s_static(value=b"\x00", name="auth_method_null")
    
    # Padding to 4-byte boundary (iSCSI requirement)
    # boofuzz doesn't have built-in padding, so we'll handle this
    # in a callback or accept slight protocol non-compliance for fuzzing


def define_text_request():
    """
    Define an iSCSI Text Request PDU.
    
    Text requests are used for parameter negotiation and SendTargets discovery.
    This is another good fuzzing target as it involves parsing key=value pairs.
    """
    
    s_initialize("text_request")
    
    with s_block("bhs"):
        # Byte 0: Opcode 0x04 (Text Request)
        s_byte(
            value=ISCSI_OP_TEXT_REQ,
            name="opcode",
            fuzzable=True,
            fuzz_values=[0x00, 0x04, 0x20, 0x24, 0xff]
        )
        
        # Byte 1: F|C|Reserved (F=Final, C=Continue)
        s_byte(
            value=0x80,  # Final=1, Continue=0
            name="flags",
            fuzzable=True
        )
        
        # Bytes 2-3: Reserved
        s_static(value=b"\x00\x00", name="reserved0")
        
        # Byte 4: TotalAHSLength
        s_byte(value=0x00, name="total_ahs_length", fuzzable=True)
        
        # Bytes 5-7: DataSegmentLength
        s_size(
            block_name="text_data",
            length=3,
            endian=BIG_ENDIAN,
            name="data_segment_length",
            fuzzable=True
        )
        
        # Bytes 8-15: LUN (Logical Unit Number) - 8 bytes, usually 0 for text
        s_static(value=b"\x00" * 8, name="lun")
        
        # Bytes 16-19: Initiator Task Tag
        s_dword(
            value=0x00000002,
            name="initiator_task_tag",
            endian=BIG_ENDIAN,
            fuzzable=True
        )
        
        # Bytes 20-23: Target Transfer Tag (0xffffffff if not continuing)
        s_dword(
            value=0xffffffff,
            name="target_transfer_tag",
            endian=BIG_ENDIAN,
            fuzzable=True
        )
        
        # Bytes 24-27: CmdSN
        s_dword(
            value=0x00000002,
            name="cmdsn",
            endian=BIG_ENDIAN,
            fuzzable=True
        )
        
        # Bytes 28-31: ExpStatSN
        s_dword(
            value=0x00000001,
            name="expstatsn",
            endian=BIG_ENDIAN,
            fuzzable=True
        )
        
        # Bytes 32-47: Reserved
        s_static(value=b"\x00" * 16, name="reserved1")
    
    with s_block("text_data"):
        # SendTargets discovery request
        s_string(
            value="SendTargets=All",
            name="send_targets",
            fuzzable=True,
            max_len=255
        )
        s_static(value=b"\x00", name="null_term")


def define_nop_out():
    """
    Define a NOP-Out PDU.
    
    NOP-Out is used for keepalive and can also trigger a NOP-In response.
    Simpler PDU, good for basic connectivity fuzzing.
    """
    
    s_initialize("nop_out")
    
    with s_block("bhs"):
        # Byte 0: Opcode 0x00 (NOP-Out)
        s_byte(
            value=ISCSI_OP_NOP_OUT,
            name="opcode",
            fuzzable=True
        )
        
        # Byte 1: Reserved + F bit
        s_byte(value=0x80, name="flags", fuzzable=True)
        
        # Bytes 2-3: Reserved
        s_static(value=b"\x00\x00", name="reserved0")
        
        # Byte 4: TotalAHSLength
        s_byte(value=0x00, name="total_ahs_length", fuzzable=True)
        
        # Bytes 5-7: DataSegmentLength
        s_size(
            block_name="nop_data",
            length=3,
            endian=BIG_ENDIAN,
            name="data_segment_length",
            fuzzable=True
        )
        
        # Bytes 8-15: LUN
        s_bytes(
            value=b"\x00" * 8,
            name="lun",
            size=8,
            fuzzable=True
        )
        
        # Bytes 16-19: Initiator Task Tag
        s_dword(
            value=0x00000003,
            name="initiator_task_tag",
            endian=BIG_ENDIAN,
            fuzzable=True
        )
        
        # Bytes 20-23: Target Transfer Tag (0xffffffff for initiator-initiated)
        s_dword(
            value=0xffffffff,
            name="target_transfer_tag",
            endian=BIG_ENDIAN,
            fuzzable=True
        )
        
        # Bytes 24-27: CmdSN
        s_dword(
            value=0x00000003,
            name="cmdsn",
            endian=BIG_ENDIAN,
            fuzzable=True
        )
        
        # Bytes 28-31: ExpStatSN
        s_dword(
            value=0x00000001,
            name="expstatsn",
            endian=BIG_ENDIAN,
            fuzzable=True
        )
        
        # Bytes 32-47: Reserved
        s_static(value=b"\x00" * 16, name="reserved1")
    
    with s_block("nop_data"):
        # Optional ping data
        s_bytes(
            value=b"PING",
            name="ping_data",
            fuzzable=True,
            max_len=1024
        )


def define_logout_request():
    """
    Define a Logout Request PDU.
    
    Used to close sessions/connections cleanly. Good for testing
    cleanup code paths.
    """
    
    s_initialize("logout_request")
    
    with s_block("bhs"):
        # Byte 0: Opcode 0x06 (Logout Request)
        s_byte(
            value=ISCSI_OP_LOGOUT_REQ,
            name="opcode",
            fuzzable=True
        )
        
        # Byte 1: F bit + Reason Code
        # Reason: 0=close session, 1=close connection, 2=remove conn for recovery
        s_byte(
            value=0x80,  # F=1, Reason=0 (close session)
            name="flags_reason",
            fuzzable=True,
            fuzz_values=[0x80, 0x81, 0x82, 0x83, 0xff, 0x00]
        )
        
        # Bytes 2-3: Reserved
        s_static(value=b"\x00\x00", name="reserved0")
        
        # Byte 4: TotalAHSLength
        s_byte(value=0x00, name="total_ahs_length", fuzzable=True)
        
        # Bytes 5-7: DataSegmentLength (always 0 for logout)
        s_static(value=b"\x00\x00\x00", name="data_segment_length")
        
        # Bytes 8-15: Reserved
        s_static(value=b"\x00" * 8, name="reserved1")
        
        # Bytes 16-19: Initiator Task Tag
        s_dword(
            value=0x00000004,
            name="initiator_task_tag",
            endian=BIG_ENDIAN,
            fuzzable=True
        )
        
        # Bytes 20-21: CID
        s_word(
            value=0x0000,
            name="cid",
            endian=BIG_ENDIAN,
            fuzzable=True
        )
        
        # Bytes 22-23: Reserved
        s_static(value=b"\x00\x00", name="reserved2")
        
        # Bytes 24-27: CmdSN
        s_dword(
            value=0x00000004,
            name="cmdsn",
            endian=BIG_ENDIAN,
            fuzzable=True
        )
        
        # Bytes 28-31: ExpStatSN
        s_dword(
            value=0x00000001,
            name="expstatsn",
            endian=BIG_ENDIAN,
            fuzzable=True
        )
        
        # Bytes 32-47: Reserved
        s_static(value=b"\x00" * 16, name="reserved3")


def define_malformed_bhs():
    """
    Define intentionally malformed BHS structures.
    
    This tests the target's handling of completely broken headers.
    """
    
    s_initialize("malformed_bhs")
    
    # Just fuzz the entire 48-byte header as raw bytes
    s_bytes(
        value=b"\x03\x87\x00\x00" + b"\x00" * 44,  # Minimal login-like header
        name="raw_bhs",
        size=48,
        fuzzable=True,
        max_len=48
    )
    
    # Optional garbage data
    s_bytes(
        value=b"",
        name="garbage_data",
        fuzzable=True,
        max_len=4096
    )


def define_oversized_pdu():
    """
    Test handling of oversized PDUs.
    
    The DataSegmentLength field claims a huge size but we send
    either too much or too little data.
    """
    
    s_initialize("oversized_pdu")
    
    with s_block("bhs"):
        # Login opcode
        s_byte(value=ISCSI_OP_LOGIN_REQ, name="opcode", fuzzable=False)
        s_byte(value=0x87, name="flags", fuzzable=False)
        s_byte(value=0x00, name="version_max", fuzzable=False)
        s_byte(value=0x00, name="version_min", fuzzable=False)
        s_byte(value=0x00, name="total_ahs_length", fuzzable=False)
        
        # Claim a huge data segment length
        s_bytes(
            value=b"\xff\xff\xff",  # 16MB claimed
            name="fake_length",
            size=3,
            fuzzable=True,
            fuzz_values=[b"\x00\x00\x01", b"\x00\x01\x00", b"\x01\x00\x00", 
                        b"\x7f\xff\xff", b"\xff\xff\xff"]
        )
        
        # Rest of BHS
        s_bytes(value=b"\x00\x02\x3d\x00\x00\x01", name="isid", size=6, fuzzable=False)
        s_word(value=0x0000, name="tsih", endian=BIG_ENDIAN, fuzzable=False)
        s_dword(value=0x00000001, name="itt", endian=BIG_ENDIAN, fuzzable=False)
        s_word(value=0x0000, name="cid", endian=BIG_ENDIAN, fuzzable=False)
        s_static(value=b"\x00\x00", name="reserved1")
        s_dword(value=0x00000001, name="cmdsn", endian=BIG_ENDIAN, fuzzable=False)
        s_dword(value=0x00000000, name="expstatsn", endian=BIG_ENDIAN, fuzzable=False)
        s_static(value=b"\x00" * 16, name="reserved2")
    
    # Send minimal actual data (mismatch with claimed length)
    s_bytes(
        value=b"InitiatorName=iqn.2024-01.com.fuzzer:test\x00",
        name="minimal_data",
        fuzzable=True,
        max_len=256
    )


# =============================================================================
# Session Setup and Fuzzing
# =============================================================================

def create_session(target_host: str, target_port: int, web_port: int = 26000) -> Session:
    """Create a boofuzz session targeting an iSCSI server."""
    
    session = Session(
        target=Target(
            connection=TCPSocketConnection(
                host=target_host,
                port=target_port,
                send_timeout=5.0,
                recv_timeout=5.0
            )
        ),
        web_port=web_port,
        keep_web_open=True,
        crash_threshold_request=10,  # Stop after 10 crashes on same request
        crash_threshold_element=5,   # Stop after 5 crashes on same element
    )
    
    return session


def setup_fuzzer(session: Session):
    """Define all PDU types and set up the fuzzing graph."""
    
    # Define all our PDU types
    define_login_request()
    define_text_request()
    define_nop_out()
    define_logout_request()
    define_malformed_bhs()
    define_oversized_pdu()
    
    # Connect PDUs to the session
    # Start with login (required for iSCSI)
    session.connect(s_get("login_request"))
    
    # After login, we can send text requests
    session.connect(s_get("login_request"), s_get("text_request"))
    
    # NOP-Out can be sent after login
    session.connect(s_get("login_request"), s_get("nop_out"))
    
    # Logout can follow any of the above
    session.connect(s_get("text_request"), s_get("logout_request"))
    session.connect(s_get("nop_out"), s_get("logout_request"))
    
    # Standalone malformed tests (don't follow login)
    session.connect(s_get("malformed_bhs"))
    session.connect(s_get("oversized_pdu"))


def main():
    parser = argparse.ArgumentParser(
        description="iSCSI Target Fuzzer using boofuzz",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s -t 192.168.1.100
  %(prog)s -t 192.168.1.100 -p 3260 -w 8080
  %(prog)s -t 10.0.0.50 --test-connection

Web UI available at http://localhost:<web_port> during fuzzing.
Results stored in ./boofuzz-results/
        """
    )
    
    parser.add_argument(
        "-t", "--target",
        required=True,
        help="Target iSCSI server IP address or hostname"
    )
    
    parser.add_argument(
        "-p", "--port",
        type=int,
        default=ISCSI_DEFAULT_PORT,
        help=f"Target iSCSI port (default: {ISCSI_DEFAULT_PORT})"
    )
    
    parser.add_argument(
        "-w", "--web-port",
        type=int,
        default=26000,
        help="boofuzz web interface port (default: 26000)"
    )
    
    parser.add_argument(
        "--test-connection",
        action="store_true",
        help="Test connection to target and exit"
    )
    
    parser.add_argument(
        "--login-only",
        action="store_true",
        help="Only fuzz the login phase"
    )
    
    args = parser.parse_args()
    
    print(f"""
╔═══════════════════════════════════════════════════════════════╗
║                    iSCSI Target Fuzzer                        ║
║                      using boofuzz                            ║
╠═══════════════════════════════════════════════════════════════╣
║  Target: {args.target:>15}:{args.port:<5}                          ║
║  Web UI: http://localhost:{args.web_port:<5}                         ║
╚═══════════════════════════════════════════════════════════════╝
""")
    
    if args.test_connection:
        print("[*] Testing connection to target...")
        import socket
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((args.target, args.port))
            sock.close()
            print(f"[+] Successfully connected to {args.target}:{args.port}")
            sys.exit(0)
        except Exception as e:
            print(f"[-] Connection failed: {e}")
            sys.exit(1)
    
    # Create session
    session = create_session(args.target, args.port, args.web_port)
    
    if args.login_only:
        print("[*] Fuzzing login phase only...")
        define_login_request()
        session.connect(s_get("login_request"))
    else:
        print("[*] Setting up full protocol fuzzer...")
        setup_fuzzer(session)
    
    print("[*] Starting fuzzer... (Ctrl+C to stop)")
    print(f"[*] Web interface: http://localhost:{args.web_port}")
    
    try:
        session.fuzz()
    except KeyboardInterrupt:
        print("\n[*] Fuzzing interrupted by user")
    
    print("[*] Fuzzing complete. Check ./boofuzz-results/ for logs.")


if __name__ == "__main__":
    main()
