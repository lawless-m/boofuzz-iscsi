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
    Request,
    Block,
    Static,
    Byte,
    Bytes,
    Word,
    DWord,
    String,
    Size,
    BIG_ENDIAN,
)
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
ISCSI_OP_REJECT = 0x3F

# Login stage codes
ISCSI_SECURITY_NEGOTIATION = 0
ISCSI_LOGIN_OPERATIONAL_NEGOTIATION = 1
ISCSI_FULL_FEATURE_PHASE = 3

# Default iSCSI port
ISCSI_DEFAULT_PORT = 3260


# =============================================================================
# PDU Definitions (Object-Oriented Style)
# =============================================================================


def define_login_request() -> Request:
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
    # fmt: off
    return Request("iSCSI-Login-Request", children=(
        Block("BHS", children=(
            # Byte 0: Immediate bit (0) + Opcode (0x03 for Login Request)
            Byte(
                "opcode",
                default_value=ISCSI_OP_LOGIN_REQ,
                fuzzable=True,
                fuzz_values=[0x00, 0x01, 0x02, 0x04, 0x05, 0x06, 0x10, 0x20, 0x3F, 0x7F, 0xFF],
            ),
            # Byte 1: T|C|Reserved|CSG|NSG
            # T=1, C=0, CSG=0, NSG=3 (skip to full feature phase) = 0x87
            Byte(
                "flags",
                default_value=0x87,
                fuzzable=True,
                fuzz_values=[0x00, 0x01, 0x03, 0x80, 0x81, 0x83, 0x87, 0xC0, 0xFF],
            ),
            # Byte 2: Version-max
            Byte("version_max", default_value=0x00, fuzzable=True),
            # Byte 3: Version-min
            Byte("version_min", default_value=0x00, fuzzable=True),
            # Byte 4: TotalAHSLength
            Byte("total_ahs_length", default_value=0x00, fuzzable=True),
            # Bytes 5-7: DataSegmentLength (24-bit, big-endian)
            Size(
                "data_segment_length",
                block_name="Data-Segment",
                length=3,
                endian=BIG_ENDIAN,
                fuzzable=True,
                fuzz_values=[0x000000, 0x000001, 0xFFFFFF, 0x7FFFFF],
            ),
            # Bytes 8-13: ISID (Initiator Session ID) - 6 bytes
            Bytes(
                "isid",
                default_value=b"\x00\x02\x3d\x00\x00\x01",
                size=6,
                fuzzable=True,
                max_len=6,
            ),
            # Bytes 14-15: TSIH (Target Session Identifying Handle)
            Word("tsih", default_value=0x0000, endian=BIG_ENDIAN, fuzzable=True),
            # Bytes 16-19: Initiator Task Tag
            DWord("initiator_task_tag", default_value=0x00000001, endian=BIG_ENDIAN, fuzzable=True),
            # Bytes 20-21: CID (Connection ID)
            Word("cid", default_value=0x0000, endian=BIG_ENDIAN, fuzzable=True),
            # Bytes 22-23: Reserved
            Static("reserved1", default_value=b"\x00\x00"),
            # Bytes 24-27: CmdSN
            DWord("cmdsn", default_value=0x00000001, endian=BIG_ENDIAN, fuzzable=True),
            # Bytes 28-31: ExpStatSN
            DWord("expstatsn", default_value=0x00000000, endian=BIG_ENDIAN, fuzzable=True),
            # Bytes 32-47: Reserved (16 bytes)
            Static("reserved2", default_value=b"\x00" * 16),
        )),
        Block("Data-Segment", children=(
            # InitiatorName is mandatory for first login PDU
            String(
                "initiator_name",
                default_value="InitiatorName=iqn.2024-01.com.fuzzer:initiator",
                fuzzable=True,
                max_len=255,
            ),
            Static("initiator_name_null", default_value=b"\x00"),
            # TargetName
            String(
                "target_name",
                default_value="TargetName=iqn.2024-01.com.target:storage",
                fuzzable=True,
                max_len=255,
            ),
            Static("target_name_null", default_value=b"\x00"),
            # SessionType
            String("session_type", default_value="SessionType=Normal", fuzzable=True, max_len=64),
            Static("session_type_null", default_value=b"\x00"),
            # AuthMethod
            String("auth_method", default_value="AuthMethod=None", fuzzable=True, max_len=64),
            Static("auth_method_null", default_value=b"\x00"),
        )),
    ))
    # fmt: on


def define_text_request() -> Request:
    """
    Define an iSCSI Text Request PDU.

    Text requests are used for parameter negotiation and SendTargets discovery.
    """
    # fmt: off
    return Request("iSCSI-Text-Request", children=(
        Block("BHS", children=(
            # Byte 0: Opcode 0x04 (Text Request)
            Byte(
                "opcode",
                default_value=ISCSI_OP_TEXT_REQ,
                fuzzable=True,
                fuzz_values=[0x00, 0x04, 0x20, 0x24, 0xFF],
            ),
            # Byte 1: F|C|Reserved (F=Final, C=Continue)
            Byte("flags", default_value=0x80, fuzzable=True),
            # Bytes 2-3: Reserved
            Static("reserved0", default_value=b"\x00\x00"),
            # Byte 4: TotalAHSLength
            Byte("total_ahs_length", default_value=0x00, fuzzable=True),
            # Bytes 5-7: DataSegmentLength
            Size(
                "data_segment_length",
                block_name="Text-Data",
                length=3,
                endian=BIG_ENDIAN,
                fuzzable=True,
            ),
            # Bytes 8-15: LUN - 8 bytes, usually 0 for text
            Static("lun", default_value=b"\x00" * 8),
            # Bytes 16-19: Initiator Task Tag
            DWord("initiator_task_tag", default_value=0x00000002, endian=BIG_ENDIAN, fuzzable=True),
            # Bytes 20-23: Target Transfer Tag
            DWord("target_transfer_tag", default_value=0xFFFFFFFF, endian=BIG_ENDIAN, fuzzable=True),
            # Bytes 24-27: CmdSN
            DWord("cmdsn", default_value=0x00000002, endian=BIG_ENDIAN, fuzzable=True),
            # Bytes 28-31: ExpStatSN
            DWord("expstatsn", default_value=0x00000001, endian=BIG_ENDIAN, fuzzable=True),
            # Bytes 32-47: Reserved
            Static("reserved1", default_value=b"\x00" * 16),
        )),
        Block("Text-Data", children=(
            String("send_targets", default_value="SendTargets=All", fuzzable=True, max_len=255),
            Static("null_term", default_value=b"\x00"),
        )),
    ))
    # fmt: on


def define_nop_out() -> Request:
    """
    Define a NOP-Out PDU.

    NOP-Out is used for keepalive and can also trigger a NOP-In response.
    """
    # fmt: off
    return Request("iSCSI-NOP-Out", children=(
        Block("BHS", children=(
            Byte("opcode", default_value=ISCSI_OP_NOP_OUT, fuzzable=True),
            Byte("flags", default_value=0x80, fuzzable=True),
            Static("reserved0", default_value=b"\x00\x00"),
            Byte("total_ahs_length", default_value=0x00, fuzzable=True),
            Size(
                "data_segment_length",
                block_name="NOP-Data",
                length=3,
                endian=BIG_ENDIAN,
                fuzzable=True,
            ),
            Bytes("lun", default_value=b"\x00" * 8, size=8, fuzzable=True),
            DWord("initiator_task_tag", default_value=0x00000003, endian=BIG_ENDIAN, fuzzable=True),
            DWord("target_transfer_tag", default_value=0xFFFFFFFF, endian=BIG_ENDIAN, fuzzable=True),
            DWord("cmdsn", default_value=0x00000003, endian=BIG_ENDIAN, fuzzable=True),
            DWord("expstatsn", default_value=0x00000001, endian=BIG_ENDIAN, fuzzable=True),
            Static("reserved1", default_value=b"\x00" * 16),
        )),
        Block("NOP-Data", children=(
            Bytes("ping_data", default_value=b"PING", fuzzable=True, max_len=1024),
        )),
    ))
    # fmt: on


def define_logout_request() -> Request:
    """
    Define a Logout Request PDU.

    Used to close sessions/connections cleanly.
    """
    # fmt: off
    return Request("iSCSI-Logout-Request", children=(
        Block("BHS", children=(
            Byte("opcode", default_value=ISCSI_OP_LOGOUT_REQ, fuzzable=True),
            # Byte 1: F bit + Reason Code (0=close session, 1=close connection, 2=remove conn)
            Byte(
                "flags_reason",
                default_value=0x80,
                fuzzable=True,
                fuzz_values=[0x80, 0x81, 0x82, 0x83, 0xFF, 0x00],
            ),
            Static("reserved0", default_value=b"\x00\x00"),
            Byte("total_ahs_length", default_value=0x00, fuzzable=True),
            # DataSegmentLength always 0 for logout
            Static("data_segment_length", default_value=b"\x00\x00\x00"),
            Static("reserved1", default_value=b"\x00" * 8),
            DWord("initiator_task_tag", default_value=0x00000004, endian=BIG_ENDIAN, fuzzable=True),
            Word("cid", default_value=0x0000, endian=BIG_ENDIAN, fuzzable=True),
            Static("reserved2", default_value=b"\x00\x00"),
            DWord("cmdsn", default_value=0x00000004, endian=BIG_ENDIAN, fuzzable=True),
            DWord("expstatsn", default_value=0x00000001, endian=BIG_ENDIAN, fuzzable=True),
            Static("reserved3", default_value=b"\x00" * 16),
        )),
    ))
    # fmt: on


def define_malformed_bhs() -> Request:
    """
    Define intentionally malformed BHS structures.

    This tests the target's handling of completely broken headers.
    """
    # fmt: off
    return Request("iSCSI-Malformed-BHS", children=(
        # Fuzz the entire 48-byte header as raw bytes
        Bytes(
            "raw_bhs",
            default_value=b"\x03\x87\x00\x00" + b"\x00" * 44,
            size=48,
            fuzzable=True,
            max_len=48,
        ),
        Bytes("garbage_data", default_value=b"", fuzzable=True, max_len=4096),
    ))
    # fmt: on


def define_oversized_pdu() -> Request:
    """
    Test handling of oversized PDUs.

    The DataSegmentLength field claims a huge size but we send
    either too much or too little data.
    """
    # fmt: off
    return Request("iSCSI-Oversized-PDU", children=(
        Block("BHS", children=(
            Byte("opcode", default_value=ISCSI_OP_LOGIN_REQ, fuzzable=False),
            Byte("flags", default_value=0x87, fuzzable=False),
            Byte("version_max", default_value=0x00, fuzzable=False),
            Byte("version_min", default_value=0x00, fuzzable=False),
            Byte("total_ahs_length", default_value=0x00, fuzzable=False),
            # Claim a huge data segment length
            Bytes(
                "fake_length",
                default_value=b"\xff\xff\xff",
                size=3,
                fuzzable=True,
                fuzz_values=[
                    b"\x00\x00\x01",
                    b"\x00\x01\x00",
                    b"\x01\x00\x00",
                    b"\x7f\xff\xff",
                    b"\xff\xff\xff",
                ],
            ),
            Bytes("isid", default_value=b"\x00\x02\x3d\x00\x00\x01", size=6, fuzzable=False),
            Word("tsih", default_value=0x0000, endian=BIG_ENDIAN, fuzzable=False),
            DWord("itt", default_value=0x00000001, endian=BIG_ENDIAN, fuzzable=False),
            Word("cid", default_value=0x0000, endian=BIG_ENDIAN, fuzzable=False),
            Static("reserved1", default_value=b"\x00\x00"),
            DWord("cmdsn", default_value=0x00000001, endian=BIG_ENDIAN, fuzzable=False),
            DWord("expstatsn", default_value=0x00000000, endian=BIG_ENDIAN, fuzzable=False),
            Static("reserved2", default_value=b"\x00" * 16),
        )),
        # Send minimal actual data (mismatch with claimed length)
        Bytes(
            "minimal_data",
            default_value=b"InitiatorName=iqn.2024-01.com.fuzzer:test\x00",
            fuzzable=True,
            max_len=256,
        ),
    ))
    # fmt: on


# =============================================================================
# Session Setup and Fuzzing
# =============================================================================


def create_session(target_host: str, target_port: int, web_port: int = 26000) -> Session:
    """Create a boofuzz session targeting an iSCSI server."""
    return Session(
        target=Target(
            connection=TCPSocketConnection(
                host=target_host,
                port=target_port,
                send_timeout=5.0,
                recv_timeout=5.0,
            )
        ),
        web_port=web_port,
        keep_web_open=True,
        crash_threshold_request=10,
        crash_threshold_element=5,
    )


def setup_fuzzer(session: Session):
    """Define all PDU types and set up the fuzzing graph."""
    # Define all PDU types
    login_request = define_login_request()
    text_request = define_text_request()
    nop_out = define_nop_out()
    logout_request = define_logout_request()
    malformed_bhs = define_malformed_bhs()
    oversized_pdu = define_oversized_pdu()

    # Connect PDUs to the session
    # Start with login (required for iSCSI)
    session.connect(login_request)

    # After login, we can send text requests
    session.connect(login_request, text_request)

    # NOP-Out can be sent after login
    session.connect(login_request, nop_out)

    # Logout can follow any of the above
    session.connect(text_request, logout_request)
    session.connect(nop_out, logout_request)

    # Standalone malformed tests (don't follow login)
    session.connect(malformed_bhs)
    session.connect(oversized_pdu)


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
        """,
    )

    parser.add_argument(
        "-t",
        "--target",
        required=True,
        help="Target iSCSI server IP address or hostname",
    )

    parser.add_argument(
        "-p",
        "--port",
        type=int,
        default=ISCSI_DEFAULT_PORT,
        help=f"Target iSCSI port (default: {ISCSI_DEFAULT_PORT})",
    )

    parser.add_argument(
        "-w",
        "--web-port",
        type=int,
        default=26000,
        help="boofuzz web interface port (default: 26000)",
    )

    parser.add_argument(
        "--test-connection",
        action="store_true",
        help="Test connection to target and exit",
    )

    parser.add_argument(
        "--login-only",
        action="store_true",
        help="Only fuzz the login phase",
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
        login_request = define_login_request()
        session.connect(login_request)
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
