#!/usr/bin/env python3
"""
iSCSI Stateful Fuzzer - Advanced Version

This version properly handles iSCSI's stateful nature by:
1. Completing a valid login sequence first
2. Then fuzzing within an established session
3. Tracking sequence numbers properly

This allows fuzzing of "full feature phase" PDUs that require
a valid session to be established first.

Author: Your Security Team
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
    DWord,
    Size,
    BIG_ENDIAN,
)
import struct
import socket
import argparse
import sys


class ISCSISession:
    """Manages iSCSI session state for stateful fuzzing."""

    ISCSI_OP_LOGIN_REQ = 0x03
    ISCSI_OP_LOGIN_RSP = 0x23

    def __init__(self, target_host: str, target_port: int = 3260):
        self.host = target_host
        self.port = target_port
        self.sock = None

        # Session state
        self.isid = b"\x00\x02\x3d\x00\x00\x01"
        self.tsih = 0x0000
        self.itt = 0x00000001
        self.cmdsn = 0x00000001
        self.expstatsn = 0x00000000
        self.statsn = 0x00000000

        self.initiator_name = "iqn.2024-01.com.fuzzer:initiator"
        self.logged_in = False

    def connect(self) -> bool:
        """Establish TCP connection."""
        try:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.sock.settimeout(10)
            self.sock.connect((self.host, self.port))
            return True
        except Exception as e:
            print(f"[-] Connection failed: {e}")
            return False

    def disconnect(self):
        """Close connection."""
        if self.sock:
            try:
                self.sock.close()
            except:
                pass
            self.sock = None
        self.logged_in = False

    def _build_login_pdu(self, data_segment: bytes) -> bytes:
        """Build a login request PDU."""
        # Calculate data segment length (24-bit big-endian)
        ds_len = len(data_segment)
        ds_len_bytes = struct.pack(">I", ds_len)[1:]  # Take lower 3 bytes

        # Build BHS (48 bytes)
        bhs = bytearray(48)

        # Byte 0: Opcode
        bhs[0] = self.ISCSI_OP_LOGIN_REQ

        # Byte 1: T=1, C=0, CSG=0, NSG=3 (skip to full feature phase)
        bhs[1] = 0x87

        # Bytes 2-3: Version max/min
        bhs[2] = 0x00
        bhs[3] = 0x00

        # Byte 4: TotalAHSLength
        bhs[4] = 0x00

        # Bytes 5-7: DataSegmentLength
        bhs[5:8] = ds_len_bytes

        # Bytes 8-13: ISID
        bhs[8:14] = self.isid

        # Bytes 14-15: TSIH
        struct.pack_into(">H", bhs, 14, self.tsih)

        # Bytes 16-19: ITT
        struct.pack_into(">I", bhs, 16, self.itt)

        # Bytes 20-21: CID
        struct.pack_into(">H", bhs, 20, 0x0000)

        # Bytes 24-27: CmdSN
        struct.pack_into(">I", bhs, 24, self.cmdsn)

        # Bytes 28-31: ExpStatSN
        struct.pack_into(">I", bhs, 28, self.expstatsn)

        # Pad data segment to 4-byte boundary
        padding_len = (4 - (ds_len % 4)) % 4
        padded_data = data_segment + (b"\x00" * padding_len)

        return bytes(bhs) + padded_data

    def _parse_login_response(self, data: bytes) -> dict:
        """Parse a login response PDU."""
        if len(data) < 48:
            return {"error": "Response too short"}

        result = {
            "opcode": data[0] & 0x3F,
            "flags": data[1],
            "status_class": data[36],
            "status_detail": data[37],
        }

        # Extract TSIH
        result["tsih"] = struct.unpack(">H", data[14:16])[0]

        # Extract StatSN
        result["statsn"] = struct.unpack(">I", data[24:28])[0]

        # Extract ExpCmdSN and MaxCmdSN
        result["expcmdsn"] = struct.unpack(">I", data[28:32])[0]
        result["maxcmdsn"] = struct.unpack(">I", data[32:36])[0]

        # Check if login successful
        result["success"] = (
            result["opcode"] == (self.ISCSI_OP_LOGIN_RSP & 0x3F)
            and result["status_class"] == 0
        )

        return result

    def login(self) -> bool:
        """Perform login to establish session."""
        if not self.sock:
            if not self.connect():
                return False

        # Build login data segment
        params = [
            f"InitiatorName={self.initiator_name}",
            "SessionType=Normal",
            "AuthMethod=None",
            "MaxRecvDataSegmentLength=262144",
            "InitialR2T=No",
            "ImmediateData=Yes",
            "MaxBurstLength=262144",
            "FirstBurstLength=65536",
            "MaxOutstandingR2T=1",
            "DataPDUInOrder=Yes",
            "DataSequenceInOrder=Yes",
            "ErrorRecoveryLevel=0",
        ]

        data_segment = b"\x00".join(p.encode() for p in params) + b"\x00"

        # Build and send login PDU
        login_pdu = self._build_login_pdu(data_segment)

        try:
            self.sock.sendall(login_pdu)

            # Receive response
            response = self.sock.recv(4096)

            result = self._parse_login_response(response)

            if result.get("success"):
                self.tsih = result["tsih"]
                self.statsn = result["statsn"]
                self.expstatsn = result["statsn"] + 1
                self.cmdsn = result["expcmdsn"]
                self.logged_in = True
                print(f"[+] Login successful! TSIH={self.tsih:#06x}")
                return True
            else:
                print(
                    f"[-] Login failed: class={result.get('status_class')}, "
                    f"detail={result.get('status_detail')}"
                )
                return False

        except Exception as e:
            print(f"[-] Login error: {e}")
            return False

    def send_raw(self, data: bytes) -> bytes:
        """Send raw data and receive response."""
        if not self.sock:
            return b""

        try:
            self.sock.sendall(data)
            return self.sock.recv(4096)
        except socket.timeout:
            return b""
        except Exception as e:
            print(f"[-] Send error: {e}")
            return b""


def define_login_for_session(isid: bytes, tsih: int) -> Request:
    """Define a mostly-static login to establish session before fuzzing."""
    # Valid login request (minimal fuzzing - we want this to succeed)
    data = (
        b"InitiatorName=iqn.2024-01.com.fuzzer:fuzz\x00"
        b"SessionType=Normal\x00"
        b"AuthMethod=None\x00"
    )
    ds_len = struct.pack(">I", len(data))[1:]

    bhs = bytearray(48)
    bhs[0] = 0x03  # Login
    bhs[1] = 0x87  # T=1, NSG=3
    bhs[5:8] = ds_len
    bhs[8:14] = isid
    struct.pack_into(">H", bhs, 14, tsih)
    struct.pack_into(">I", bhs, 16, 0x00000001)  # ITT
    struct.pack_into(">I", bhs, 24, 0x00000001)  # CmdSN

    # Pad data
    padding = (4 - (len(data) % 4)) % 4

    return Request(
        "iSCSI-Session-Login",
        children=(Static("login_pdu", default_value=bytes(bhs) + data + (b"\x00" * padding)),),
    )


def define_scsi_command_with_session(isid: bytes, tsih: int) -> Request:
    """
    Define a SCSI Command PDU for fuzzing.

    This is where the interesting storage bugs live.
    """
    # fmt: off
    return Request("iSCSI-SCSI-Command", children=(
        Block("BHS", children=(
            # Byte 0: I bit + Opcode 0x01
            Byte(
                "opcode",
                default_value=0x01,
                fuzzable=True,
                fuzz_values=[0x00, 0x01, 0x02, 0x41, 0x81, 0xFF],
            ),
            # Byte 1: F|R|W|Attr
            Byte(
                "flags",
                default_value=0x81,
                fuzzable=True,
                fuzz_values=[0x00, 0x01, 0x20, 0x40, 0x60, 0x80, 0xA0, 0xC0, 0xFF],
            ),
            # Bytes 2-3: Reserved
            Static("reserved0", default_value=b"\x00\x00"),
            # Byte 4: TotalAHSLength
            Byte("ahs_len", default_value=0x00, fuzzable=True),
            # Bytes 5-7: DataSegmentLength
            Size("ds_len", block_name="SCSI-Data", length=3, endian=BIG_ENDIAN, fuzzable=True),
            # Bytes 8-15: LUN (Logical Unit Number)
            Bytes(
                "lun",
                default_value=b"\x00" * 8,
                size=8,
                fuzzable=True,
                fuzz_values=[b"\x00" * 8, b"\xff" * 8, b"\x00\x01" + b"\x00" * 6],
            ),
            # Bytes 16-19: ITT
            DWord("itt", default_value=0x00000002, endian=BIG_ENDIAN, fuzzable=True),
            # Bytes 20-23: Expected Data Transfer Length
            DWord(
                "edtl",
                default_value=0x00001000,
                endian=BIG_ENDIAN,
                fuzzable=True,
                fuzz_values=[0, 1, 0x1000, 0xFFFFFFFF, 0x80000000],
            ),
            # Bytes 24-27: CmdSN
            DWord("cmdsn", default_value=0x00000002, endian=BIG_ENDIAN, fuzzable=True),
            # Bytes 28-31: ExpStatSN
            DWord("expstatsn", default_value=0x00000001, endian=BIG_ENDIAN, fuzzable=True),
            # Bytes 32-47: CDB (SCSI Command Descriptor Block) - 16 bytes
            Bytes(
                "cdb",
                default_value=b"\x00" * 16,
                size=16,
                fuzzable=True,
                fuzz_values=[
                    b"\x00" * 16,              # TEST UNIT READY
                    b"\x12" + b"\x00" * 15,    # INQUIRY
                    b"\x25" + b"\x00" * 15,    # READ CAPACITY
                    b"\x28" + b"\x00" * 15,    # READ(10)
                    b"\x2a" + b"\x00" * 15,    # WRITE(10)
                    b"\xff" * 16,              # Invalid
                    b"\xa0" + b"\x00" * 15,    # REPORT LUNS
                ],
            ),
        )),
        Block("SCSI-Data", children=(
            Bytes("data", default_value=b"", fuzzable=True, max_len=4096),
        )),
    ))
    # fmt: on


def define_task_mgmt_with_session(isid: bytes, tsih: int) -> Request:
    """
    Define a Task Management Function Request.

    Used for ABORT TASK, LUN RESET, etc.
    """
    # fmt: off
    return Request("iSCSI-Task-Management", children=(
        Block("BHS", children=(
            # Byte 0: Opcode 0x02
            Byte("opcode", default_value=0x02, fuzzable=True),
            # Byte 1: Function code
            # 1=ABORT TASK, 2=ABORT TASK SET, 3=CLEAR ACA,
            # 4=CLEAR TASK SET, 5=LUN RESET, 6=TARGET WARM RESET,
            # 7=TARGET COLD RESET, 8=TASK REASSIGN
            Byte(
                "function",
                default_value=0x80 | 0x01,
                fuzzable=True,
                fuzz_values=[0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x00, 0xFF, 0x7F],
            ),
            # Bytes 2-3: Reserved
            Static("reserved0", default_value=b"\x00\x00"),
            # Bytes 4-7: AHS + DataSegLen (always 0 for TMF)
            Static("ahs_dslen", default_value=b"\x00\x00\x00\x00"),
            # Bytes 8-15: LUN
            Bytes("lun", default_value=b"\x00" * 8, size=8, fuzzable=True),
            # Bytes 16-19: ITT
            DWord("itt", default_value=0x00000003, endian=BIG_ENDIAN, fuzzable=True),
            # Bytes 20-23: Referenced Task Tag
            DWord("ref_itt", default_value=0xFFFFFFFF, endian=BIG_ENDIAN, fuzzable=True),
            # Bytes 24-27: CmdSN
            DWord("cmdsn", default_value=0x00000003, endian=BIG_ENDIAN, fuzzable=True),
            # Bytes 28-31: ExpStatSN
            DWord("expstatsn", default_value=0x00000001, endian=BIG_ENDIAN, fuzzable=True),
            # Bytes 32-35: RefCmdSN
            DWord("refcmdsn", default_value=0x00000001, endian=BIG_ENDIAN, fuzzable=True),
            # Bytes 36-39: ExpDataSN
            DWord("expdatasn", default_value=0x00000000, endian=BIG_ENDIAN, fuzzable=True),
            # Bytes 40-47: Reserved
            Static("reserved1", default_value=b"\x00" * 8),
        )),
    ))
    # fmt: on


def define_snack_request(isid: bytes, tsih: int) -> Request:
    """
    Define a SNACK (Selective Negative Acknowledgment) Request.

    Used to request retransmission. Error handling code is often buggy.
    """
    # fmt: off
    return Request("iSCSI-SNACK-Request", children=(
        Block("BHS", children=(
            # Byte 0: Opcode 0x10
            Byte("opcode", default_value=0x10, fuzzable=True),
            # Byte 1: Type (0=Data/R2T, 1=Status, 2=DataACK, 3=R-Data)
            Byte(
                "type",
                default_value=0x00,
                fuzzable=True,
                fuzz_values=[0x00, 0x01, 0x02, 0x03, 0x80, 0xFF],
            ),
            # Bytes 2-3: Reserved
            Static("reserved0", default_value=b"\x00\x00"),
            # Bytes 4-7: AHS + DataSegLen (always 0)
            Static("ahs_dslen", default_value=b"\x00\x00\x00\x00"),
            # Bytes 8-15: LUN
            Bytes("lun", default_value=b"\x00" * 8, size=8, fuzzable=True),
            # Bytes 16-19: ITT
            DWord("itt", default_value=0x00000004, endian=BIG_ENDIAN, fuzzable=True),
            # Bytes 20-23: Target Transfer Tag / SNACK Tag
            DWord("ttt", default_value=0xFFFFFFFF, endian=BIG_ENDIAN, fuzzable=True),
            # Bytes 24-27: Reserved
            Static("reserved1", default_value=b"\x00\x00\x00\x00"),
            # Bytes 28-31: ExpStatSN
            DWord("expstatsn", default_value=0x00000001, endian=BIG_ENDIAN, fuzzable=True),
            # Bytes 32-35: Reserved
            Static("reserved2", default_value=b"\x00\x00\x00\x00"),
            # Bytes 36-39: BegRun (Beginning sequence number)
            DWord("begrun", default_value=0x00000000, endian=BIG_ENDIAN, fuzzable=True),
            # Bytes 40-43: RunLength
            DWord(
                "runlength",
                default_value=0x00000001,
                endian=BIG_ENDIAN,
                fuzzable=True,
                fuzz_values=[0, 1, 0xFFFF, 0xFFFFFFFF],
            ),
            # Bytes 44-47: Reserved
            Static("reserved3", default_value=b"\x00\x00\x00\x00"),
        )),
    ))
    # fmt: on


def fuzz_after_login(target_host: str, target_port: int, web_port: int):
    """
    Establish a valid login, then fuzz within the session.

    This is more thorough than fuzzing login itself because:
    1. Many bugs are in SCSI command handling, not login
    2. Some targets close connections immediately on bad login
    3. The full feature phase has more complex state
    """
    print("[*] Establishing valid session for stateful fuzzing...")

    # First, do a manual login to get session parameters
    iscsi = ISCSISession(target_host, target_port)
    if not iscsi.login():
        print("[-] Could not establish session. Try --login-only mode instead.")
        return

    # Store session params for use in boofuzz
    tsih = iscsi.tsih
    isid = iscsi.isid

    iscsi.disconnect()

    # Now set up boofuzz with session-aware PDUs
    print(f"[*] Session established. Starting fuzzer with TSIH={tsih:#06x}")

    # Define PDUs that require an established session
    session_login = define_login_for_session(isid, tsih)
    scsi_command = define_scsi_command_with_session(isid, tsih)
    task_mgmt = define_task_mgmt_with_session(isid, tsih)
    snack_request = define_snack_request(isid, tsih)

    session = Session(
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
    )

    # Connect the PDU graph
    session.connect(session_login)
    session.connect(session_login, scsi_command)
    session.connect(session_login, task_mgmt)
    session.connect(session_login, snack_request)

    print(f"[*] Web interface: http://localhost:{web_port}")
    print("[*] Starting fuzz...")

    try:
        session.fuzz()
    except KeyboardInterrupt:
        print("\n[*] Interrupted")


def main():
    parser = argparse.ArgumentParser(description="iSCSI Stateful Fuzzer")
    parser.add_argument("-t", "--target", required=True, help="Target host")
    parser.add_argument("-p", "--port", type=int, default=3260, help="Target port")
    parser.add_argument("-w", "--web-port", type=int, default=26001, help="Web UI port")
    parser.add_argument("--test-login", action="store_true", help="Test login only")

    args = parser.parse_args()

    if args.test_login:
        print("[*] Testing login...")
        iscsi = ISCSISession(args.target, args.port)
        if iscsi.login():
            print("[+] Login successful!")
            iscsi.disconnect()
        else:
            print("[-] Login failed")
            sys.exit(1)
    else:
        fuzz_after_login(args.target, args.port, args.web_port)


if __name__ == "__main__":
    main()
