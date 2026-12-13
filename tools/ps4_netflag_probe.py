#!/usr/bin/env python3
"""Self-restoring PS4 NET_COMMON_net_flag probe for ps4debug-NG 1.3.

The target-side helper only tests 1 -> 0 -> 1. It will never enable the
candidate network flag when its initial value is 0.
"""

from __future__ import annotations

import argparse
import socket
import struct
import sys
import time
from pathlib import Path

MAGIC = 0xFFAABBCC
SUCCESS = 0x80000000

CMD_PROC_LIST = 0xBDAA0001
CMD_PROC_READ = 0xBDAA0002
CMD_PROC_INTALL = 0xBDAA0005
CMD_PROC_CALL = 0xBDAA0006
CMD_PROC_ELF_RPC = 0xBDAA0010
CMD_PROC_ALLOC = 0xBDAA000B

NET_FLAG_KEY = 0x14190600
REPORT_MAGIC = 0x4E465052
REPORT_DONE = 0x444F4E45
REPORT_SIZE = struct.calcsize("<I16iI")
DEFAULT_IP = "192.168.50.211"
DEFAULT_PORT = 744


class DebuggerError(RuntimeError):
    pass


def recv_exact(sock: socket.socket, size: int) -> bytes:
    result = bytearray()
    while len(result) < size:
        chunk = sock.recv(size - len(result))
        if not chunk:
            raise ConnectionError("PS4 debugger closed the connection")
        result.extend(chunk)
    return bytes(result)


def command(sock: socket.socket, cmd: int, body: bytes = b"") -> None:
    sock.sendall(struct.pack("<III", MAGIC, cmd, len(body)) + body)


def expect_success(sock: socket.socket, operation: str) -> None:
    status = struct.unpack("<I", recv_exact(sock, 4))[0]
    if status != SUCCESS:
        raise DebuggerError(f"{operation} failed: debugger status 0x{status:08x}")


def connect(ip: str, port: int, timeout: float = 8.0) -> socket.socket:
    sock = socket.create_connection((ip, port), timeout=timeout)
    sock.settimeout(timeout)
    return sock


def find_shellui(sock: socket.socket) -> int:
    command(sock, CMD_PROC_LIST)
    expect_success(sock, "process list")
    count = struct.unpack("<I", recv_exact(sock, 4))[0]
    if count > 4096:
        raise DebuggerError(f"Implausible process count: {count}")
    data = recv_exact(sock, count * 36)
    fallback = None
    for offset in range(0, len(data), 36):
        name, pid = struct.unpack_from("<32si", data, offset)
        name = name.split(b"\0", 1)[0].decode("ascii", "replace")
        if name == "SceShellUI":
            return pid
        if name == "SceShellCore":
            fallback = pid
    if fallback is not None:
        raise DebuggerError(
            "SceShellUI was not found. SceShellCore exists, but this test "
            "intentionally refuses to inject into the fallback process."
        )
    raise DebuggerError("SceShellUI was not found in the debugger process list")


def install_rpc(sock: socket.socket, pid: int) -> int:
    command(sock, CMD_PROC_INTALL, struct.pack("<I", pid))
    expect_success(sock, "install RPC stub")
    return struct.unpack("<Q", recv_exact(sock, 8))[0]


def load_helper(sock: socket.socket, pid: int, elf: bytes) -> int:
    command(sock, CMD_PROC_ELF_RPC, struct.pack("<II", pid, len(elf)))
    expect_success(sock, "begin helper ELF upload")
    sock.sendall(elf)
    expect_success(sock, "load helper ELF")
    entry = struct.unpack("<Q", recv_exact(sock, 8))[0]
    if entry == 0:
        raise DebuggerError(
            "The PS4 ELF loader returned a null entry address. The helper "
            "will not be executed."
        )
    return entry


def allocate(sock: socket.socket, pid: int, size: int) -> int:
    command(sock, CMD_PROC_ALLOC, struct.pack("<II", pid, size))
    expect_success(sock, "allocate result buffer")
    address = struct.unpack("<Q", recv_exact(sock, 8))[0]
    if not address:
        raise DebuggerError("Debugger returned a null allocation address")
    return address


def call_helper(
    sock: socket.socket,
    pid: int,
    rpcstub: int,
    entry: int,
    duration_ms: int,
    report_address: int,
) -> int:
    # cmd_proc_call_packet = pid + rpcstub + RIP + six SysV argument registers.
    body = struct.pack(
        "<I8Q",
        pid,
        rpcstub,
        entry,
        NET_FLAG_KEY,
        duration_ms,
        report_address,
        0,
        0,
        0,
    )
    command(sock, CMD_PROC_CALL, body)
    expect_success(sock, "execute PS4-side self-restoring probe")
    response_pid, rax = struct.unpack("<IQ", recv_exact(sock, 12))
    if response_pid != pid:
        raise DebuggerError(
            f"RPC response PID mismatch: expected {pid}, got {response_pid}"
        )
    return rax


def read_report(sock: socket.socket, pid: int, address: int) -> tuple[int, ...]:
    command(sock, CMD_PROC_READ, struct.pack("<IQI", pid, address, REPORT_SIZE))
    expect_success(sock, "read probe report")
    return struct.unpack("<I16iI", recv_exact(sock, REPORT_SIZE))


def reconnect_until_ready(ip: str, port: int, seconds: float = 45.0) -> socket.socket:
    deadline = time.monotonic() + seconds
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        try:
            return connect(ip, port, timeout=3.0)
        except OSError as exc:
            last_error = exc
            time.sleep(1.0)
    raise TimeoutError(
        f"Could not reconnect to PS4 debugger at {ip}:{port} within {seconds:.0f}s. "
        "The PS4-side helper should have attempted restoration before returning. "
        "Check Settings > Network > Connect to the Internet directly if the "
        "connection has not returned. Last connection error: " + str(last_error)
    )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Temporarily write candidate PS4 net_flag 1 -> 0 -> 1."
    )
    parser.add_argument("--ip", default=DEFAULT_IP, help="PS4 IP (default: %(default)s)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument(
        "--duration-ms",
        type=int,
        default=2500,
        help="How long to hold the temporary 0 value (250..5000 ms; default: %(default)s)",
    )
    parser.add_argument(
        "--elf",
        type=Path,
        default=Path(__file__).with_name("ps4_netflag_probe.elf"),
        help="PS4 helper ELF from the same artifact directory",
    )
    args = parser.parse_args()

    if not 250 <= args.duration_ms <= 5000:
        parser.error("--duration-ms must be between 250 and 5000")
    if not args.elf.is_file():
        print(f"ERROR: helper ELF not found: {args.elf}", file=sys.stderr)
        return 2

    elf = args.elf.read_bytes()
    if len(elf) < 64 or elf[:4] != b"\x7fELF":
        print("ERROR: helper is not a valid ELF file", file=sys.stderr)
        return 2
    if elf[4] != 2 or elf[5] != 1:
        print("ERROR: helper must be a little-endian ELF64 image", file=sys.stderr)
        return 2

    print("PS4 9.00 NET_COMMON_net_flag self-restoring probe")
    print(f"Debugger: {args.ip}:{args.port}")
    print(f"Candidate registry key: 0x{NET_FLAG_KEY:08X}")
    print(f"Temporary 1 -> 0 duration: {args.duration_ms} ms")
    print()
    print("This key is documented as NET_COMMON_net_flag, but has not yet been")
    print("proven to be the exact Settings > Network master Internet switch.")
    print("The helper only tests 1 -> 0 -> 1; it will not turn 0 into 1.")
    print("The PS4 performs the temporary write and all restoration attempts.")
    print()
    if input('Type TEST to run the temporary change and restore: ').strip() != "TEST":
        print("Cancelled; no PS4 changes were made.")
        return 0

    sock = None
    report_address = None
    pid = None
    try:
        sock = connect(args.ip, args.port)
        pid = find_shellui(sock)
        print(f"Found SceShellUI PID {pid}")

        rpcstub = install_rpc(sock, pid)
        entry = load_helper(sock, pid, elf)
        report_address = allocate(sock, pid, 0x1000)

        print("Helper loaded into SceShellUI.")
        print("The PS4-side routine now owns the write and restoration.")
        try:
            rpc_return = call_helper(
                sock, pid, rpcstub, entry, args.duration_ms, report_address
            )
            print(f"RPC returned: {rpc_return}")
        except (OSError, TimeoutError, ConnectionError, DebuggerError) as exc:
            # Never call it a second time: the first call may still be running.
            print(f"Debugger reply was interrupted ({exc}).")
            print("Waiting for the PS4-side routine to finish its restoration.")

        try:
            sock.close()
        except Exception:
            pass
        sock = reconnect_until_ready(args.ip, args.port)

        deadline = time.monotonic() + 30.0
        report = None
        while time.monotonic() < deadline:
            try:
                report = read_report(sock, pid, report_address)
                if report[0] == REPORT_MAGIC and report[17] == REPORT_DONE:
                    break
            except (OSError, DebuggerError, struct.error):
                try:
                    sock.close()
                except Exception:
                    pass
                sock = reconnect_until_ready(args.ip, args.port, seconds=10.0)
            time.sleep(0.5)

        if (
            report is None
            or report[0] != REPORT_MAGIC
            or report[17] != REPORT_DONE
        ):
            raise TimeoutError("PS4-side helper did not publish a completed report")

        (
            _magic,
            get_sys,
            get_api,
            original,
            target,
            set_sys,
            set_api,
            readback_sys,
            readback_api,
            observed,
            sleep_sys,
            restore_attempts,
            restore_set_sys,
            restore_set_api,
            final_read_sys,
            final_read_api,
            final_value,
            _done,
        ) = report

        print()
        print("Probe report")
        print(f"  Initial read: syscall={get_sys}, RegMgr={get_api}")
        if get_sys == 0 and get_api == 0:
            print(f"  Original value: {original}")
        else:
            print("  Original value: unavailable (the helper did not write)")
        if original == 0 and target == -1:
            print("  Result: SKIPPED safely; candidate was already 0.")
            print("  The helper did not enable the network or write the key.")
            return 0
        if original not in (0, 1) or target == -1:
            print("  Result: ABORTED; the candidate value was not a simple 0/1.")
            return 3

        print(f"  Temporary target: {target}")
        print(f"  Write result: syscall={set_sys}, RegMgr={set_api}")
        print(
            f"  Readback: syscall={readback_sys}, RegMgr={readback_api}, "
            f"value={observed}"
        )
        print(f"  Restore attempts: {restore_attempts}")
        print(
            f"  Final read: syscall={final_read_sys}, RegMgr={final_read_api}, "
            f"value={final_value}"
        )

        restored = (
            final_read_sys == 0
            and final_read_api == 0
            and final_value == original
        )
        changed = (
            readback_sys == 0
            and readback_api == 0
            and observed == target
        )

        if restored:
            print("\nRESTORE VERIFIED: the original registry value is back.")
            if changed:
                print("TEMPORARY FLAG CHANGE VERIFIED: the opposite value was read back.")
            else:
                print("TEMPORARY FLAG CHANGE NOT VERIFIED: the candidate value did not change.")
            print(
                "Registry verification alone does not prove that the PS4 UI "
                "checkbox or live network service changed."
            )
            return 0 if changed else 4

        print(
            "\nWARNING: the original registry value was not verified after "
            "restoration. Check Settings > Network > Connect to the Internet "
            "directly before relying on the console's connection."
        )
        return 5

    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        print(
            "No second toggle was attempted. If the test had already reached "
            "the PS4-side helper, it performs its own restoration attempts.",
            file=sys.stderr,
        )
        return 1
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


if __name__ == "__main__":
    raise SystemExit(main())
