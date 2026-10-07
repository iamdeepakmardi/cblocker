#!/usr/bin/env python3
"""
E2E integration test: runs daemon in background on port 5354 and test socket.
"""

import sys
import os
import time
import socket
import struct
import subprocess
from pathlib import Path

# Override paths before importing
import shutil
test_dir = Path("/tmp/cblocker_test")
shutil.rmtree(test_dir, ignore_errors=True)
test_dir.mkdir(parents=True, exist_ok=True)

import daemon
daemon.STATE_DIR = test_dir
daemon.CONFIG_FILE = test_dir / "state.json"
daemon.BACKUP_RESOLV = test_dir / "resolv.conf.backup"
daemon.RUN_DIR = test_dir
daemon.SOCKET_PATH = test_dir / "cblocker.sock"

# Monkey-patch NetworkManager in test so it doesn't touch real /etc/resolv.conf
class MockNetworkManager:
    resolv_modified = False
    @staticmethod
    def backup_resolv():
        pass
    @staticmethod
    def activate_dns_interception(allowlist=None):
        MockNetworkManager.resolv_modified = True
    @staticmethod
    def restore_dns():
        MockNetworkManager.resolv_modified = False
    @staticmethod
    def configure_browser_policies(enable, allowlist):
        pass

daemon.NetworkManager = MockNetworkManager

import threading
from client import CBlockerClient


def send_dns_query(domain: str, port: int = 5354) -> bytes:
    qid = b"\x12\x34"
    flags = b"\x01\x00"  # standard recursive query
    qdcount = b"\x00\x01"
    rest = b"\x00\x00\x00\x00\x00\x00"
    header = qid + flags + qdcount + rest

    qname = b""
    for part in domain.split("."):
        qname += bytes([len(part)]) + part.encode("utf-8")
    qname += b"\x00"
    qtype = b"\x00\x01"  # A record
    qclass = b"\x00\x01"  # IN

    packet = header + qname + qtype + qclass

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3.0)
    s.sendto(packet, ("127.0.0.1", port))
    resp, _ = s.recvfrom(4096)
    s.close()
    return resp


def run_e2e():
    print("--> Starting E2E test daemon on port 5354...")
    d = daemon.CBlockerDaemon(dns_port=5354)
    t = threading.Thread(target=d.run, daemon=True)
    t.start()

    time.sleep(0.5)

    client = CBlockerClient(socket_path=daemon.SOCKET_PATH)
    assert client.is_daemon_running(), "Daemon failed to start!"
    print("✓ Daemon started and responding on UNIX socket.")

    # 1. Check initial status
    status = client.get_status()
    assert status["status"] == "ok"
    assert status["data"]["active"] is False
    print("✓ Initial status check passed (inactive).")

    # 2. Start session (e.g. 20 days)
    res = client.start_session(20.0)
    assert res["status"] == "ok"
    assert res["data"]["active"] is True
    assert MockNetworkManager.resolv_modified is True
    print("✓ Session started for 20 days.")

    # 3. Test DNS query for allowed website (e.g. leetcode.com)
    print("--> Testing DNS query for allowed domain: leetcode.com...")
    resp = send_dns_query("leetcode.com", 5354)
    flags = struct.unpack("!H", resp[2:4])[0]
    rcode = flags & 0x000F
    ancount = struct.unpack("!H", resp[6:8])[0]
    print(f"    leetcode.com response: rcode={rcode}, ancount={ancount}")
    assert rcode == 0, f"Expected NOERROR (0), got {rcode}"
    assert ancount > 0, "Expected at least 1 answer record"
    print("✓ Allowed domain resolved successfully!")

    # 4. Test DNS query for blocked website (e.g. youtube.com)
    print("--> Testing DNS query for blocked domain: youtube.com...")
    resp = send_dns_query("youtube.com", 5354)
    flags = struct.unpack("!H", resp[2:4])[0]
    rcode = flags & 0x000F
    print(f"    youtube.com response: rcode={rcode}")
    assert rcode == 3, f"Expected NXDOMAIN (3), got {rcode}"
    print("✓ Blocked domain correctly rejected with NXDOMAIN!")

    # 5. Add a domain (e.g. github.com)
    print("--> Adding github.com to allowlist...")
    res = client.add_domain("github.com")
    assert res["status"] == "ok"
    assert "github.com" in res["data"]["allowlist"]

    # Now github.com should resolve
    resp = send_dns_query("github.com", 5354)
    flags = struct.unpack("!H", resp[2:4])[0]
    rcode = flags & 0x000F
    assert rcode == 0, f"Expected github.com to resolve, got {rcode}"
    print("✓ Newly added domain github.com now resolves!")

    # 6. Remove github.com
    print("--> Removing github.com from allowlist...")
    res = client.remove_domain("github.com")
    assert res["status"] == "ok"
    assert "github.com" not in res["data"]["allowlist"]

    # Now github.com should be blocked again
    resp = send_dns_query("github.com", 5354)
    flags = struct.unpack("!H", resp[2:4])[0]
    rcode = flags & 0x000F
    assert rcode == 3, f"Expected github.com to be blocked (3), got {rcode}"
    print("✓ Removed domain correctly blocked again!")

    # 7. Stop session
    print("--> Stopping session...")
    res = client.stop_session()
    assert res["status"] == "ok"
    assert res["data"]["active"] is False
    assert MockNetworkManager.resolv_modified is False
    print("✓ Session stopped and DNS restored.")

    # 8. Test emergency restore
    res = client.restore_dns()
    assert res["status"] == "ok"
    print("✓ Emergency restore command succeeded.")

    d.running = False
    print("\n=======================================================")
    print("  ALL END-TO-END INTEGRATION TESTS PASSED SUCCESSFULLY! ")
    print("=======================================================\n")


if __name__ == "__main__":
    run_e2e()
