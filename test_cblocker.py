#!/usr/bin/env python3
"""
Integration test for cblocker daemon and DNS blocking logic.
Runs on unprivileged port 5354 and temporary socket.
"""

import os
import sys
import time
import socket
import struct
import subprocess
from pathlib import Path

# Add project root to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent))

from daemon import parse_qname, build_nxdomain, is_domain_allowed, DEFAULT_ALLOWLIST


def send_test_dns_query(domain: str, host: str = "127.0.0.1", port: int = 5354) -> bytes:
    # Build query
    qid = b"\xaa\xbb"
    flags = b"\x01\x00"  # recursion desired
    qdcount = b"\x00\x01"
    rest = b"\x00\x00\x00\x00\x00\x00"
    header = qid + flags + qdcount + rest

    qname = b""
    for part in domain.split("."):
        qname += bytes([len(part)]) + part.encode("utf-8")
    qname += b"\x00"
    qtype = b"\x00\x01"  # A record
    qclass = b"\x00\x01"  # IN class

    packet = header + qname + qtype + qclass

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(2.0)
    sock.sendto(packet, (host, port))
    resp, _ = sock.recvfrom(4096)
    sock.close()
    return resp


def test_domain_matching():
    print("Testing domain matching...")
    assert is_domain_allowed("chatgpt.com", DEFAULT_ALLOWLIST)
    assert is_domain_allowed("cdn.oaistatic.com", DEFAULT_ALLOWLIST)
    assert is_domain_allowed("leetcode.com", DEFAULT_ALLOWLIST)
    assert is_domain_allowed("assets.leetcode.com", DEFAULT_ALLOWLIST)
    assert is_domain_allowed("erp.iitkgp.ac.in", DEFAULT_ALLOWLIST)
    assert is_domain_allowed("subdomain.erp.iitkgp.ac.in", DEFAULT_ALLOWLIST)

    # Blocked domains
    assert not is_domain_allowed("youtube.com", DEFAULT_ALLOWLIST)
    assert not is_domain_allowed("instagram.com", DEFAULT_ALLOWLIST)
    assert not is_domain_allowed("reddit.com", DEFAULT_ALLOWLIST)
    assert not is_domain_allowed("fakechatgpt.com", DEFAULT_ALLOWLIST)
    print("✓ Domain matching logic passed!")


def test_dns_parser_and_nxdomain():
    print("Testing DNS parser and NXDOMAIN builder...")
    raw_query = (
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x07youtube\x03com\x00\x00\x01\x00\x01"
    )
    domain, offset = parse_qname(raw_query)
    assert domain == "youtube.com"

    nx_resp = build_nxdomain(raw_query, offset)
    resp_flags = struct.unpack("!H", nx_resp[2:4])[0]
    rcode = resp_flags & 0x000F
    assert rcode == 3  # NXDOMAIN
    print("✓ DNS parser and NXDOMAIN builder passed!")


def main():
    print("================ CBLOCKER UNIT TESTS ================")
    test_domain_matching()
    test_dns_parser_and_nxdomain()
    print("All unit tests passed successfully!")


if __name__ == "__main__":
    main()
