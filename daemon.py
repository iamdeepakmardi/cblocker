#!/usr/bin/env python3
"""
cblocker - Native Website Blocker Daemon for Linux (Omarchy / Arch)
Listens on 127.0.0.1:53 for DNS queries and blocks all domains except allowlisted ones.
Controls systemd-resolved and browser enterprise policies (Zen Browser & Firefox).
Controlled via UNIX domain socket at /run/cblocker/cblocker.sock.
"""

import sys
import os
import time
import json
import socket
import select
import struct
import signal
import logging
import subprocess
from pathlib import Path
from typing import List, Tuple, Optional

# Logging setup
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
logger = logging.getLogger("cblocker")

STATE_DIR = Path("/var/lib/cblocker")
CONFIG_FILE = STATE_DIR / "state.json"
BACKUP_RESOLV = STATE_DIR / "resolv.conf.backup"
ZEN_POLICY_BACKUP = STATE_DIR / "zen_policy_backup.json"
RUN_DIR = Path("/run/cblocker")
SOCKET_PATH = RUN_DIR / "cblocker.sock"
SYSTEM_RESOLV = Path("/etc/resolv.conf")
DEFAULT_STUB_RESOLV = "../run/systemd/resolve/stub-resolv.conf"

BROWSER_POLICY_PATHS = [
    Path("/opt/zen-browser-bin/distribution/policies.json"),
    Path("/etc/zen/policies/policies.json"),
    Path("/etc/firefox/policies/policies.json"),
]

DEFAULT_ALLOWLIST = [
    "chatgpt.com",
    "oaistatic.com",       # ChatGPT UI assets & stylesheets
    "oaiusercontent.com",   # ChatGPT images and user content
    "openai.com",           # ChatGPT authentication and API endpoints
    "leetcode.com",
    "assets.leetcode.com",  # LeetCode assets
    "erp.iitkgp.ac.in",
    "iitkgp.ac.in",
]

FALLBACK_UPSTREAMS = [
    ("1.1.1.1", 53),
    ("8.8.8.8", 53),
    ("9.9.9.9", 53),
]


class BlockerState:
    def __init__(self):
        self.active: bool = False
        self.start_time: float = 0.0
        self.duration_seconds: float = 20 * 86400.0  # default 20 days
        self.allowlist: List[str] = list(DEFAULT_ALLOWLIST)
        self.load()

    def remaining_seconds(self) -> float:
        if not self.active:
            return 0.0
        rem = (self.start_time + self.duration_seconds) - time.time()
        return max(0.0, rem)

    def is_expired(self) -> bool:
        return self.active and self.remaining_seconds() <= 0

    def to_dict(self) -> dict:
        return {
            "active": self.active,
            "start_time": self.start_time,
            "duration_seconds": self.duration_seconds,
            "remaining_seconds": self.remaining_seconds(),
            "end_time": self.start_time + self.duration_seconds if self.active else 0,
            "allowlist": self.allowlist,
        }

    def save(self):
        try:
            STATE_DIR.mkdir(parents=True, exist_ok=True)
            temp_file = CONFIG_FILE.with_suffix(".tmp")
            with open(temp_file, "w") as f:
                json.dump(self.to_dict(), f, indent=2)
            temp_file.replace(CONFIG_FILE)
            logger.info("Saved state: active=%s, allowlist_count=%d", self.active, len(self.allowlist))
        except Exception as e:
            logger.error("Failed to save state: %s", e)

    def load(self):
        if not CONFIG_FILE.exists():
            return
        try:
            with open(CONFIG_FILE, "r") as f:
                data = json.load(f)
            self.active = bool(data.get("active", False))
            self.start_time = float(data.get("start_time", 0.0))
            self.duration_seconds = float(data.get("duration_seconds", 20 * 86400.0))
            saved_allowlist = data.get("allowlist", [])
            if saved_allowlist:
                self.allowlist = saved_allowlist
            logger.info("Loaded state: active=%s, remaining=%.0fs", self.active, self.remaining_seconds())
        except Exception as e:
            logger.error("Failed to load state: %s", e)


def discover_system_upstreams() -> List[Tuple[str, int]]:
    """Discover actual network DNS servers, strictly avoiding loopback (127.x.x.x)."""
    upstreams = list(FALLBACK_UPSTREAMS)
    try:
        out = subprocess.check_output(["resolvectl", "--json=short", "status"], text=True, stderr=subprocess.DEVNULL)
        data = json.loads(out)
        discovered = []
        for item in data:
            for s in item.get("servers", []):
                ip = s.get("addressString")
                if ip and not ip.startswith("127.") and not ip.startswith("::1"):
                    discovered.append((ip, 53))
        if discovered:
            # Put discovered local gateway / ISP DNS at the front
            upstreams = discovered + upstreams
    except Exception as e:
        logger.debug("Failed to discover system upstreams via resolvectl: %s", e)
    return upstreams


def parse_qname(data: bytes, offset: int = 12) -> Tuple[str, int]:
    """Parse DNS question name starting at byte offset."""
    labels = []
    data_len = len(data)
    while offset < data_len:
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:
            offset += 2
            break
        offset += 1
        if offset + length > data_len:
            break
        labels.append(data[offset:offset+length].decode("utf-8", errors="ignore"))
        offset += length
    return ".".join(labels).lower(), offset


def build_nxdomain(query: bytes, qname_end: int) -> bytes:
    """Build a standard NXDOMAIN response for a blocked query."""
    if len(query) < 12:
        return b""
    qid = query[:2]
    qflags = struct.unpack("!H", query[2:4])[0]
    rd = qflags & 0x0100
    resp_flags = struct.pack("!H", 0x8183 if rd else 0x8083)
    header = qid + resp_flags + struct.pack("!HHHH", 1, 0, 0, 0)
    question = query[12:qname_end + 4]
    return header + question


def is_domain_allowed(domain: str, allowlist: List[str]) -> bool:
    """Check if domain matches allowlist directly or as a subdomain."""
    domain = domain.lower().strip(".")
    if not domain or domain == "localhost" or domain.endswith(".local") or domain.endswith(".localhost"):
        return True
    for allowed in allowlist:
        allowed = allowed.lower().strip(".")
        if domain == allowed or domain.endswith("." + allowed):
            return True
    return False


class DNSProxy:
    def __init__(self, state: BlockerState, host: str = "127.0.0.1", port: int = 53):
        self.state = state
        self.host = host
        self.port = port
        self.udp_sock: Optional[socket.socket] = None
        self.tcp_sock: Optional[socket.socket] = None
        self.upstreams = discover_system_upstreams()

    def start(self):
        # Refresh upstreams
        self.upstreams = discover_system_upstreams()
        logger.info("DNS Proxy using upstreams: %s", self.upstreams[:3])

        # Bind UDP
        self.udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.udp_sock.bind((self.host, self.port))
        self.udp_sock.setblocking(False)

        # Bind TCP
        self.tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.tcp_sock.bind((self.host, self.port))
        self.tcp_sock.listen(20)
        self.tcp_sock.setblocking(False)

        logger.info("DNS Proxy listening on %s:%d (UDP & TCP)", self.host, self.port)

    def forward_upstream_udp(self, query: bytes) -> bytes:
        for upstream_ip, upstream_port in self.upstreams:
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.settimeout(1.5)
                    s.sendto(query, (upstream_ip, upstream_port))
                    resp, _ = s.recvfrom(4096)
                    return resp
            except Exception:
                continue
        return b""

    def handle_udp(self):
        try:
            data, addr = self.udp_sock.recvfrom(4096)
        except (BlockingIOError, socket.error):
            return

        if len(data) < 12:
            return

        domain, qname_end = parse_qname(data, 12)

        if self.state.active:
            if not is_domain_allowed(domain, self.state.allowlist):
                nx_resp = build_nxdomain(data, qname_end)
                if nx_resp:
                    try:
                        self.udp_sock.sendto(nx_resp, addr)
                    except Exception:
                        pass
                return

        resp = self.forward_upstream_udp(data)
        if resp:
            try:
                self.udp_sock.sendto(resp, addr)
            except Exception:
                pass

    def handle_tcp(self):
        try:
            client, _ = self.tcp_sock.accept()
        except (BlockingIOError, socket.error):
            return

        try:
            client.settimeout(2.0)
            length_bytes = client.recv(2)
            if len(length_bytes) < 2:
                client.close()
                return
            msg_len = struct.unpack("!H", length_bytes)[0]
            data = b""
            while len(data) < msg_len:
                chunk = client.recv(msg_len - len(data))
                if not chunk:
                    break
                data += chunk

            if len(data) < 12:
                client.close()
                return

            domain, qname_end = parse_qname(data, 12)
            if self.state.active and not is_domain_allowed(domain, self.state.allowlist):
                nx_resp = build_nxdomain(data, qname_end)
                if nx_resp:
                    client.sendall(struct.pack("!H", len(nx_resp)) + nx_resp)
                client.close()
                return

            for upstream_ip, upstream_port in self.upstreams:
                try:
                    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as up_sock:
                        up_sock.settimeout(2.0)
                        up_sock.connect((upstream_ip, upstream_port))
                        up_sock.sendall(length_bytes + data)
                        up_len_bytes = up_sock.recv(2)
                        if len(up_len_bytes) == 2:
                            up_len = struct.unpack("!H", up_len_bytes)[0]
                            up_data = b""
                            while len(up_data) < up_len:
                                chunk = up_sock.recv(up_len - len(up_data))
                                if not chunk:
                                    break
                                up_data += chunk
                            client.sendall(up_len_bytes + up_data)
                            break
                except Exception:
                    continue
        except Exception as e:
            logger.debug("TCP client error: %s", e)
        finally:
            try:
                client.close()
            except Exception:
                pass

    def close(self):
        if self.udp_sock:
            self.udp_sock.close()
        if self.tcp_sock:
            self.tcp_sock.close()


class NetworkManager:
    """Manages systemd-resolved, resolv.conf, and browser policies (Zen/Firefox)."""

    @staticmethod
    def get_active_interfaces() -> List[str]:
        try:
            out = subprocess.check_output(["resolvectl", "--json=short", "status"], text=True, stderr=subprocess.DEVNULL)
            data = json.loads(out)
            ifaces = []
            for item in data:
                if "ifname" in item and (item.get("servers") or item.get("defaultRoute")):
                    ifaces.append(item["ifname"])
            if ifaces:
                return ifaces
        except Exception as e:
            logger.debug("resolvectl json discovery error: %s", e)
        return ["wlp46s0", "enp47s0"]

    @staticmethod
    def configure_systemd_resolved(enable: bool):
        ifaces = NetworkManager.get_active_interfaces()
        for iface in ifaces:
            if enable:
                logger.info("Directing systemd-resolved on link %s -> 127.0.0.1", iface)
                subprocess.run(["resolvectl", "dns", iface, "127.0.0.1"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                subprocess.run(["resolvectl", "domain", iface, "~."], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                subprocess.run(["resolvectl", "default-route", iface, "yes"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            else:
                logger.info("Reverting systemd-resolved on link %s", iface)
                subprocess.run(["resolvectl", "revert", iface], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        subprocess.run(["resolvectl", "flush-caches"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    @staticmethod
    def configure_browser_policies(enable: bool, allowlist: List[str]):
        """Configures Zen Browser and Firefox to disable DoH and enforce WebsiteFilter."""
        STATE_DIR.mkdir(parents=True, exist_ok=True)

        # Backup existing policy if available and not yet backed up
        for p in BROWSER_POLICY_PATHS:
            if p.exists() and not ZEN_POLICY_BACKUP.exists():
                try:
                    with open(p, "r") as src, open(ZEN_POLICY_BACKUP, "w") as dst:
                        dst.write(src.read())
                    logger.info("Backed up browser policy from %s", p)
                    break
                except Exception as e:
                    logger.error("Failed to backup browser policy %s: %s", p, e)

        if enable:
            exceptions = []
            for d in allowlist:
                d = d.strip(".")
                exceptions.append(f"*://*.{d}/*")
                exceptions.append(f"*://{d}/*")

            # Allow localhost / internal browser navigation
            exceptions.extend([
                "*://localhost/*",
                "*://127.0.0.1/*",
                "*://[::1]/*",
                "about:*",
                "chrome:*",
                "view-source:*"
            ])

            policy_doc = {
                "policies": {
                    "DisableAppUpdate": True,
                    "DefaultSerialGuardSetting": 3,
                    "DNSOverHTTPS": {
                        "Enabled": False,
                        "Locked": True
                    },
                    "WebsiteFilter": {
                        "Block": ["<all_urls>"],
                        "Exceptions": exceptions
                    }
                }
            }

            for p in BROWSER_POLICY_PATHS:
                try:
                    p.parent.mkdir(parents=True, exist_ok=True)
                    with open(p, "w") as f:
                        json.dump(policy_doc, f, indent=2)
                    logger.info("Configured browser policy at %s", p)
                except Exception as e:
                    logger.debug("Could not write browser policy at %s: %s", p, e)
        else:
            # Restore original policy
            if ZEN_POLICY_BACKUP.exists():
                try:
                    with open(ZEN_POLICY_BACKUP, "r") as f:
                        orig = f.read()
                    for p in BROWSER_POLICY_PATHS:
                        if p.exists() or p.parent.exists():
                            with open(p, "w") as f:
                                f.write(orig)
                            logger.info("Restored browser policy at %s", p)
                    ZEN_POLICY_BACKUP.unlink(missing_ok=True)
                except Exception as e:
                    logger.error("Failed to restore browser policy: %s", e)
            else:
                # Remove WebsiteFilter and unlock DoH
                default_policy = {
                    "policies": {
                        "DisableAppUpdate": True,
                        "DefaultSerialGuardSetting": 3
                    }
                }
                for p in BROWSER_POLICY_PATHS:
                    if p.exists():
                        try:
                            with open(p, "w") as f:
                                json.dump(default_policy, f, indent=2)
                            logger.info("Reset default browser policy at %s", p)
                        except Exception:
                            pass

    @staticmethod
    def backup_resolv():
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        if BACKUP_RESOLV.exists():
            return

        if SYSTEM_RESOLV.is_symlink():
            target = os.readlink(SYSTEM_RESOLV)
            with open(BACKUP_RESOLV, "w") as f:
                f.write(f"symlink:{target}")
            logger.info("Backed up resolv.conf symlink pointing to %s", target)
        elif SYSTEM_RESOLV.exists():
            with open(SYSTEM_RESOLV, "r") as src, open(BACKUP_RESOLV, "w") as dst:
                dst.write("content:" + src.read())
            logger.info("Backed up resolv.conf content")
        else:
            with open(BACKUP_RESOLV, "w") as f:
                f.write(f"symlink:{DEFAULT_STUB_RESOLV}")

    @staticmethod
    def activate_dns_interception(allowlist: List[str]):
        NetworkManager.backup_resolv()

        # 1. Update /etc/resolv.conf
        tmp_resolv = STATE_DIR / "resolv.conf.cblocker"
        with open(tmp_resolv, "w") as f:
            f.write("# Managed by cblocker native blocker\n")
            f.write("nameserver 127.0.0.1\n")
            f.write("options edns0 trust-ad\n")

        if SYSTEM_RESOLV.is_symlink() or SYSTEM_RESOLV.exists():
            SYSTEM_RESOLV.unlink()
        os.symlink(tmp_resolv, SYSTEM_RESOLV)
        logger.info("DNS redirection activated: /etc/resolv.conf -> 127.0.0.1")

        # 2. Update systemd-resolved
        NetworkManager.configure_systemd_resolved(True)

        # 3. Configure Zen Browser / Firefox policies
        NetworkManager.configure_browser_policies(True, allowlist)

    @staticmethod
    def restore_dns():
        # 1. Restore systemd-resolved
        NetworkManager.configure_systemd_resolved(False)

        # 2. Restore Zen Browser / Firefox policies
        NetworkManager.configure_browser_policies(False, [])

        # 3. Restore /etc/resolv.conf
        if not BACKUP_RESOLV.exists():
            if SYSTEM_RESOLV.is_symlink() or SYSTEM_RESOLV.exists():
                try:
                    SYSTEM_RESOLV.unlink()
                except Exception:
                    pass
            try:
                os.symlink(DEFAULT_STUB_RESOLV, SYSTEM_RESOLV)
                logger.info("Restored /etc/resolv.conf to default stub: %s", DEFAULT_STUB_RESOLV)
            except Exception as e:
                logger.error("Failed to restore default resolv.conf: %s", e)
            return

        try:
            with open(BACKUP_RESOLV, "r") as f:
                data = f.read().strip()

            if SYSTEM_RESOLV.is_symlink() or SYSTEM_RESOLV.exists():
                SYSTEM_RESOLV.unlink()

            if data.startswith("symlink:"):
                target = data.split(":", 1)[1]
                os.symlink(target, SYSTEM_RESOLV)
                logger.info("Restored /etc/resolv.conf symlink to %s", target)
            elif data.startswith("content:"):
                content = data.split(":", 1)[1]
                with open(SYSTEM_RESOLV, "w") as f:
                    f.write(content)
                logger.info("Restored /etc/resolv.conf original content")

            BACKUP_RESOLV.unlink(missing_ok=True)
        except Exception as e:
            logger.error("Error restoring resolv.conf: %s", e)


class UnixSocketServer:
    def __init__(self, state: BlockerState, on_change_callback):
        self.state = state
        self.on_change = on_change_callback
        self.sock: Optional[socket.socket] = None

    def start(self):
        RUN_DIR.mkdir(parents=True, exist_ok=True)
        if SOCKET_PATH.exists():
            SOCKET_PATH.unlink()

        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.bind(str(SOCKET_PATH))
        os.chmod(str(SOCKET_PATH), 0o666)
        self.sock.listen(10)
        self.sock.setblocking(False)
        logger.info("Control socket listening at %s", SOCKET_PATH)

    def handle_client(self):
        try:
            client, _ = self.sock.accept()
        except (BlockingIOError, socket.error):
            return

        try:
            client.settimeout(2.0)
            data = client.recv(4096)
            if not data:
                client.close()
                return

            req = json.loads(data.decode("utf-8"))
            action = req.get("action", "status")
            resp = self.dispatch(action, req)
            client.sendall(json.dumps(resp).encode("utf-8"))
        except Exception as e:
            try:
                client.sendall(json.dumps({"status": "error", "message": str(e)}).encode("utf-8"))
            except Exception:
                pass
        finally:
            try:
                client.close()
            except Exception:
                pass

    def dispatch(self, action: str, req: dict) -> dict:
        if action == "status":
            return {"status": "ok", "data": self.state.to_dict()}

        elif action == "start":
            days = float(req.get("days", 20))
            if days <= 0:
                return {"status": "error", "message": "Days must be greater than 0"}
            self.state.active = True
            self.state.start_time = time.time()
            self.state.duration_seconds = days * 86400.0
            self.state.save()
            NetworkManager.activate_dns_interception(self.state.allowlist)
            return {"status": "ok", "message": f"Session started for {days:.1f} days", "data": self.state.to_dict()}

        elif action == "stop":
            self.state.active = False
            self.state.save()
            NetworkManager.restore_dns()
            return {"status": "ok", "message": "Session stopped", "data": self.state.to_dict()}

        elif action == "add":
            domain = req.get("domain", "").strip().lower()
            if not domain:
                return {"status": "error", "message": "Domain cannot be empty"}
            domain = domain.replace("https://", "").replace("http://", "").split("/")[0].strip(".")
            if domain not in self.state.allowlist:
                self.state.allowlist.append(domain)
                self.state.save()
                if self.state.active:
                    NetworkManager.configure_browser_policies(True, self.state.allowlist)
                return {"status": "ok", "message": f"Added {domain}", "data": self.state.to_dict()}
            return {"status": "ok", "message": f"{domain} already in allowlist", "data": self.state.to_dict()}

        elif action == "remove":
            domain = req.get("domain", "").strip().lower()
            if domain in self.state.allowlist:
                self.state.allowlist.remove(domain)
                self.state.save()
                if self.state.active:
                    NetworkManager.configure_browser_policies(True, self.state.allowlist)
                return {"status": "ok", "message": f"Removed {domain}", "data": self.state.to_dict()}
            return {"status": "error", "message": f"{domain} not found in allowlist"}

        elif action == "restore":
            self.state.active = False
            self.state.save()
            NetworkManager.restore_dns()
            return {"status": "ok", "message": "Emergency DNS recovery completed", "data": self.state.to_dict()}

        return {"status": "error", "message": f"Unknown action: {action}"}

    def close(self):
        if self.sock:
            self.sock.close()
        if SOCKET_PATH.exists():
            SOCKET_PATH.unlink()


class CBlockerDaemon:
    def __init__(self, bind_host: str = "127.0.0.1", dns_port: int = 53):
        self.state = BlockerState()
        self.dns_proxy = DNSProxy(self.state, host=bind_host, port=dns_port)
        self.ipc = UnixSocketServer(self.state, self.on_state_changed)
        self.running = True

    def on_state_changed(self):
        pass

    def run(self):
        try:
            signal.signal(signal.SIGTERM, self._shutdown)
            signal.signal(signal.SIGINT, self._shutdown)
        except ValueError:
            pass

        logger.info("Starting CBlocker Daemon...")
        self.dns_proxy.start()
        self.ipc.start()

        if self.state.active:
            if self.state.is_expired():
                logger.info("Previous session expired while daemon was down. Disabling...")
                self.state.active = False
                self.state.save()
                NetworkManager.restore_dns()
            else:
                logger.info("Resuming active session (%.1f hours remaining)", self.state.remaining_seconds() / 3600.0)
                NetworkManager.activate_dns_interception(self.state.allowlist)
        else:
            NetworkManager.restore_dns()

        last_check = time.time()

        while self.running:
            read_fds = [
                self.dns_proxy.udp_sock,
                self.dns_proxy.tcp_sock,
                self.ipc.sock,
            ]
            try:
                readable, _, _ = select.select(read_fds, [], [], 1.0)
            except (select.error, ValueError):
                continue

            for s in readable:
                if s is self.dns_proxy.udp_sock:
                    self.dns_proxy.handle_udp()
                elif s is self.dns_proxy.tcp_sock:
                    self.dns_proxy.handle_tcp()
                elif s is self.ipc.sock:
                    self.ipc.handle_client()

            now = time.time()
            if now - last_check >= 5.0:
                last_check = now
                if self.state.active and self.state.is_expired():
                    logger.info("Session duration reached! Ending blocking session.")
                    self.state.active = False
                    self.state.save()
                    NetworkManager.restore_dns()

        self._cleanup()

    def _shutdown(self, signum, frame):
        logger.info("Signal %d received, shutting down gracefully...", signum)
        self.running = False

    def _cleanup(self):
        logger.info("Stopping servers...")
        self.dns_proxy.close()
        self.ipc.close()


def main():
    port = 53
    if "--port" in sys.argv:
        idx = sys.argv.index("--port")
        if idx + 1 < len(sys.argv):
            port = int(sys.argv[idx + 1])

    daemon = CBlockerDaemon(dns_port=port)
    daemon.run()


if __name__ == "__main__":
    main()
