#!/usr/bin/env python3
"""
cblocker - IPC Client for communicating with the cblocker background daemon.
"""

import socket
import json
from pathlib import Path
from typing import Dict, Any, Optional

DEFAULT_SOCKET_PATH = Path("/run/cblocker/cblocker.sock")
FALLBACK_SOCKET_PATH = Path("/tmp/cblocker.sock")


def get_socket_path() -> Path:
    if DEFAULT_SOCKET_PATH.exists():
        return DEFAULT_SOCKET_PATH
    if FALLBACK_SOCKET_PATH.exists():
        return FALLBACK_SOCKET_PATH
    return DEFAULT_SOCKET_PATH


class CBlockerClient:
    def __init__(self, socket_path: Optional[Path] = None):
        self.socket_path = socket_path or get_socket_path()

    def is_daemon_running(self) -> bool:
        if not self.socket_path.exists():
            return False
        try:
            res = self.send_command("status")
            return res.get("status") == "ok"
        except Exception:
            return False

    def send_command(self, action: str, **kwargs) -> Dict[str, Any]:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(3.0)
        try:
            sock.connect(str(self.socket_path))
            payload = {"action": action, **kwargs}
            sock.sendall(json.dumps(payload).encode("utf-8"))
            data = sock.recv(8192)
            if not data:
                return {"status": "error", "message": "Empty response from daemon"}
            return json.loads(data.decode("utf-8"))
        except FileNotFoundError:
            return {"status": "error", "message": "Daemon is not running (socket not found)."}
        except ConnectionRefusedError:
            return {"status": "error", "message": "Connection refused. Is cblocker.service running?"}
        except Exception as e:
            return {"status": "error", "message": str(e)}
        finally:
            try:
                sock.close()
            except Exception:
                pass

    def get_status(self) -> Dict[str, Any]:
        return self.send_command("status")

    def start_session(self, days: float = 20.0) -> Dict[str, Any]:
        return self.send_command("start", days=days)

    def stop_session(self) -> Dict[str, Any]:
        return self.send_command("stop")

    def add_domain(self, domain: str) -> Dict[str, Any]:
        return self.send_command("add", domain=domain)

    def remove_domain(self, domain: str) -> Dict[str, Any]:
        return self.send_command("remove", domain=domain)

    def restore_dns(self) -> Dict[str, Any]:
        return self.send_command("restore")
