import socket
import time
from typing import Tuple
from app.honeypots.base import BaseHoneypot
from app.config import settings

class TelnetHoneypot(BaseHoneypot):
    def __init__(self, port: int = settings.HONEYPOT_TELNET_PORT):
        super().__init__(name="Telnet Honeypot", service_type="telnet", port=port)

    def handle_client(self, client_sock: socket.socket, client_addr: Tuple[str, int]):
        source_ip, source_port = client_addr
        client_sock.settimeout(25.0)

        # Telnet IAC (Interpret As Command) negotiations: DO ECHO, WILL SUPPRESS GO AHEAD
        client_sock.sendall(bytes([255, 251, 1, 255, 251, 3]))

        # Send router banner
        banner = b"\r\nDecoy Router Gateway OS v2.10 (Linux 4.14.116-mips)\r\n\r\nlogin: "
        client_sock.sendall(banner)

        username = ""
        try:
            username = client_sock.recv(128).decode("utf-8", errors="ignore").strip()
        except Exception:
            return

        if not username:
            username = "admin"

        client_sock.sendall(b"Password: ")
        password = ""
        try:
            password = client_sock.recv(128).decode("utf-8", errors="ignore").strip()
        except Exception:
            pass

        # Record Telnet auth attempt
        self.record_attack_event(
            source_ip=source_ip,
            source_port=source_port,
            event_type="AUTH_FAILED",
            protocol="Telnet",
            requested_username=username,
            raw_password=password,
            raw_payload=f"TELNET login user={username}"
        )

        # Drop into simulated BusyBox shell
        client_sock.sendall(b"\r\nBusyBox v1.30.1 built-in shell (ash)\r\nEnter 'help' for a list of built-in commands.\r\n\r\n/ # ")

        while self.running:
            try:
                cmd_data = client_sock.recv(512)
                if not cmd_data:
                    break
                cmd_str = cmd_data.decode("utf-8", errors="ignore").strip()
                if not cmd_str:
                    client_sock.sendall(b"/ # ")
                    continue

                if cmd_str in ["exit", "quit"]:
                    break

                # Record command
                self.record_attack_event(
                    source_ip=source_ip,
                    source_port=source_port,
                    event_type="SHELL_COMMAND",
                    protocol="Telnet",
                    requested_username=username,
                    command_executed=cmd_str,
                    raw_payload=f"TELNET_CMD: {cmd_str}"
                )

                # Simulated response
                resp = self._emulate_busybox_command(cmd_str)
                client_sock.sendall(resp.encode("utf-8") + b"\r\n/ # ")

            except socket.timeout:
                break
            except Exception:
                break

    def _emulate_busybox_command(self, cmd: str) -> str:
        cmd_clean = cmd.lower().strip()
        if cmd_clean in ["whoami", "id"]:
            return "uid=0(root) gid=0(root)"
        elif cmd_clean == "help":
            return "Built-in commands:\n  cat, cd, cp, echo, kill, ls, ps, pwd, rm, sh, uname, wget"
        elif "busybox" in cmd_clean:
            return "BusyBox v1.30.1 (2020-05-12 11:20:12 UTC) multi-call binary."
        elif "cat /proc/mounts" in cmd_clean or "mount" in cmd_clean:
            return "rootfs / rootfs rw 0 0\n/dev/root / squashfs ro 0 0\nproc /proc proc rw 0 0\ntmpfs /tmp tmpfs rw 0 0"
        elif "cat /proc/cpuinfo" in cmd_clean:
            return "system type: MIPS 24KEc V5.0\nprocessor: 0\ncpu model: MIPS 24KEc V5.0 FPU V0.0\nBogoMIPS: 385.84"
        elif "ls" in cmd_clean:
            return "bin      dev      etc      home     lib      mnt      proc     root     sbin     sys      tmp      usr      var"
        elif "wget" in cmd_clean or "curl" in cmd_clean:
            return "Connecting to remote host... 403 Forbidden"
        else:
            return f"ash: {cmd}: not found"
