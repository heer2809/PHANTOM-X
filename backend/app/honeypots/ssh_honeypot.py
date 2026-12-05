import time
import socket
from typing import Tuple
from app.honeypots.base import BaseHoneypot
from app.config import settings
from app.database import SessionLocal
from app.adaptive_engine.engine import adaptive_engine

SYNTHETIC_PASSWD = """root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
sync:x:4:65534:sync:/bin:/bin/sync
games:x:5:60:games:/usr/games:/usr/sbin/nologin
man:x:6:12:man:/var/cache/man:/usr/sbin/nologin
lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin
mail:x:8:8:mail:/var/mail:/usr/sbin/nologin
news:x:9:9:news:/var/spool/news:/usr/sbin/nologin
uucp:x:10:10:uucp:/var/spool/uucp:/usr/sbin/nologin
proxy:x:13:13:proxy:/bin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
backup:x:34:34:backup:/var/backups:/usr/sbin/nologin
list:x:38:38:Mailing List Manager:/var/list:/usr/sbin/nologin
irc:x:39:39:ircd:/run/ircd:/usr/sbin/nologin
gnats:x:41:41:Gnats Bug-Reporting System (admin):/var/lib/gnats:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
systemd-network:x:100:102:systemd Network Management,,,:/run/systemd:/usr/sbin/nologin
systemd-resolve:x:101:103:systemd Resolver,,,:/run/systemd:/usr/sbin/nologin
admin:x:1000:1000:System Administrator,,,:/home/admin:/bin/bash
"""

class SSHHoneypot(BaseHoneypot):
    def __init__(self, port: int = settings.HONEYPOT_SSH_PORT):
        super().__init__(name="SSH Honeypot", service_type="ssh", port=port)

    def handle_client(self, client_sock: socket.socket, client_addr: Tuple[str, int]):
        source_ip, source_port = client_addr
        client_sock.settimeout(30.0)

        # 1. Send OpenSSH protocol banner
        banner = b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n"
        client_sock.sendall(banner)

        # 2. Read client initial response
        try:
            initial_data = client_sock.recv(1024)
        except Exception:
            return

        if not initial_data:
            return

        # Check adaptive profile
        db = SessionLocal()
        profile_data = adaptive_engine.get_profile(db, self.name)
        db.close()
        delay_sec = profile_data.get("delay_ms", 50) / 1000.0

        # Handle either binary SSH packet probe or text-based emulation
        time.sleep(delay_sec)
        
        # Check if client sent raw text (e.g. netcat, python socket script, hydra text mode)
        text_received = ""
        try:
            text_received = initial_data.decode("utf-8", errors="ignore").strip()
        except Exception:
            pass

        # If it's pure binary SSH protocol handshake
        if initial_data.startswith(b"SSH-2.0") or b"\x00" in initial_data[:10]:
            # Record SSH handshake exploration
            self.record_attack_event(
                source_ip=source_ip,
                source_port=source_port,
                event_type="SSH_HANDSHAKE",
                protocol="SSH-2.0",
                raw_payload=initial_data[:100].hex(),
                requested_username="ssh-client"
            )

        # Present interactive simulated login prompt for shell interaction
        client_sock.sendall(b"\r\nUbuntu 22.04 LTS (GNU/Linux 5.15.0-generic x86_64)\r\n\r\n")
        client_sock.sendall(b"login: ")
        
        username = ""
        try:
            username = client_sock.recv(256).decode("utf-8", errors="ignore").strip()
        except Exception:
            pass

        if not username:
            username = "root"

        client_sock.sendall(b"Password: ")
        password = ""
        try:
            password = client_sock.recv(256).decode("utf-8", errors="ignore").strip()
        except Exception:
            pass

        # Record authentication attempt
        self.record_attack_event(
            source_ip=source_ip,
            source_port=source_port,
            event_type="AUTH_FAILED",
            protocol="SSH",
            requested_username=username,
            raw_password=password,
            raw_payload=f"AUTH attempt user={username}"
        )

        # Allow entry to simulated interactive shell to capture deeper intent
        time.sleep(0.1)
        client_sock.sendall(b"\r\nLast login: Mon Nov 17 04:12:00 from 192.168.1.105\r\n")
        prompt = b"root@ubuntu-srv:~# "
        client_sock.sendall(prompt)

        # Interactive Command Loop
        while self.running:
            try:
                cmd_data = client_sock.recv(1024)
                if not cmd_data:
                    break
                
                cmd_str = cmd_data.decode("utf-8", errors="ignore").strip()
                if not cmd_str:
                    client_sock.sendall(prompt)
                    continue

                if cmd_str in ["exit", "logout", "quit"]:
                    client_sock.sendall(b"logout\r\nConnection to ubuntu-srv closed.\r\n")
                    break

                # Record command to AI detection and persistent DB
                self.record_attack_event(
                    source_ip=source_ip,
                    source_port=source_port,
                    event_type="SHELL_COMMAND",
                    protocol="SSH",
                    requested_username=username,
                    command_executed=cmd_str,
                    raw_payload=f"SHELL: {cmd_str}"
                )

                # Generate synthetic safe output
                output = self._emulate_command_output(cmd_str, profile_data.get("profile_level", "Basic"))
                client_sock.sendall(output.encode("utf-8") + b"\r\n")
                client_sock.sendall(prompt)

            except socket.timeout:
                client_sock.sendall(b"\r\nSession timed out after 30 seconds of inactivity.\r\n")
                break
            except Exception:
                break

    def _emulate_command_output(self, cmd: str, profile_level: str) -> str:
        cmd_clean = cmd.lower().strip()

        if cmd_clean in ["whoami", "id"]:
            return "uid=0(root) gid=0(root) groups=0(root)"
        elif cmd_clean == "hostname":
            return "ubuntu-srv-corp-node01"
        elif "uname" in cmd_clean:
            return "Linux ubuntu-srv 5.15.0-89-generic #99-Ubuntu SMP Fri Nov 3 15:12:35 UTC 2023 x86_64 GNU/Linux"
        elif "passwd" in cmd_clean:
            return SYNTHETIC_PASSWD
        elif "shadow" in cmd_clean:
            return "root:$6$v98J2fake$hPjK4...:19678:0:99999:7:::\nadmin:$6$fake89x$qK19P...:19678:0:99999:7:::"
        elif cmd_clean in ["ls", "ls -la", "ls -l", "dir"]:
            if profile_level == "Advanced":
                return "total 32\ndrwxr-xr-x 4 root root 4096 Nov 17 04:10 .\ndrwxr-xr-x 20 root root 4096 Nov 17 03:00 ..\n-rw------- 1 root root  820 Nov 17 04:12 .bash_history\n-rw-r--r-- 1 root root 3106 Oct 15 12:00 .bashrc\ndrwx------ 2 root root 4096 Nov 17 04:00 .ssh\n-rw-r--r-- 1 root root  142 Nov 17 04:05 backup_db.sh\n-rw-r--r-- 1 root root 2048 Nov 17 04:11 canary_credentials.env\n-rw-r--r-- 1 root root  512 Nov 17 04:11 docker-compose.yml"
            return "total 16\ndrwxr-xr-x 3 root root 4096 Nov 17 04:10 .\ndrwxr-xr-x 18 root root 4096 Nov 17 03:00 ..\n-rw------- 1 root root  312 Nov 17 04:02 .bash_history\n-rw-r--r-- 1 root root  120 Nov 17 04:05 backup.sh"
        elif cmd_clean == "pwd":
            return "/root"
        elif cmd_clean in ["uptime", "w"]:
            return " 11:42:19 up 42 days,  3:18,  1 user,  load average: 0.12, 0.08, 0.05"
        elif "ps" in cmd_clean:
            return "PID TTY          TIME CMD\n    1 ?        00:00:02 systemd\n  482 ?        00:00:00 systemd-journal\n  891 ?        00:00:01 sshd\n 1204 pts/0    00:00:00 bash\n 1250 pts/0    00:00:00 ps"
        elif "ifconfig" in cmd_clean or "ip a" in cmd_clean or "ip addr" in cmd_clean:
            return "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n        inet 192.168.1.150  netmask 255.255.255.0  broadcast 192.168.1.255\n        ether 00:0c:29:4a:8f:11  txqueuelen 1000  (Ethernet)"
        elif "netstat" in cmd_clean or "ss" in cmd_clean:
            return "Active Internet connections (only servers)\nProto Recv-Q Send-Q Local Address           Foreign Address         State\ntcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN\ntcp        0      0 0.0.0.0:80              0.0.0.0:*               LISTEN\ntcp        0      0 127.0.0.1:3306          0.0.0.0:*               LISTEN"
        elif "env" in cmd_clean:
            if profile_level == "Advanced":
                return "SHELL=/bin/bash\nUSER=root\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\nAWS_ACCESS_KEY_ID=AKIAIOSFODNN7DECOYCANARY\nAWS_SECRET_ACCESS_KEY=decoy_canary_wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\nDEPLOY_ENV=production"
            return "SHELL=/bin/bash\nUSER=root\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\nLANG=en_US.UTF-8"
        elif "canary" in cmd_clean or ".env" in cmd_clean:
            return "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7DECOYCANARY\nDB_PASS=honey_secret_pass_99\nSTRIPE_KEY=sk_test_canary_token_88"
        elif "sudo" in cmd_clean:
            return "Matching Defaults entries for root on ubuntu-srv:\n    env_reset, mail_badpass, secure_path=/usr/local/sbin\\:/usr/local/bin\\:/usr/sbin\\:/usr/bin\\:/sbin\\:/bin\n\nUser root may run the following commands on ubuntu-srv:\n    (ALL : ALL) ALL"
        elif "curl" in cmd_clean or "wget" in cmd_clean:
            return "Connecting to remote host... 200 OK (decoy sandbox: outgoing traffic isolated)"
        elif "rm " in cmd_clean:
            return "rm: cannot remove: Permission denied (Read-only honeypot filesystem)"
        else:
            return f"{cmd}: command not found"
