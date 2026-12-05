import socket
import struct
from typing import Tuple
from app.honeypots.base import BaseHoneypot
from app.config import settings

class DBHoneypot(BaseHoneypot):
    """
    Simulates a MySQL / MariaDB database server:
    - Sends MySQL 8.0 handshake packet
    - Captures unauthorized login attempts & credentials
    - Captures enumeration queries (SHOW DATABASES, SELECT FROM information_schema)
    - Returns synthetic tabular responses
    """
    def __init__(self, port: int = settings.HONEYPOT_DB_PORT):
        super().__init__(name="Fake Database Honeypot", service_type="db", port=port)

    def handle_client(self, client_sock: socket.socket, client_addr: Tuple[str, int]):
        source_ip, source_port = client_addr
        client_sock.settimeout(20.0)

        # 1. Build MySQL Handshake Initialization Packet (Protocol v10)
        # Server version: 8.0.32-0ubuntu0.22.04.2
        server_ver = b"8.0.32-0ubuntu0.22.04.2\x00"
        conn_id = struct.pack("<I", 14)
        salt_part1 = b"decoyauth12\x00" # 8 bytes + null
        caps_lower = struct.pack("<H", 0xf7ff) # Client capabilities
        charset = b"\x21" # utf8_general_ci
        status_flags = struct.pack("<H", 0x0002) # Autocommit
        caps_upper = struct.pack("<H", 0x81ff)
        salt_part2 = b"saltmorehoney99\x00" # 12 bytes + null
        auth_plugin = b"mysql_native_password\x00"

        handshake_payload = (
            b"\x0a" + server_ver + conn_id + salt_part1 +
            caps_lower + charset + status_flags + caps_upper +
            b"\x15" + (b"\x00" * 10) + salt_part2 + auth_plugin
        )
        packet_len = len(handshake_payload)
        packet_header = struct.pack("<I", packet_len)[:3] + b"\x00"
        
        client_sock.sendall(packet_header + handshake_payload)

        # 2. Read Client Handshake Response
        try:
            resp_header = client_sock.recv(4)
            if not resp_header or len(resp_header) < 4:
                return
            resp_len = struct.unpack("<I", resp_header[:3] + b"\x00")[0]
            resp_payload = client_sock.recv(min(resp_len, 4096))
        except Exception:
            return

        # Parse username from handshake response
        username = "root"
        try:
            # Client response flags (4 bytes) + max packet (4) + charset (1) + reserved (23) = 32 bytes offset
            if len(resp_payload) > 32:
                user_bytes = resp_payload[32:].split(b"\x00")[0]
                username = user_bytes.decode("utf-8", errors="ignore")
        except Exception:
            pass

        self.record_attack_event(
            source_ip=source_ip,
            source_port=source_port,
            event_type="DB_AUTH",
            protocol="MySQL",
            requested_username=username,
            raw_payload=f"MySQL Handshake response user='{username}' payload_len={len(resp_payload)}"
        )

        # 3. Send MySQL OK Packet to allow client to proceed with queries
        # Packet length 7, sequence 2, OK header 0x00, 0 affected rows, 0 insert id, status 0x02, warnings 0
        ok_packet = b"\x07\x00\x00\x02\x00\x00\x00\x02\x00\x00\x00"
        client_sock.sendall(ok_packet)

        # 4. Query Loop
        seq = 3
        while self.running:
            try:
                q_header = client_sock.recv(4)
                if not q_header or len(q_header) < 4:
                    break
                q_len = struct.unpack("<I", q_header[:3] + b"\x00")[0]
                q_payload = client_sock.recv(min(q_len, 8192))
                if not q_payload:
                    break

                # COM_QUIT (0x01)
                if q_payload[0] == 0x01:
                    break

                # COM_QUERY (0x03) or raw query string
                query_str = ""
                if q_payload[0] == 0x03:
                    query_str = q_payload[1:].decode("utf-8", errors="ignore").strip()
                else:
                    query_str = q_payload.decode("utf-8", errors="ignore").strip()

                if query_str:
                    self.record_attack_event(
                        source_ip=source_ip,
                        source_port=source_port,
                        event_type="DB_QUERY",
                        protocol="MySQL",
                        requested_username=username,
                        command_executed=query_str,
                        raw_payload=f"QUERY: {query_str}"
                    )

                # Return synthetic OK response for queries
                seq = (seq + 1) % 256
                resp_ok = bytes([0x07, 0x00, 0x00, seq, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00])
                client_sock.sendall(resp_ok)

            except socket.timeout:
                break
            except Exception:
                break
