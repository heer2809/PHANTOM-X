import socket
import struct
from typing import Tuple
from app.honeypots.base import BaseHoneypot
from app.config import settings
from app.database import SessionLocal
from app.adaptive_engine.engine import adaptive_engine

class IOTHoneypot(BaseHoneypot):
    """
    Simulates an IoT MQTT Broker exposing multi-device endpoints:
    1. Smart Camera (Hikvision / Dahua)
    2. Smart Router (OpenWrt AX3000)
    3. Industrial Sensor (Siemens SIMATIC IOT2000)
    4. Smart Home Gateway (Zigbee/Matter)
    """
    def __init__(self, port: int = settings.HONEYPOT_IOT_MQTT_PORT):
        super().__init__(name="IoT Device Honeypot", service_type="iot_mqtt", port=port)

    def handle_client(self, client_sock: socket.socket, client_addr: Tuple[str, int]):
        source_ip, source_port = client_addr
        client_sock.settimeout(20.0)

        # Check adaptive profile
        db = SessionLocal()
        profile_data = adaptive_engine.get_profile(db, self.name)
        db.close()

        while self.running:
            try:
                header = client_sock.recv(2)
                if not header or len(header) < 2:
                    break

                packet_type = header[0] >> 4
                remaining_length = header[1]
                
                payload = b""
                if remaining_length > 0:
                    payload = client_sock.recv(remaining_length)

                # 1. MQTT CONNECT (Type 1)
                if packet_type == 1:
                    client_id, username, password = self._parse_connect_packet(payload)
                    self.record_attack_event(
                        source_ip=source_ip,
                        source_port=source_port,
                        event_type="IOT_MQTT_CONNECT",
                        protocol="MQTT 3.1.1",
                        requested_username=username or client_id or "anonymous-iot",
                        raw_password=password,
                        raw_payload=f"MQTT CONNECT client_id={client_id} user={username}"
                    )
                    # Send CONNACK (Connection Accepted, return code 0)
                    connack = bytes([0x20, 0x02, 0x00, 0x00])
                    client_sock.sendall(connack)

                # 2. MQTT PUBLISH (Type 3)
                elif packet_type == 3:
                    topic, msg = self._parse_publish_packet(payload)
                    self.record_attack_event(
                        source_ip=source_ip,
                        source_port=source_port,
                        event_type="MQTT_PUB",
                        protocol="MQTT 3.1.1",
                        command_executed=f"PUB topic={topic}",
                        raw_payload=f"MQTT PUBLISH topic={topic} payload={msg}"
                    )
                    # PUBACK if QoS > 0
                    puback = bytes([0x40, 0x02, 0x00, 0x01])
                    client_sock.sendall(puback)

                # 3. MQTT SUBSCRIBE (Type 8)
                elif packet_type == 8:
                    topic = self._parse_subscribe_packet(payload)
                    self.record_attack_event(
                        source_ip=source_ip,
                        source_port=source_port,
                        event_type="MQTT_SUB",
                        protocol="MQTT 3.1.1",
                        command_executed=f"SUB topic={topic}",
                        raw_payload=f"MQTT SUBSCRIBE requested_topic={topic}"
                    )
                    # SUBACK with granted QoS 0
                    suback = bytes([0x90, 0x03, 0x00, 0x01, 0x00])
                    client_sock.sendall(suback)

                # 4. MQTT PINGREQ (Type 12)
                elif packet_type == 12:
                    # PINGRESP (Type 13)
                    client_sock.sendall(bytes([0xD0, 0x00]))

                # 5. Raw string fallback (e.g. from generic port scanner or netcat)
                else:
                    raw_text = (header + payload).decode("utf-8", errors="ignore").strip()
                    self.record_attack_event(
                        source_ip=source_ip,
                        source_port=source_port,
                        event_type="IOT_PROBE",
                        protocol="MQTT/TCP",
                        raw_payload=f"RAW IoT probe: {raw_text}"
                    )
                    break

            except socket.timeout:
                break
            except Exception:
                break

    def _parse_connect_packet(self, payload: bytes) -> Tuple[str, str, str]:
        try:
            # Protocol Name length (2 bytes)
            if len(payload) < 6:
                return "unknown", None, None
            proto_len = struct.unpack("!H", payload[:2])[0]
            offset = 2 + proto_len + 4 # skip proto name + level + flags + keepalive
            
            # Client ID
            cid_len = struct.unpack("!H", payload[offset:offset+2])[0]
            offset += 2
            client_id = payload[offset:offset+cid_len].decode("utf-8", errors="ignore")
            offset += cid_len

            username = None
            password = None
            if offset + 2 <= len(payload):
                u_len = struct.unpack("!H", payload[offset:offset+2])[0]
                offset += 2
                username = payload[offset:offset+u_len].decode("utf-8", errors="ignore")
                offset += u_len
                if offset + 2 <= len(payload):
                    p_len = struct.unpack("!H", payload[offset:offset+2])[0]
                    offset += 2
                    password = payload[offset:offset+p_len].decode("utf-8", errors="ignore")

            return client_id, username, password
        except Exception:
            return "decoy-client", None, None

    def _parse_publish_packet(self, payload: bytes) -> Tuple[str, str]:
        try:
            if len(payload) < 2:
                return "unknown/topic", ""
            topic_len = struct.unpack("!H", payload[:2])[0]
            topic = payload[2:2+topic_len].decode("utf-8", errors="ignore")
            msg = payload[2+topic_len:].decode("utf-8", errors="ignore")
            return topic, msg
        except Exception:
            return "unknown/topic", payload.hex()

    def _parse_subscribe_packet(self, payload: bytes) -> str:
        try:
            # Skip 2-byte packet identifier
            if len(payload) < 4:
                return "#"
            offset = 2
            topic_len = struct.unpack("!H", payload[offset:offset+2])[0]
            offset += 2
            topic = payload[offset:offset+topic_len].decode("utf-8", errors="ignore")
            return topic
        except Exception:
            return "#"
