import socket
import threading
import hashlib
import json
import asyncio
from datetime import datetime
from typing import Optional, Dict, Any, List

from app.database import SessionLocal
from app.models import (
    HoneypotService, AttackEvent, AttackerProfile, AttackSession,
    ThreatAlert, DeceptionProfile, SystemLog
)
from app.ai_engine.detector import threat_detector
from app.adaptive_engine.engine import adaptive_engine
from app.websocket_manager import ws_manager

# Reference to the FastAPI async loop for threadsafe WS broadcasting
MAIN_EVENT_LOOP: Optional[asyncio.AbstractEventLoop] = None

def set_main_loop(loop: asyncio.AbstractEventLoop):
    global MAIN_EVENT_LOOP
    MAIN_EVENT_LOOP = loop

def broadcast_live_update(data: Dict[str, Any]):
    global MAIN_EVENT_LOOP
    if MAIN_EVENT_LOOP and MAIN_EVENT_LOOP.is_running():
        asyncio.run_coroutine_threadsafe(ws_manager.broadcast(data), MAIN_EVENT_LOOP)

class BaseHoneypot:
    def __init__(self, name: str, service_type: str, port: int, host: str = "0.0.0.0"):
        self.name = name
        self.service_type = service_type
        self.port = port
        self.host = host
        self.running = False
        self.server_socket: Optional[socket.socket] = None
        self.thread: Optional[threading.Thread] = None
        self.lock = threading.Lock()

    def start(self):
        with self.lock:
            if self.running:
                return True
            try:
                self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                self.server_socket.bind((self.host, self.port))
                self.server_socket.listen(15)
                self.server_socket.settimeout(1.0) # Non-blocking loop
                self.running = True
                
                self.thread = threading.Thread(target=self._run_server, daemon=True)
                self.thread.start()
                self._update_db_service_status("running")
                print(f"[+] [{self.name}] Listening on {self.host}:{self.port}")
                return True
            except Exception as e:
                print(f"[-] [{self.name}] Failed to start on port {self.port}: {e}")
                self.running = False
                self._update_db_service_status("error")
                return False

    def stop(self):
        with self.lock:
            if not self.running:
                return True
            self.running = False
            if self.server_socket:
                try:
                    self.server_socket.close()
                except Exception:
                    pass
                self.server_socket = None
            if self.thread and self.thread.is_alive():
                self.thread.join(timeout=2.0)
            self._update_db_service_status("stopped")
            print(f"[*] [{self.name}] Service stopped.")
            return True

    def restart(self):
        self.stop()
        return self.start()

    def _run_server(self):
        while self.running:
            try:
                client_sock, client_addr = self.server_socket.accept()
                handler_thread = threading.Thread(
                    target=self._handle_client_safe,
                    args=(client_sock, client_addr),
                    daemon=True
                )
                handler_thread.start()
            except socket.timeout:
                continue
            except Exception as e:
                if self.running:
                    print(f"[-] [{self.name}] Accept exception: {e}")
                break

    def _handle_client_safe(self, client_sock: socket.socket, client_addr: tuple):
        try:
            self.handle_client(client_sock, client_addr)
        except Exception as e:
            print(f"[-] [{self.name}] Handler error from {client_addr}: {e}")
        finally:
            try:
                client_sock.close()
            except Exception:
                pass

    def handle_client(self, client_sock: socket.socket, client_addr: tuple):
        """Must be overridden by subclasses"""
        raise NotImplementedError

    @staticmethod
    def hash_password(password: Optional[str]) -> Optional[str]:
        if not password:
            return None
        # SHA-256 hash to never persist reusable plaintext credentials
        h = hashlib.sha256(password.encode("utf-8", errors="ignore")).hexdigest()
        return f"sha256:{h[:16]}...{h[-8:]}"

    def record_attack_event(
        self,
        source_ip: str,
        source_port: int,
        event_type: str,
        protocol: str,
        requested_username: Optional[str] = None,
        raw_password: Optional[str] = None,
        raw_payload: Optional[str] = None,
        command_executed: Optional[str] = None,
        is_simulated: bool = True
    ) -> Dict[str, Any]:
        """
        Processes captured interaction through:
        1. AI Threat Detection (Rules + Isolation Forest + Random Forest)
        2. Threat Scoring & Explainability
        3. Adaptive Deception Engine adjustment
        4. Persistent DB recording (Event, Profile, Session, Alert)
        5. Live WebSocket notification
        """
        db = SessionLocal()
        try:
            # 1. Fetch IP stats for frequency & cross-service metrics
            recent_count = db.query(AttackEvent).filter(AttackEvent.source_ip == source_ip).count()
            
            # Distinct services targeted by this IP
            targeted_services_db = db.query(AttackEvent.service_name).filter(
                AttackEvent.source_ip == source_ip
            ).distinct().all()
            targeted_services_set = {s[0] for s in targeted_services_db}
            targeted_services_set.add(self.name)
            
            # Distinct ports probed
            distinct_ports = db.query(AttackEvent.destination_port).filter(
                AttackEvent.source_ip == source_ip
            ).distinct().all()
            unique_ports_count = max(1, len(distinct_ports))

            is_auth_failure = bool(event_type in ["AUTH_FAILED", "DB_AUTH", "IOT_AUTH_FAILED"] or raw_password)

            # 2. Run AI / ML Detection Pipeline
            detection_res = threat_detector.analyze_event(
                service_name=self.name,
                dest_port=self.port,
                event_type=event_type,
                payload=raw_payload or "",
                command=command_executed or "",
                is_auth_failure=is_auth_failure,
                recent_frequency=recent_count + 1,
                unique_ports_count=unique_ports_count,
                targeted_services_count=len(targeted_services_set)
            )

            hashed_pass = self.hash_password(raw_password)

            # 3. Create Attack Event Record
            session_key = f"{source_ip}_{self.name}_{datetime.utcnow().strftime('%Y%m%d%H')}"
            event = AttackEvent(
                timestamp=datetime.utcnow(),
                source_ip=source_ip,
                source_port=source_port,
                destination_port=self.port,
                protocol=protocol,
                service_name=self.name,
                event_type=event_type,
                requested_username=requested_username,
                password_hash=hashed_pass,
                raw_payload=raw_payload[:1000] if raw_payload else None,
                command_executed=command_executed[:1000] if command_executed else None,
                category=detection_res["category"],
                severity=detection_res["severity"],
                threat_score=detection_res["threat_score"],
                detection_method=detection_res["detection_method"],
                detection_reasons=json.dumps(detection_res["reasons"]),
                is_anomaly=detection_res["is_anomaly"],
                anomaly_score=detection_res["anomaly_score"],
                is_simulated=is_simulated,
                session_id=session_key
            )
            db.add(event)

            # 4. Update or Create Honeypot Service Record
            svc = db.query(HoneypotService).filter_by(name=self.name).first()
            if svc:
                svc.interaction_count += 1
                svc.last_interaction = datetime.utcnow()
                svc.threat_level = detection_res["severity"]

            # 5. Update or Create Attacker Profile
            profile = db.query(AttackerProfile).filter_by(ip_address=source_ip).first()
            if not profile:
                profile = AttackerProfile(
                    ip_address=source_ip,
                    first_seen=datetime.utcnow(),
                    last_seen=datetime.utcnow(),
                    total_events=1,
                    total_sessions=1,
                    targeted_services=json.dumps(list(targeted_services_set)),
                    primary_category=detection_res["category"],
                    attempted_usernames=json.dumps([requested_username] if requested_username else []),
                    suspicious_commands=json.dumps([command_executed] if command_executed else []),
                    threat_score=detection_res["threat_score"],
                    risk_level=detection_res["severity"],
                    behavior_summary=f"Initiated interaction with {self.name} using {protocol}."
                )
                db.add(profile)
            else:
                profile.last_seen = datetime.utcnow()
                profile.total_events += 1
                
                # Update targeted services
                try:
                    curr_services = set(json.loads(profile.targeted_services))
                except Exception:
                    curr_services = set()
                curr_services.add(self.name)
                profile.targeted_services = json.dumps(list(curr_services))

                # Update usernames
                if requested_username:
                    try:
                        curr_users = json.loads(profile.attempted_usernames)
                    except Exception:
                        curr_users = []
                    if requested_username not in curr_users:
                        curr_users.append(requested_username)
                    profile.attempted_usernames = json.dumps(curr_users[:20])

                # Update commands
                if command_executed:
                    try:
                        curr_cmds = json.loads(profile.suspicious_commands)
                    except Exception:
                        curr_cmds = []
                    if command_executed not in curr_cmds:
                        curr_cmds.append(command_executed)
                    profile.suspicious_commands = json.dumps(curr_cmds[:20])

                # Max threat score
                if detection_res["threat_score"] > profile.threat_score:
                    profile.threat_score = detection_res["threat_score"]
                    profile.risk_level = detection_res["severity"]
                    profile.primary_category = detection_res["category"]

            # 6. Update Attack Session
            session_rec = db.query(AttackSession).filter_by(id=session_key).first()
            if not session_rec:
                session_rec = AttackSession(
                    id=session_key,
                    source_ip=source_ip,
                    service_name=self.name,
                    start_time=datetime.utcnow(),
                    end_time=datetime.utcnow(),
                    event_count=1,
                    max_threat_score=detection_res["threat_score"],
                    status="active"
                )
                db.add(session_rec)
            else:
                session_rec.end_time = datetime.utcnow()
                session_rec.event_count += 1
                if detection_res["threat_score"] > session_rec.max_threat_score:
                    session_rec.max_threat_score = detection_res["threat_score"]

            # 7. Adaptive Deception Engine Evaluation
            adapt_res = adaptive_engine.evaluate_and_adapt(
                db=db,
                service_name=self.name,
                threat_score=detection_res["threat_score"],
                consecutive_events=recent_count + 1
            )
            if svc and adapt_res["adapted"]:
                svc.deception_profile = adapt_res["current_level"]

            # 8. Threat Alert Generation for High/Critical Severity
            alert_created = None
            if detection_res["severity"] in ["High", "Critical"]:
                alert = ThreatAlert(
                    timestamp=datetime.utcnow(),
                    title=f"{detection_res['severity']} Threat: {detection_res['category']} on {self.name}",
                    category=detection_res["category"],
                    severity=detection_res["severity"],
                    threat_score=detection_res["threat_score"],
                    source_ip=source_ip,
                    service_name=self.name,
                    description=f"Detected {detection_res['category']} with threat score {detection_res['threat_score']}. " +
                                (f"Attempted username: '{requested_username}'. " if requested_username else "") +
                                (f"Command: '{command_executed}'. " if command_executed else "") +
                                f"Triggered reasons: {', '.join(detection_res['reasons'][:2])}",
                    recommendation=self._get_recommendation(detection_res["category"]),
                    is_resolved=False
                )
                db.add(alert)
                db.commit()
                db.refresh(alert)
                alert_created = alert.to_dict()

            db.commit()
            db.refresh(event)

            # 9. Real-time WebSocket Broadcast
            event_dict = event.to_dict()
            broadcast_live_update({
                "type": "NEW_ATTACK_EVENT",
                "event": event_dict,
                "alert": alert_created,
                "service_update": svc.to_dict() if svc else None,
                "adapted": adapt_res["adapted"],
                "new_profile_level": adapt_res["current_level"] if adapt_res["adapted"] else None
            })

            return event_dict

        except Exception as e:
            db.rollback()
            print(f"[-] DB record event error in {self.name}: {e}")
            return {}
        finally:
            db.close()

    def _update_db_service_status(self, status: str):
        db = SessionLocal()
        try:
            svc = db.query(HoneypotService).filter_by(name=self.name).first()
            if not svc:
                svc = HoneypotService(
                    name=self.name,
                    service_type=self.service_type,
                    port=self.port,
                    status=status,
                    threat_level="Low",
                    interaction_count=0,
                    deception_profile="Basic"
                )
                db.add(svc)
            else:
                svc.status = status
            db.commit()
            
            broadcast_live_update({
                "type": "SERVICE_STATUS_CHANGE",
                "service_name": self.name,
                "status": status,
                "port": self.port
            })
        except Exception as e:
            print(f"[-] DB update service status error for {self.name}: {e}")
        finally:
            db.close()

    @staticmethod
    def _get_recommendation(category: str) -> str:
        recs = {
            "SSH Brute-Force": "Implement Fail2ban or IP rate-limiting, enforce SSH key-based authentication, and disable root login.",
            "Port Scanning": "Block offending source IP at network perimeter firewall, deploy dynamic port-knocking or IDS/IPS.",
            "Credential Guessing": "Enforce strong multi-factor authentication (MFA) and account lockout policies after repeated failures.",
            "Suspicious Shell Command": "Audit host binaries, restrict shell execution permissions with AppArmor/SELinux, isolate compromised container.",
            "HTTP Probing": "Deploy a Web Application Firewall (WAF), sanitize all input parameters against SQLi and LFI, disable public admin interfaces.",
            "IoT Unauthorized Access": "Enforce TLS and strict MQTT mutual authentication, segment IoT devices on isolated VLANs, revoke unauthenticated broker access.",
            "Database Enumeration": "Restrict database listener to localhost/internal VPN only, revoke global privileges from public users, audit query logs."
        }
        return recs.get(category, "Investigate source IP, review access controls, and apply defense-in-depth segmentation.")
