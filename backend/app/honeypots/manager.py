import logging
from typing import Dict, Any, List, Optional
from app.config import settings
from app.database import SessionLocal
from app.models import HoneypotService, SystemLog
from app.honeypots.ssh_honeypot import SSHHoneypot
from app.honeypots.telnet_honeypot import TelnetHoneypot
from app.honeypots.http_honeypot import HTTPHoneypot
from app.honeypots.iot_honeypot import IOTHoneypot
from app.honeypots.db_honeypot import DBHoneypot

logger = logging.getLogger("decoy_x.honeypot_manager")

class HoneypotManager:
    def __init__(self):
        self.services: Dict[str, Any] = {
            "SSH Honeypot": SSHHoneypot(port=settings.HONEYPOT_SSH_PORT),
            "Telnet Honeypot": TelnetHoneypot(port=settings.HONEYPOT_TELNET_PORT),
            "HTTP Honeypot": HTTPHoneypot(port=settings.HONEYPOT_HTTP_PORT),
            "IoT Device Honeypot": IOTHoneypot(port=settings.HONEYPOT_IOT_MQTT_PORT),
            "Fake Database Honeypot": DBHoneypot(port=settings.HONEYPOT_DB_PORT),
        }

    def initialize_db_records(self):
        db = SessionLocal()
        try:
            for name, inst in self.services.items():
                svc = db.query(HoneypotService).filter_by(name=name).first()
                if not svc:
                    svc = HoneypotService(
                        name=name,
                        service_type=inst.service_type,
                        port=inst.port,
                        status="stopped",
                        threat_level="Low",
                        interaction_count=0,
                        deception_profile="Basic",
                        description=f"Simulated {inst.service_type.upper()} cyber deception service."
                    )
                    db.add(svc)
            db.commit()
            print("[+] Honeypot database records initialized.")
        except Exception as e:
            db.rollback()
            print(f"[-] DB init honeypots error: {e}")
        finally:
            db.close()

    def start_all(self):
        self.initialize_db_records()
        results = {}
        for name, inst in self.services.items():
            success = inst.start()
            results[name] = "running" if success else "error"
            self._log_system_event(f"Honeypot '{name}' started on port {inst.port}.")
        return results

    def stop_all(self):
        results = {}
        for name, inst in self.services.items():
            inst.stop()
            results[name] = "stopped"
            self._log_system_event(f"Honeypot '{name}' stopped.")
        return results

    def start_service(self, name: str) -> bool:
        if name in self.services:
            res = self.services[name].start()
            self._log_system_event(f"Honeypot '{name}' start command issued.")
            return res
        return False

    def stop_service(self, name: str) -> bool:
        if name in self.services:
            res = self.services[name].stop()
            self._log_system_event(f"Honeypot '{name}' stop command issued.")
            return res
        return False

    def restart_service(self, name: str) -> bool:
        if name in self.services:
            res = self.services[name].restart()
            self._log_system_event(f"Honeypot '{name}' restarted.")
            return res
        return False

    def get_service_status(self, name: str) -> Optional[Dict[str, Any]]:
        if name in self.services:
            inst = self.services[name]
            return {
                "name": name,
                "port": inst.port,
                "service_type": inst.service_type,
                "running": inst.running
            }
        return None

    def _log_system_event(self, msg: str):
        db = SessionLocal()
        try:
            log_item = SystemLog(level="INFO", source="HoneypotManager", message=msg)
            db.add(log_item)
            db.commit()
        except Exception:
            pass
        finally:
            db.close()

honeypot_manager = HoneypotManager()
