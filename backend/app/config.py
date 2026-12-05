import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

class Settings:
    APP_NAME: str = os.getenv("APP_NAME", "PHANTOM-X Cyber Deception & Threat Intelligence")
    APP_ENV: str = os.getenv("APP_ENV", "development")
    API_HOST: str = os.getenv("API_HOST", "0.0.0.0")
    API_PORT: int = int(os.getenv("API_PORT", "8000"))
    
    DATABASE_URL: str = os.getenv("DATABASE_URL", f"sqlite:///{BASE_DIR / 'decoy_x.db'}")
    
    # Honeypot Ports
    HONEYPOT_SSH_PORT: int = int(os.getenv("HONEYPOT_SSH_PORT", "2222"))
    HONEYPOT_TELNET_PORT: int = int(os.getenv("HONEYPOT_TELNET_PORT", "2323"))
    HONEYPOT_HTTP_PORT: int = int(os.getenv("HONEYPOT_HTTP_PORT", "8080"))
    HONEYPOT_IOT_MQTT_PORT: int = int(os.getenv("HONEYPOT_IOT_MQTT_PORT", "1883"))
    HONEYPOT_DB_PORT: int = int(os.getenv("HONEYPOT_DB_PORT", "3306"))
    
    # ML settings
    ANOMALY_CONTAMINATION: float = float(os.getenv("ANOMALY_CONTAMINATION", "0.08"))
    MODEL_DIR: Path = BASE_DIR / "app" / "ai_engine" / "models_store"
    
    # Deception
    DEFAULT_DECEPTION_PROFILE: str = os.getenv("DEFAULT_DECEPTION_PROFILE", "Basic")
    ADAPTIVE_TRIGGER_THRESHOLD: int = int(os.getenv("ADAPTIVE_TRIGGER_THRESHOLD", "3"))

settings = Settings()
settings.MODEL_DIR.mkdir(parents=True, exist_ok=True)
