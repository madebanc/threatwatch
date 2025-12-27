import random
import time
from datetime import datetime, timedelta
from app import db
from app.models import ThreatLog, Alert

class ThreatDataGenerator:
    THREAT_TYPES = [
        'Port Scan', 'SQL Injection', 'XSS Attack', 'DDoS',
        'Brute Force', 'Malware', 'Phishing', 'Man-in-the-Middle',
        'Zero Day', 'Ransomware', 'Data Exfiltration', 'Unauthorized Access'
    ]
    
    SEVERITIES = ['Low', 'Medium', 'High', 'Critical']
    
    IP_RANGES = [
        '192.168.1', '10.0.0', '172.16.0', '203.0.113',
        '198.51.100', '185.220.101', '45.33.32'
    ]
    
    COUNTRIES = ['US', 'CN', 'RU', 'BR', 'IN', 'DE', 'GB', 'FR', 'JP', 'KR']
    
    @staticmethod
    def generate_ip():
        base = random.choice(ThreatDataGenerator.IP_RANGES)
        return f"{base}.{random.randint(1, 254)}"
    
    @staticmethod
    def generate_threat_event():
        threat_type = random.choice(ThreatDataGenerator.THREAT_TYPES)
        severity = random.choice(ThreatDataGenerator.SEVERITIES)
        
        # More realistic severity distribution
        severity_weights = {'Low': 0.4, 'Medium': 0.35, 'High': 0.2, 'Critical': 0.05}
        severity = random.choices(
            list(severity_weights.keys()),
            weights=list(severity_weights.values())
        )[0]
        
        return {
            'timestamp': datetime.utcnow(),
            'threat_type': threat_type,
            'severity': severity,
            'source_ip': ThreatDataGenerator.generate_ip(),
            'destination_ip': ThreatDataGenerator.generate_ip(),
            'country': random.choice(ThreatDataGenerator.COUNTRIES),
            'description': f"{threat_type} detected from {ThreatDataGenerator.generate_ip()}",
            'blocked': random.choice([True, False]),
            'confidence': round(random.uniform(0.6, 0.99), 2)
        }
    
    @staticmethod
    def generate_batch(count=100):
        """Generate a batch of threat events"""
        events = []
        for _ in range(count):
            event = ThreatDataGenerator.generate_threat_event()
            events.append(event)
        return events
    
    @staticmethod
    def generate_continuous(interval=2, duration=60):
        """Generate events continuously"""
        start_time = time.time()
        events = []
        
        while time.time() - start_time < duration:
            event = ThreatDataGenerator.generate_threat_event()
            events.append(event)
            print(f"Generated: {event['threat_type']} - {event['severity']}")
            time.sleep(interval)
        
        return events
