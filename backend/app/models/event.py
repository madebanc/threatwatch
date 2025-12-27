"""
Security Event Model
Developer: OYANOGBEZINA DANIEL
"""

from datetime import datetime
from sqlalchemy import Index
from app import db

class SecurityEvent(db.Model):
    """Security event record"""
    
    __tablename__ = 'security_events'
    
    id = db.Column(db.Integer, primary_key=True)
    
    # Timestamp
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    
    # Source Information
    source_ip = db.Column(db.String(45), index=True)
    source_port = db.Column(db.Integer)
    source_country = db.Column(db.String(2))
    source_city = db.Column(db.String(100))
    
    # Destination Information
    dest_ip = db.Column(db.String(45))
    dest_port = db.Column(db.Integer)
    
    # Event Details
    event_type = db.Column(db.String(50), index=True)  # login, network, file_access, etc.
    action = db.Column(db.String(50))  # success, failure, blocked
    severity = db.Column(db.String(20), index=True)  # info, low, medium, high, critical
    
    # User/Process
    username = db.Column(db.String(100))
    process_name = db.Column(db.String(200))
    
    # Raw Data
    raw_log = db.Column(db.Text)
    normalized_data = db.Column(db.JSON)
    
    # Enrichment
    threat_score = db.Column(db.Float, default=0.0)
    is_malicious = db.Column(db.Boolean, default=False)
    ioc_matches = db.Column(db.JSON)  # Matched indicators
    
    # ML Analysis
    anomaly_score = db.Column(db.Float)
    is_anomaly = db.Column(db.Boolean, default=False)
    
    # Relationships
    alerts = db.relationship('Alert', backref='event', lazy='dynamic')
    
    # Indexes for performance
    __table_args__ = (
        Index('idx_timestamp_severity', 'timestamp', 'severity'),
        Index('idx_source_ip_timestamp', 'source_ip', 'timestamp'),
    )
    
    def to_dict(self):
        return {
            'id': self.id,
            'timestamp': self.timestamp.isoformat() if self.timestamp else None,
            'source_ip': self.source_ip,
            'source_country': self.source_country,
            'dest_ip': self.dest_ip,
            'event_type': self.event_type,
            'action': self.action,
            'severity': self.severity,
            'username': self.username,
            'threat_score': self.threat_score,
            'is_malicious': self.is_malicious,
            'anomaly_score': self.anomaly_score,
            'is_anomaly': self.is_anomaly
        }
