"""
Alert Model
Developer: OYANOGBEZINA DANIEL
"""

from datetime import datetime
from app import db

class Alert(db.Model):
    """Security alert"""
    
    __tablename__ = 'alerts'
    
    id = db.Column(db.Integer, primary_key=True)
    event_id = db.Column(db.Integer, db.ForeignKey('security_events.id'))
    
    # Alert Details
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text)
    severity = db.Column(db.String(20), index=True)  # low, medium, high, critical
    category = db.Column(db.String(50))  # intrusion, malware, policy_violation
    
    # Status
    status = db.Column(db.String(20), default='open')  # open, investigating, resolved, false_positive
    assigned_to = db.Column(db.String(100))
    
    # Timestamps
    created_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    resolved_at = db.Column(db.DateTime)
    
    # Intelligence
    threat_indicators = db.Column(db.JSON)  # IoCs, TTPs
    mitre_techniques = db.Column(db.JSON)  # MITRE ATT&CK mapping
    
    # Correlation
    similar_alerts_count = db.Column(db.Integer, default=0)
    parent_incident_id = db.Column(db.Integer, db.ForeignKey('incidents.id'))
    
    def to_dict(self):
        return {
            'id': self.id,
            'title': self.title,
            'severity': self.severity,
            'category': self.category,
            'status': self.status,
            'created_at': self.created_at.isoformat(),
            'event_id': self.event_id
        }

class Incident(db.Model):
    """Security incident"""
    
    __tablename__ = 'incidents'
    
    id = db.Column(db.Integer, primary_key=True)
    
    # Incident Details
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text)
    severity = db.Column(db.String(20), index=True)
    category = db.Column(db.String(50))
    
    # Status & Assignment
    status = db.Column(db.String(20), default='open')  # open, contained, eradicated, recovered
    priority = db.Column(db.Integer, default=3)  # 1=highest, 5=lowest
    assigned_team = db.Column(db.String(100))
    
    # Timeline
    detected_at = db.Column(db.DateTime, default=datetime.utcnow)
    contained_at = db.Column(db.DateTime)
    resolved_at = db.Column(db.DateTime)
    
    # Impact
    affected_systems = db.Column(db.JSON)
    data_compromised = db.Column(db.Boolean, default=False)
    
    # Response
    response_actions = db.Column(db.JSON)  # List of actions taken
    lessons_learned = db.Column(db.Text)
    
    # Relationships
    alerts = db.relationship('Alert', backref='incident', lazy='dynamic')
    
    def to_dict(self):
        return {
            'id': self.id,
            'title': self.title,
            'severity': self.severity,
            'status': self.status,
            'priority': self.priority,
            'detected_at': self.detected_at.isoformat(),
            'alert_count': self.alerts.count()
        }
