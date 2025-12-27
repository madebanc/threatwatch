from datetime import datetime
from app import db

class ThreatLog(db.Model):
    __tablename__ = 'threat_logs'
    
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    threat_type = db.Column(db.String(100), nullable=False)
    severity = db.Column(db.String(20), nullable=False)
    source_ip = db.Column(db.String(45), nullable=False)
    destination_ip = db.Column(db.String(45))
    country = db.Column(db.String(10))
    description = db.Column(db.Text)
    blocked = db.Column(db.Boolean, default=False)
    confidence = db.Column(db.Float)
    
    def to_dict(self):
        return {
            'id': self.id,
            'timestamp': self.timestamp.isoformat(),
            'threat_type': self.threat_type,
            'severity': self.severity,
            'source_ip': self.source_ip,
            'destination_ip': self.destination_ip,
            'country': self.country,
            'description': self.description,
            'blocked': self.blocked,
            'confidence': self.confidence
        }

class Alert(db.Model):
    __tablename__ = 'alerts'
    
    id = db.Column(db.Integer, primary_key=True)
    threat_log_id = db.Column(db.Integer, db.ForeignKey('threat_logs.id'))
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    status = db.Column(db.String(20), default='open')  # open, investigating, resolved
    assigned_to = db.Column(db.String(100))
    notes = db.Column(db.Text)
    
    def to_dict(self):
        return {
            'id': self.id,
            'threat_log_id': self.threat_log_id,
            'timestamp': self.timestamp.isoformat(),
            'status': self.status,
            'assigned_to': self.assigned_to,
            'notes': self.notes
        }

class Incident(db.Model):
    __tablename__ = 'incidents'
    
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text)
    severity = db.Column(db.String(20))
    status = db.Column(db.String(20), default='open')
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    resolved_at = db.Column(db.DateTime)
    
    def to_dict(self):
        return {
            'id': self.id,
            'title': self.title,
            'description': self.description,
            'severity': self.severity,
            'status': self.status,
            'created_at': self.created_at.isoformat(),
            'resolved_at': self.resolved_at.isoformat() if self.resolved_at else None
        }

class MLModel(db.Model):
    __tablename__ = 'ml_models'
    
    id = db.Column(db.Integer, primary_key=True)
    model_name = db.Column(db.String(100))
    accuracy = db.Column(db.Float)
    trained_at = db.Column(db.DateTime, default=datetime.utcnow)
    training_samples = db.Column(db.Integer)
    
    def to_dict(self):
        return {
            'id': self.id,
            'model_name': self.model_name,
            'accuracy': self.accuracy,
            'trained_at': self.trained_at.isoformat(),
            'training_samples': self.training_samples
        }
