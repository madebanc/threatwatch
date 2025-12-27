"""
Events API
Developer: OYANOGBEZINA DANIEL
"""

from flask import Blueprint, jsonify, request
from app import db, socketio
from app.models.event import SecurityEvent
from app.processing.parser import LogParser
from app.processing.enricher import DataEnricher
from app.processing.ml_detector import AnomalyDetector
from datetime import datetime, timedelta

events_bp = Blueprint('events', __name__)

# Initialize processors
parser = LogParser()
enricher = DataEnricher()
detector = AnomalyDetector('backend/ml_models/anomaly_model.pkl')

@events_bp.route('/ingest', methods=['POST'])
def ingest_event():
    """Ingest and process security event"""
    
    data = request.get_json()
    raw_log = data.get('raw_log')
    
    if not raw_log:
        return jsonify({'error': 'No log data provided'}), 400
    
    # Parse log
    event_data = parser.parse(raw_log)
    
    # Enrich with GeoIP and threat intel
    event_data = enricher.enrich(event_data)
    
    # ML anomaly detection
    if detector.is_trained:
        anomaly_result = detector.predict(event_data)
        event_data.update(anomaly_result)
    
    # Save to database
    event = SecurityEvent(**event_data)
    db.session.add(event)
    db.session.commit()
    
    # Emit real-time update via WebSocket
    socketio.emit('new_event', event.to_dict(), broadcast=True)
    
    # Check if alert should be generated
    if event.is_malicious or event.is_anomaly or event.severity in ['high', 'critical']:
        _generate_alert(event)
    
    return jsonify(event.to_dict()), 201

def _generate_alert(event):
    """Generate alert for suspicious event"""
    from app.models.alert import Alert
    
    alert = Alert(
        event_id=event.id,
        title=f"{event.event_type.upper()}: Suspicious activity from {event.source_ip}",
        description=f"Event detected with threat score {event.threat_score}",
        severity=event.severity,
        category='intrusion' if event.is_malicious else 'anomaly'
    )
    
    db.session.add(alert)
    db.session.commit()
    
    # Emit alert via WebSocket
    socketio.emit('new_alert', alert.to_dict(), broadcast=True)

@events_bp.route('/recent', methods=['GET'])
def get_recent_events():
    """Get recent security events"""
    
    limit = request.args.get('limit', 100, type=int)
    severity = request.args.get('severity')
    
    query = SecurityEvent.query.order_by(SecurityEvent.timestamp.desc())
    
    if severity:
        query = query.filter_by(severity=severity)
    
    events = query.limit(limit).all()
    
    return jsonify([e.to_dict() for e in events]), 200

@events_bp.route('/stats', methods=['GET'])
def get_event_stats():
    """Get event statistics"""
    
    # Last 24 hours
    since = datetime.utcnow() - timedelta(hours=24)
    
    total = SecurityEvent.query.filter(SecurityEvent.timestamp >= since).count()
    critical = SecurityEvent.query.filter(
        SecurityEvent.timestamp >= since,
        SecurityEvent.severity == 'critical'
    ).count()
    malicious = SecurityEvent.query.filter(
        SecurityEvent.timestamp >= since,
        SecurityEvent.is_malicious == True
    ).count()
    anomalies = SecurityEvent.query.filter(
        SecurityEvent.timestamp >= since,
        SecurityEvent.is_anomaly == True
    ).count()
    
    return jsonify({
        'total_events': total,
        'critical_events': critical,
        'malicious_events': malicious,
        'anomalies': anomalies
    }), 200

@events_bp.route('/train-ml', methods=['POST'])
def train_ml_model():
    """Train ML model on historical data"""
    
    # Get events from last 7 days for training
    since = datetime.utcnow() - timedelta(days=7)
    events = SecurityEvent.query.filter(SecurityEvent.timestamp >= since).all()
    
    if len(events) < 100:
        return jsonify({'error': 'Not enough data (need 100+ events)'}), 400
    
    # Convert to dict for training
    events_data = [e.to_dict() for e in events]
    
    success = detector.train(events_data)
    
    if success:
        return jsonify({'message': f'Model trained on {len(events)} events'}), 200
    else:
        return jsonify({'error': 'Training failed'}), 500
