from flask import jsonify, request, current_app
from app import db, socketio
from app.models import ThreatLog, Alert, Incident, MLModel
from app.utils.data_generator import ThreatDataGenerator
from app.ml.threat_detector import ThreatMLDetector
from datetime import datetime, timedelta
from sqlalchemy import func
import threading

# Initialize ML detector
ml_detector = ThreatMLDetector()

@current_app.route('/')
def index():
    return jsonify({
        'status': 'online',
        'message': 'ThreatWatch API is running',
        'version': '1.0.0',
        'endpoints': {
            'events': '/api/events/*',
            'dashboard': '/api/dashboard/*',
            'alerts': '/api/alerts/*'
        }
    })

@current_app.route('/health')
def health():
    return jsonify({'status': 'healthy', 'timestamp': datetime.utcnow().isoformat()})

# ============= EVENT ENDPOINTS =============

@current_app.route('/api/events/ingest', methods=['POST'])
def ingest_event():
    """Ingest a security event"""
    data = request.get_json()
    
    threat_log = ThreatLog(
        threat_type=data.get('threat_type'),
        severity=data.get('severity'),
        source_ip=data.get('source_ip'),
        destination_ip=data.get('destination_ip'),
        country=data.get('country'),
        description=data.get('description'),
        blocked=data.get('blocked', False),
        confidence=data.get('confidence', 0.5)
    )
    
    db.session.add(threat_log)
    db.session.commit()
    
    # Emit to WebSocket
    socketio.emit('new_threat', threat_log.to_dict())
    
    return jsonify({
        'success': True,
        'event_id': threat_log.id,
        'message': 'Event ingested successfully'
    }), 201

@current_app.route('/api/events/recent', methods=['GET'])
def get_recent_events():
    """Get recent security events"""
    limit = request.args.get('limit', 50, type=int)
    events = ThreatLog.query.order_by(ThreatLog.timestamp.desc()).limit(limit).all()
    
    return jsonify({
        'count': len(events),
        'events': [event.to_dict() for event in events]
    })

@current_app.route('/api/events/stats', methods=['GET'])
def get_event_stats():
    """Get event statistics"""
    total_events = ThreatLog.query.count()
    
    # Severity breakdown
    severity_stats = db.session.query(
        ThreatLog.severity,
        func.count(ThreatLog.id)
    ).group_by(ThreatLog.severity).all()
    
    # Threat type breakdown
    threat_type_stats = db.session.query(
        ThreatLog.threat_type,
        func.count(ThreatLog.id)
    ).group_by(ThreatLog.threat_type).all()
    
    return jsonify({
        'total_events': total_events,
        'severity_distribution': dict(severity_stats),
        'threat_types': dict(threat_type_stats),
        'blocked_count': ThreatLog.query.filter_by(blocked=True).count()
    })

@current_app.route('/api/events/train-ml', methods=['POST'])
def train_ml_model():
    """Train ML model on existing data"""
    # Get training data
    events = ThreatLog.query.all()
    event_data = [event.to_dict() for event in events]
    
    if len(event_data) < 10:
        return jsonify({
            'success': False,
            'message': 'Not enough data to train model (minimum 10 samples)'
        }), 400
    
    # Train model
    result = ml_detector.train(event_data)
    
    return jsonify({
        'success': True,
        'model_accuracy': result['accuracy'],
        'training_samples': result['samples'],
        'trained_at': result['timestamp']
    })

# ============= DASHBOARD ENDPOINTS =============

@current_app.route('/api/dashboard/overview', methods=['GET'])
def get_dashboard_overview():
    """Get dashboard overview statistics"""
    now = datetime.utcnow()
    last_24h = now - timedelta(hours=24)
    
    total_events = ThreatLog.query.count()
    recent_events = ThreatLog.query.filter(ThreatLog.timestamp >= last_24h).count()
    critical_threats = ThreatLog.query.filter_by(severity='Critical').count()
    blocked_threats = ThreatLog.query.filter_by(blocked=True).count()
    
    return jsonify({
        'total_events': total_events,
        'events_last_24h': recent_events,
        'critical_threats': critical_threats,
        'blocked_threats': blocked_threats,
        'block_rate': round((blocked_threats / total_events * 100) if total_events > 0 else 0, 2)
    })

@current_app.route('/api/dashboard/timeline', methods=['GET'])
def get_timeline():
    """Get event timeline data"""
    hours = request.args.get('hours', 24, type=int)
    now = datetime.utcnow()
    start_time = now - timedelta(hours=hours)
    
    events = ThreatLog.query.filter(ThreatLog.timestamp >= start_time).all()
    
    # Group by hour
    timeline = {}
    for event in events:
        hour_key = event.timestamp.strftime('%Y-%m-%d %H:00')
        if hour_key not in timeline:
            timeline[hour_key] = {'count': 0, 'severity': {}}
        
        timeline[hour_key]['count'] += 1
        
        if event.severity not in timeline[hour_key]['severity']:
            timeline[hour_key]['severity'][event.severity] = 0
        timeline[hour_key]['severity'][event.severity] += 1
    
    return jsonify({
        'timeline': timeline,
        'total_events': len(events)
    })

@current_app.route('/api/dashboard/severity-distribution', methods=['GET'])
def get_severity_distribution():
    """Get severity distribution"""
    severity_stats = db.session.query(
        ThreatLog.severity,
        func.count(ThreatLog.id)
    ).group_by(ThreatLog.severity).all()

