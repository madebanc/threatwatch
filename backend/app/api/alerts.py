"""
Alerts API
Developer: OYANOGBEZINA DANIEL
"""

from flask import Blueprint, jsonify, request
from app import db, socketio
from app.models.alert import Alert, Incident
from datetime import datetime

alerts_bp = Blueprint('alerts', __name__)

@alerts_bp.route('/', methods=['GET'])
def get_alerts():
    """Get alerts with filtering"""
    
    status = request.args.get('status')
    severity = request.args.get('severity')
    limit = request.args.get('limit', 50, type=int)
    
    query = Alert.query.order_by(Alert.created_at.desc())
    
    if status:
        query = query.filter_by(status=status)
    if severity:
        query = query.filter_by(severity=severity)
    
    alerts = query.limit(limit).all()
    
    return jsonify([a.to_dict() for a in alerts]), 200

@alerts_bp.route('/<int:alert_id>', methods=['PATCH'])
def update_alert(alert_id):
    """Update alert status"""
    
    alert = Alert.query.get_or_404(alert_id)
    data = request.get_json()
    
    if 'status' in data:
        alert.status = data['status']
        
        if data['status'] == 'resolved':
            alert.resolved_at = datetime.utcnow()
    
    if 'assigned_to' in data:
        alert.assigned_to = data['assigned_to']
    
    db.session.commit()
    
    # Emit update via WebSocket
    socketio.emit('alert_updated', alert.to_dict(), broadcast=True)
    
    return jsonify(alert.to_dict()), 200

@alerts_bp.route('/incidents', methods=['POST'])
def create_incident():
    """Create security incident from alerts"""
    
    data = request.get_json()
    
    incident = Incident(
        title=data.get('title'),
        description=data.get('description'),
        severity=data.get('severity', 'medium'),
        category=data.get('category'),
        priority=data.get('priority', 3)
    )
    
    db.session.add(incident)
    db.session.commit()
    
    # Link alerts to incident if provided
    alert_ids = data.get('alert_ids', [])
    if alert_ids:
        Alert.query.filter(Alert.id.in_(alert_ids)).update(
            {'parent_incident_id': incident.id},
            synchronize_session=False
        )
        db.session.commit()
    
    socketio.emit('new_incident', incident.to_dict(), broadcast=True)
    
    return jsonify(incident.to_dict()), 201

@alerts_bp.route('/incidents', methods=['GET'])
def get_incidents():
    """Get active incidents"""
    
    status = request.args.get('status')
    
    query = Incident.query.order_by(Incident.detected_at.desc())
    
    if status:
        query = query.filter_by(status=status)
    
    incidents = query.limit(50).all()
    
    return jsonify([i.to_dict() for i in incidents]), 200
