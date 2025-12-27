"""
Dashboard API - Real-time SOC metrics
Developer: OYANOGBEZINA DANIEL
"""

from flask import Blueprint, jsonify, request
from app import db
from app.models.event import SecurityEvent
from app.models.alert import Alert, Incident
from datetime import datetime, timedelta
from sqlalchemy import func

dashboard_bp = Blueprint('dashboard', __name__)

@dashboard_bp.route('/overview', methods=['GET'])
def get_overview():
    """Get dashboard overview statistics"""
    
    # Time range (default: last 24 hours)
    hours = request.args.get('hours', 24, type=int)
    since = datetime.utcnow() - timedelta(hours=hours)
    
    # Event statistics
    total_events = SecurityEvent.query.filter(SecurityEvent.timestamp >= since).count()
    
    critical_events = SecurityEvent.query.filter(
        SecurityEvent.timestamp >= since,
        SecurityEvent.severity == 'critical'
    ).count()
    
    high_events = SecurityEvent.query.filter(
        SecurityEvent.timestamp >= since,
        SecurityEvent.severity == 'high'
    ).count()
    
    malicious_count = SecurityEvent.query.filter(
        SecurityEvent.timestamp >= since,
        SecurityEvent.is_malicious == True
    ).count()
    
    anomaly_count = SecurityEvent.query.filter(
        SecurityEvent.timestamp >= since,
        SecurityEvent.is_anomaly == True
    ).count()
    
    # Alert statistics
    open_alerts = Alert.query.filter(
        Alert.created_at >= since,
        Alert.status == 'open'
    ).count()
    
    # Incident statistics
    active_incidents = Incident.query.filter(
        Incident.status.in_(['open', 'investigating'])
    ).count()
    
    # Top source IPs
    top_ips = db.session.query(
        SecurityEvent.source_ip,
        func.count(SecurityEvent.id).label('count')
    ).filter(
        SecurityEvent.timestamp >= since,
        SecurityEvent.source_ip.isnot(None)
    ).group_by(
        SecurityEvent.source_ip
    ).order_by(
        func.count(SecurityEvent.id).desc()
    ).limit(10).all()
    
    return jsonify({
        'time_range_hours': hours,
        'events': {
            'total': total_events,
            'critical': critical_events,
            'high': high_events,
            'malicious': malicious_count,
            'anomalies': anomaly_count
        },
        'alerts': {
            'open': open_alerts
        },
        'incidents': {
            'active': active_incidents
        },
        'top_source_ips': [
            {'ip': ip, 'count': count} for ip, count in top_ips
        ]
    }), 200

@dashboard_bp.route('/timeline', methods=['GET'])
def get_timeline():
    """Get event timeline for charts"""
    
    hours = request.args.get('hours', 24, type=int)
    interval = request.args.get('interval', 60, type=int)  # minutes
    
    since = datetime.utcnow() - timedelta(hours=hours)
    
    # Query events grouped by time intervals
    timeline_data = []
    current_time = since
    
    while current_time < datetime.utcnow():
        next_time = current_time + timedelta(minutes=interval)
        
        count = SecurityEvent.query.filter(
            SecurityEvent.timestamp >= current_time,
            SecurityEvent.timestamp < next_time
        ).count()
        
        critical_count = SecurityEvent.query.filter(
            SecurityEvent.timestamp >= current_time,
            SecurityEvent.timestamp < next_time,
            SecurityEvent.severity == 'critical'
        ).count()
        
        timeline_data.append({
            'timestamp': current_time.isoformat(),
            'total': count,
            'critical': critical_count
        })
        
        current_time = next_time
    
    return jsonify(timeline_data), 200

@dashboard_bp.route('/severity-distribution', methods=['GET'])
def get_severity_distribution():
    """Get event distribution by severity"""
    
    hours = request.args.get('hours', 24, type=int)
    since = datetime.utcnow() - timedelta(hours=hours)
    
    distribution = db.session.query(
        SecurityEvent.severity,
        func.count(SecurityEvent.id).label('count')
    ).filter(
        SecurityEvent.timestamp >= since
    ).group_by(
        SecurityEvent.severity
    ).all()
    
    return jsonify([
        {'severity': severity, 'count': count}
        for severity, count in distribution
    ]), 200

@dashboard_bp.route('/geo-map', methods=['GET'])
def get_geo_map_data():
    """Get geolocation data for map visualization"""
    
    hours = request.args.get('hours', 24, type=int)
    since = datetime.utcnow() - timedelta(hours=hours)
    
    # Get events with geolocation data
    events = SecurityEvent.query.filter(
        SecurityEvent.timestamp >= since,
        SecurityEvent.source_country.isnot(None)
    ).limit(1000).all()
    
    # Group by country
    country_counts = {}
    event_locations = []
    
    for event in events:
        # Count by country
        country = event.source_country
        if country:
            country_counts[country] = country_counts.get(country, 0) + 1
        
        # Add to locations (for markers)
        if event.source_ip:
            event_locations.append({
                'ip': event.source_ip,
                'country': event.source_country,
                'city': event.source_city,
                'severity': event.severity,
                'is_malicious': event.is_malicious
            })
    
    return jsonify({
        'country_counts': country_counts,
        'locations': event_locations[:100]  # Limit for performance
    }), 200
