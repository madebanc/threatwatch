"""
ThreatWatch Application Runner
Developer: OYANOGBEZINA DANIEL
"""

from app import create_app, socketio
import os

app = create_app(os.getenv('FLASK_ENV', 'development'))

if __name__ == '__main__':
    print("""
        ====================================
        ThreatWatch - SOC Dashboard
        Developer: OYANOGBEZINA DANIEL
        ====================================
        
        Real-time Security Operations Center
        Dashboard: http://localhost:5000
        WebSocket: Enabled
        ML Anomaly Detection: Ready
        
        Press CTRL+C to stop
        ====================================
    """)
    
    # Ensure app context for any initialization
    with app.app_context():
        # Import db to trigger any model loading
        from app import db
        db.create_all()
    
    socketio.run(app, host='0.0.0.0', port=5000, debug=True)
