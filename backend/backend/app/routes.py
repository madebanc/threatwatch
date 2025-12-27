from flask import jsonify, current_app as app
from app import socketio

@app.route('/')
def index():
    return jsonify({
        'status': 'online',
        'message': 'ThreatWatch API is running',
        'version': '1.0.0'
    })

@app.route('/api/health')
def health():
    return jsonify({'status': 'healthy'})

@socketio.on('connect')
def handle_connect():
    print('Client connected')

@socketio.on('disconnect')
def handle_disconnect():
    print('Client disconnected')
