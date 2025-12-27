from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from flask_socketio import SocketIO
import os
import sys

db = SQLAlchemy()
socketio = SocketIO()

def create_app(config_name='development'):
    app = Flask(__name__)
    
    # Add parent directory to path to import config
    sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
    
    # Load configuration
    from config import config
    app.config.from_object(config[config_name])
    
    # Initialize extensions
    db.init_app(app)
    
    # Initialize SocketIO with proper configuration
    socketio.init_app(
        app, 
        cors_allowed_origins="*",
        async_mode='eventlet',
        message_queue=app.config.get('SOCKETIO_MESSAGE_QUEUE', None)
    )
    
    # Import and register within app context
    with app.app_context():
        try:
            from . import routes
            from . import models
            
            # Create database tables
            db.create_all()
            print("✓ Database tables created successfully")
        except Exception as e:
            print(f"⚠ Warning during initialization: {e}")
    
    return app
