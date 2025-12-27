'EOF'
from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from flask_socketio import SocketIO
import os

db = SQLAlchemy()
socketio = SocketIO()

def create_app(config_name='development'):
    app = Flask(__name__)
    
    # Simple inline config - no external file needed
    app.config['SECRET_KEY'] = 'dev-secret-key'
    app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///threatwatch.db'
    app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
    app.config['DEBUG'] = True
    
    # Initialize extensions
    db.init_app(app)
    socketio.init_app(app, cors_allowed_origins="*")
    
    # Create tables
    with app.app_context():
        try:
            from . import routes, models
            db.create_all()
            print("✓ Database initialized")
        except Exception as e:
            print(f"Note: {e}")
    
    return app
