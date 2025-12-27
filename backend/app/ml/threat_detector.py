import numpy as np
from datetime import datetime
from app import db
from app.models import MLModel, ThreatLog

class ThreatMLDetector:
    def __init__(self):
        self.model = None
        self.accuracy = 0.0
    
    def train(self, events):
        """Train ML model on threat events"""
        print(f"Training model on {len(events)} samples...")
        
        # Simulate ML training (in production, use sklearn, tensorflow, etc.)
        # Feature engineering
        features = self._extract_features(events)
        
        # Simulate training process
        import time
        time.sleep(2)  # Simulate training time
        
        # Simulate model accuracy
        self.accuracy = round(np.random.uniform(0.85, 0.95), 2)
        
        # Save model info to database
        ml_model = MLModel(
            model_name='ThreatDetector_v1',
            accuracy=self.accuracy,
            training_samples=len(events)
        )
        db.session.add(ml_model)
        db.session.commit()
        
        print(f"Model trained with {self.accuracy*100}% accuracy")
        
        return {
            'accuracy': self.accuracy,
            'samples': len(events),
            'timestamp': datetime.utcnow().isoformat()
        }
    
    def _extract_features(self, events):
        """Extract features from events for ML training"""
        features = []
        for event in events:
            feature_vector = [
                self._encode_threat_type(event.get('threat_type', '')),
                self._encode_severity(event.get('severity', '')),
                float(event.get('confidence', 0.5)),
                int(event.get('blocked', False))
            ]
            features.append(feature_vector)
        return np.array(features)
    
    def _encode_threat_type(self, threat_type):
        threat_map = {
            'Port Scan': 1, 'SQL Injection': 2, 'XSS Attack': 3,
            'DDoS': 4, 'Brute Force': 5, 'Malware': 6
        }
        return threat_map.get(threat_type, 0)
    
    def _encode_severity(self, severity):
        severity_map = {'Low': 1, 'Medium': 2, 'High': 3, 'Critical': 4}
        return severity_map.get(severity, 0)
    
    def predict(self, event_data):
        """Predict threat level for new event"""
        # Simulate prediction
        confidence = np.random.uniform(0.7, 0.98)
        is_threat = confidence > 0.8
        
        return {
            'is_threat': is_threat,
            'confidence': round(confidence, 2),
            'severity': 'High' if is_threat else 'Low'
        }
