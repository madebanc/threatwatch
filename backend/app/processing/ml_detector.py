"""
ML-Based Anomaly Detection
Developer: OYANOGBEZINA DANIEL
"""

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
import pickle
import os

class AnomalyDetector:
    """Machine learning anomaly detection"""
    
    def __init__(self, model_path=None):
        self.model = None
        self.scaler = StandardScaler()
        self.model_path = model_path
        self.is_trained = False
        
        if model_path and os.path.exists(model_path):
            self.load_model()
    
    def extract_features(self, event):
        """Extract numerical features from event"""
        
        features = []
        
        # Time-based features
        if event.get('timestamp'):
            hour = event['timestamp'].hour
            day_of_week = event['timestamp'].weekday()
            features.extend([hour, day_of_week])
        else:
            features.extend([0, 0])
        
        # IP-based features (convert to numerical)
        if event.get('source_ip'):
            ip_parts = event['source_ip'].split('.')
            features.extend([int(p) for p in ip_parts])
        else:
            features.extend([0, 0, 0, 0])
        
        # Port
        features.append(event.get('source_port', 0))
        
        # Categorical features (one-hot encoded)
        event_types = ['ssh_login', 'apache_access', 'failed_sudo', 'generic']
        event_type_encoding = [1 if event.get('event_type') == t else 0 for t in event_types]
        features.extend(event_type_encoding)
        
        actions = ['success', 'failure', 'error', 'unknown']
        action_encoding = [1 if event.get('action') == a else 0 for a in actions]
        features.extend(action_encoding)
        
        # Threat score
        features.append(event.get('threat_score', 0))
        
        return np.array(features).reshape(1, -1)
    
    def train(self, events_data):
        """Train anomaly detection model"""
        
        if len(events_data) < 100:
            print("Not enough data to train (need at least 100 events)")
            return False
        
        # Extract features
        X = np.vstack([self.extract_features(e) for e in events_data])
        
        # Normalize
        X_scaled = self.scaler.fit_transform(X)
        
        # Train Isolation Forest
        self.model = IsolationForest(
            contamination=0.1,  # Expect 10% anomalies
            random_state=42,
            n_estimators=100
        )
        self.model.fit(X_scaled)
        self.is_trained = True
        
        print(f"Model trained on {len(events_data)} events")
        
        # Save model
        if self.model_path:
            self.save_model()
        
        return True
    
    def predict(self, event):
        """Predict if event is anomalous"""
        
        if not self.is_trained:
            return {'is_anomaly': False, 'anomaly_score': 0.0}
        
        # Extract and scale features
        features = self.extract_features(event)
        features_scaled = self.scaler.transform(features)
        
        # Predict (-1 = anomaly, 1 = normal)
        prediction = self.model.predict(features_scaled)[0]
        
        # Get anomaly score (more negative = more anomalous)
        score = self.model.score_samples(features_scaled)[0]
        
        # Normalize score to 0-1 range (higher = more anomalous)
        anomaly_score = 1.0 / (1.0 + np.exp(score))
        
        return {
            'is_anomaly': prediction == -1,
            'anomaly_score': float(anomaly_score)
        }
    
    def save_model(self):
        """Save trained model to disk"""
        if not self.is_trained:
            return
        
        model_data = {
            'model': self.model,
            'scaler': self.scaler
        }
        
        os.makedirs(os.path.dirname(self.model_path), exist_ok=True)
        with open(self.model_path, 'wb') as f:
            pickle.dump(model_data, f)
        
        print(f"Model saved to {self.model_path}")
    
    def load_model(self):
        """Load trained model from disk"""
        try:
            with open(self.model_path, 'rb') as f:
                model_data = pickle.load(f)
            
            self.model = model_data['model']
            self.scaler = model_data['scaler']
            self.is_trained = True
            
            print(f"Model loaded from {self.model_path}")
            return True
        
        except Exception as e:
            print(f"Failed to load model: {e}")
            return False
