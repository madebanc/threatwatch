import pytest
from app import create_app, db

@pytest.fixture
def client():
    app = create_app('development')
    app.config['TESTING'] = True
    app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///:memory:'
    
    with app.test_client() as client:
        with app.app_context():
            db.create_all()
        yield client

def test_health_endpoint(client):
    response = client.get('/health')
    assert response.status_code == 200
    assert b'healthy' in response.data

def test_dashboard_overview(client):
    response = client.get('/api/dashboard/overview')
    assert response.status_code == 200
    data = response.get_json()
    assert 'total_events' in data

def test_event_ingestion(client):
    event_data = {
        'threat_type': 'Port Scan',
        'severity': 'High',
        'source_ip': '192.168.1.100',
        'description': 'Test threat'
    }
    response = client.post('/api/events/ingest', json=event_data)
    assert response.status_code == 201
    assert response.get_json()['success'] == True
