"""
Sample Data Generator for Testing
Developer: OYANOGBEZINA DANIEL
"""

import requests
import random
import time
from datetime import datetime, timedelta

# Sample log templates
LOG_TEMPLATES = [
    # SSH Login attempts
    "Dec 19 10:30:45 server sshd[1234]: Accepted password for {user} from {ip} port 22 ssh2",
    "Dec 19 10:31:12 server sshd[1235]: Failed password for {user} from {ip} port 22 ssh2",
    "Dec 19 10:32:05 server sshd[1236]: Failed password for invalid user {user} from {ip} port 22",
    
    # Apache logs
    '{ip} - - [19/Dec/2025:10:30:45 +0000] "GET /admin HTTP/1.1" 401 512',
    '{ip} - - [19/Dec/2025:10:30:46 +0000] "POST /login HTTP/1.1" 200 1234',
    '{ip} - - [19/Dec/2025:10:30:47 +0000] "GET /api/users HTTP/1.1" 403 256',
    
    # Sudo failures
    "Dec 19 10:33:15 server sudo: authentication failure; logname={user} uid=1001",
]

# Sample IPs (mix of normal and malicious)
NORMAL_IPS = ['192.168.1.100', '10.0.0.50', '172.16.0.10']
SUSPICIOUS_IPS = ['185.220.101.{}'.format(i) for i in range(1, 20)]  # Known Tor exit nodes
MALICIOUS_IPS = ['45.142.120.{}'.format(i) for i in range(1, 10)]  # Known malicious

USERS = ['admin', 'root', 'user', 'test', 'ubuntu', 'john', 'invalid']

def generate_log():
    """Generate a random log entry"""
    template = random.choice(LOG_TEMPLATES)
    
    # Choose IP based on probability (80% normal, 15% suspicious, 5% malicious)
    rand = random.random()
    if rand < 0.80:
        ip = random.choice(NORMAL_IPS)
    elif rand < 0.95:
        ip = random.choice(SUSPICIOUS_IPS)
    else:
        ip = random.choice(MALICIOUS_IPS)
    
    user = random.choice(USERS)
    
    return template.format(ip=ip, user=user)

def send_log(log):
    """Send log to ThreatWatch"""
    try:
        response = requests.post(
            'http://localhost:5000/api/events/ingest',
            json={'raw_log': log},
            timeout=5
        )
        if response.status_code == 201:
            print(f"✓ Sent: {log[:80]}...")
        else:
            print(f"✗ Failed: {response.status_code}")
    except Exception as e:
        print(f"✗ Error: {e}")

def generate_continuous_data(events_per_minute=10):
    """Generate continuous stream of events"""
    print(f"""
    ╔════════════════════════════════════════════════════════╗
    ║         ThreatWatch Sample Data Generator             ║
    ║         Developer: OYANOGBEZINA DANIEL                ║
    ╚════════════════════════════════════════════════════════╝
    
    📊 Generating {events_per_minute} events per minute
    🌐 Target: http://localhost:5000
    ⏸️  Press CTRL+C to stop
    """)
    
    interval = 60 / events_per_minute  # seconds between events
    
    try:
        while True:
            log = generate_log()
            send_log(log)
            time.sleep(interval)
    except KeyboardInterrupt:
        print("\n\n✓ Stopped generating data")

def generate_batch(count=100):
    """Generate a batch of events"""
    print(f"Generating {count} sample events...")
    
    for i in range(count):
        log = generate_log()
        send_log(log)
        
        if (i + 1) % 10 == 0:
            print(f"Progress: {i + 1}/{count}")
        
        time.sleep(0.1)  # Small delay to avoid overwhelming
    
    print(f"\n✓ Generated {count} events")

if __name__ == '__main__':
    import sys
    
    if len(sys.argv) > 1:
        if sys.argv[1] == 'continuous':
            rate = int(sys.argv[2]) if len(sys.argv) > 2 else 10
            generate_continuous_data(rate)
        elif sys.argv[1] == 'batch':
            count = int(sys.argv[2]) if len(sys.argv) > 2 else 100
            generate_batch(count)
    else:
        print("Usage:")
        print("  python generate_sample_data.py continuous [events_per_minute]")
        print("  python generate_sample_data.py batch [count]")
        print("\nExample:")
        print("  python generate_sample_data.py continuous 20")
        print("  python generate_sample_data.py batch 500")
