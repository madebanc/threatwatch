# Installation Guide

## System Requirements

### Minimum Requirements
- CPU: 2 cores
- RAM: 4 GB
- Storage: 10 GB
- OS: Linux (Ubuntu 20.04+), macOS, or Windows 10+

### Recommended Requirements
- CPU: 4+ cores
- RAM: 8+ GB
- Storage: 20+ GB SSD
- OS: Linux (Ubuntu 22.04+)

## Step-by-Step Installation

### 1. Install System Dependencies

**Ubuntu/Debian:**
```bash
sudo apt update
sudo apt install -y python3.11 python3-pip python3-venv postgresql redis-server
```

**macOS:**
```bash
brew install python@3.11 postgresql redis
```

**Windows:**
- Install Python 3.11+ from python.org
- Install PostgreSQL from postgresql.org
- Install Redis from redis.io/download

### 2. Clone Repository
```bash
git clone https://github.com/madebanc/threatwatch.git
cd threatwatch
```

### 3. Backend Setup
```bash
cd backend
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### 4. Database Configuration

**PostgreSQL:**
```bash
sudo -u postgres psql
CREATE DATABASE threatwatch;
CREATE USER threatwatch WITH PASSWORD 'threatwatch123';
GRANT ALL PRIVILEGES ON DATABASE threatwatch TO threatwatch;
\q
```

Update `backend/config.py`:
```python
SQLALCHEMY_DATABASE_URI = 'postgresql://threatwatch:threatwatch123@localhost/threatwatch'
```

**SQLite (Development):**
```python
SQLALCHEMY_DATABASE_URI = 'sqlite:///threatwatch.db'
```

### 5. Initialize Database
```bash
python3 run.py
# Database tables will be created automatically
```

### 6. Verify Installation
```bash
# Check if services are running
curl http://localhost:5000/health

# Should return: {"status": "healthy", "timestamp": "..."}
```

## Troubleshooting

### Port Already in Use
```bash
# Find process using port 5000
lsof -i :5000
# Kill process
kill -9 <PID>
```

### Database Connection Error
- Verify PostgreSQL is running: `sudo systemctl status postgresql`
- Check credentials in config.py
- Ensure database exists: `psql -U postgres -l`

### Module Import Errors
```bash
# Reinstall dependencies
pip install --upgrade -r requirements.txt
```
