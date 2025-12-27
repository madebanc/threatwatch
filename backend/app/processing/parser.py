"""
Log Parser - Normalizes various log formats
Developer: OYANOGBEZINA DANIEL
"""

import re
from datetime import datetime
import json

class LogParser:
    """Parse and normalize security logs"""
    
    # Common log patterns
    PATTERNS = {
        'ssh_login': re.compile(
            r'(?P<timestamp>\w+\s+\d+\s+\d+:\d+:\d+).*sshd.*'
            r'(?P<action>Accepted|Failed)\s+\w+\s+for\s+(?P<user>\S+)\s+'
            r'from\s+(?P<ip>\d+\.\d+\.\d+\.\d+)'
        ),
        'apache_access': re.compile(
            r'(?P<ip>\d+\.\d+\.\d+\.\d+).*\[(?P<timestamp>[^\]]+)\]\s+'
            r'"(?P<method>\w+)\s+(?P<path>\S+).*"\s+(?P<status>\d+)'
        ),
        'failed_sudo': re.compile(
            r'(?P<timestamp>\w+\s+\d+\s+\d+:\d+:\d+).*sudo.*'
            r'authentication failure.*user=(?P<user>\S+)'
        ),
    }
    
    @staticmethod
    def parse(raw_log):
        """Parse raw log entry"""
        
        # Try each pattern
        for log_type, pattern in LogParser.PATTERNS.items():
            match = pattern.search(raw_log)
            if match:
                return LogParser._normalize(log_type, match.groupdict(), raw_log)
        
        # If no pattern matches, create generic event
        return LogParser._generic_parse(raw_log)
    
    @staticmethod
    def _normalize(log_type, data, raw_log):
        """Normalize parsed data to standard format"""
        
        event = {
            'raw_log': raw_log,
            'event_type': log_type,
            'timestamp': LogParser._parse_timestamp(data.get('timestamp')),
            'source_ip': data.get('ip'),
            'username': data.get('user'),
            'action': LogParser._determine_action(log_type, data),
            'severity': LogParser._determine_severity(log_type, data),
            'normalized_data': data
        }
        
        return event
    
    @staticmethod
    def _parse_timestamp(timestamp_str):
        """Parse various timestamp formats"""
        if not timestamp_str:
            return datetime.utcnow()
        
        # Try common formats
        formats = [
            '%b %d %H:%M:%S',  # Dec 19 10:30:45
            '%d/%b/%Y:%H:%M:%S',  # 19/Dec/2025:10:30:45
        ]
        
        for fmt in formats:
            try:
                dt = datetime.strptime(timestamp_str, fmt)
                # Add current year if not present
                if dt.year == 1900:
                    dt = dt.replace(year=datetime.now().year)
                return dt
            except ValueError:
                continue
        
        return datetime.utcnow()
    
    @staticmethod
    def _determine_action(log_type, data):
        """Determine action (success/failure/blocked)"""
        
        if 'action' in data:
            if data['action'].lower() in ['accepted', 'success']:
                return 'success'
            elif data['action'].lower() in ['failed', 'failure', 'denied']:
                return 'failure'
        
        if 'status' in data:
            status = int(data['status'])
            if status < 400:
                return 'success'
            elif status < 500:
                return 'failure'
            else:
                return 'error'
        
        return 'unknown'
    
    @staticmethod
    def _determine_severity(log_type, data):
        """Determine event severity"""
        
        action = LogParser._determine_action(log_type, data)
        
        # Failed authentication attempts are medium severity
        if log_type in ['ssh_login', 'failed_sudo'] and action == 'failure':
            return 'medium'
        
        # Successful logins are info
        if action == 'success':
            return 'info'
        
        # Default
        return 'low'
    
    @staticmethod
    def _generic_parse(raw_log):
        """Generic parser for unrecognized formats"""
        
        # Extract IP addresses
        ip_pattern = r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b'
        ips = re.findall(ip_pattern, raw_log)
        
        return {
            'raw_log': raw_log,
            'event_type': 'generic',
            'timestamp': datetime.utcnow(),
            'source_ip': ips[0] if ips else None,
            'action': 'unknown',
            'severity': 'info',
            'normalized_data': {'raw': raw_log}
        }
