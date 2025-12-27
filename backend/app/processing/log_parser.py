import re
from datetime import datetime
from typing import Dict, List, Optional
import json

class LogParser:
    """
    Universal Log Parser for various log formats
    Supports: Syslog, Apache, Nginx, Windows Event Log, Custom formats
    """
    
    # Regex patterns for different log formats
    PATTERNS = {
        'syslog': r'(?P<timestamp>\w+\s+\d+\s+\d+:\d+:\d+)\s+(?P<hostname>\S+)\s+(?P<process>\S+?)(\[(?P<pid>\d+)\])?:\s+(?P<message>.*)',
        'apache': r'(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<timestamp>[^\]]+)\]\s+"(?P<method>\S+)\s+(?P<path>\S+)\s+(?P<protocol>\S+)"\s+(?P<status>\d+)\s+(?P<size>\S+)',
        'nginx': r'(?P<ip>\S+)\s+-\s+-\s+\[(?P<timestamp>[^\]]+)\]\s+"(?P<method>\S+)\s+(?P<path>\S+)\s+(?P<protocol>\S+)"\s+(?P<status>\d+)\s+(?P<size>\d+)',
        'windows_event': r'(?P<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+(?P<level>\w+)\s+(?P<source>\S+)\s+(?P<event_id>\d+)\s+(?P<message>.*)',
        'firewall': r'(?P<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+(?P<action>\w+)\s+(?P<protocol>\w+)\s+(?P<src_ip>\S+):(?P<src_port>\d+)\s+->\s+(?P<dst_ip>\S+):(?P<dst_port>\d+)',
        'custom_json': r'.*'  # For JSON format logs
    }
    
    # Threat indicators in logs
    THREAT_INDICATORS = {
        'sql_injection': [
            r"(\bunion\b.*\bselect\b)",
            r"(\bor\b.*=.*)",
            r"(\bdrop\b.*\btable\b)",
            r"(--|\#|\/\*)",
            r"(\bexec\b|\bexecute\b).*\("
        ],
        'xss': [
            r"<script[^>]*>.*?</script>",
            r"javascript:",
            r"onerror\s*=",
            r"onload\s*="
        ],
        'path_traversal': [
            r"\.\./",
            r"\.\.\\",
            r"%2e%2e",
            r"etc/passwd"
        ],
        'command_injection': [
            r";\s*(ls|cat|wget|curl|nc|bash|sh)",
            r"\|\s*(ls|cat|wget|curl)",
            r"`.*`",
            r"\$\(.*\)"
        ],
        'brute_force': [
            r"failed.*login",
            r"authentication.*failed",
            r"invalid.*password",
            r"access.*denied"
        ]
    }
    
    @staticmethod
    def parse_log(log_line: str, format_type: str = 'auto') -> Optional[Dict]:
        """
        Parse a log line and extract relevant information
        """
        if format_type == 'auto':
            format_type = LogParser.detect_format(log_line)
        
        if format_type == 'custom_json':
            return LogParser.parse_json_log(log_line)
        
        pattern = LogParser.PATTERNS.get(format_type)
        if not pattern:
            return None
        
        match = re.match(pattern, log_line)
        if not match:
            return None
        
        parsed = match.groupdict()
        parsed['format'] = format_type
        parsed['raw_log'] = log_line
        
        # Detect threats
        parsed['threats_detected'] = LogParser.detect_threats(log_line)
        
        return parsed
    
    @staticmethod
    def detect_format(log_line: str) -> str:
        """
        Auto-detect log format
        """
        if log_line.strip().startswith('{'):
            return 'custom_json'
        
        # Try each pattern
        for format_type, pattern in LogParser.PATTERNS.items():
            if format_type == 'custom_json':
                continue
            if re.match(pattern, log_line):
                return format_type
        
        return 'unknown'
    
    @staticmethod
    def parse_json_log(log_line: str) -> Optional[Dict]:
        """
        Parse JSON formatted logs
        """
        try:
            parsed = json.loads(log_line)
            parsed['format'] = 'custom_json'
            parsed['raw_log'] = log_line
            parsed['threats_detected'] = LogParser.detect_threats(log_line)
            return parsed
        except json.JSONDecodeError:
            return None
    
    @staticmethod
    def detect_threats(log_line: str) -> List[str]:
        """
        Detect potential threats in log line
        """
        threats = []
        
        for threat_type, patterns in LogParser.THREAT_INDICATORS.items():
            for pattern in patterns:
                if re.search(pattern, log_line, re.IGNORECASE):
                    threats.append(threat_type)
                    break
        
        return threats
    
    @staticmethod
    def parse_batch(log_lines: List[str], format_type: str = 'auto') -> List[Dict]:
        """
        Parse multiple log lines
        """
        parsed_logs = []
        
        for line in log_lines:
            parsed = LogParser.parse_log(line.strip(), format_type)
            if parsed:
                parsed_logs.append(parsed)
        
        return parsed_logs
    
    @staticmethod
    def parse_file(file_path: str, format_type: str = 'auto') -> List[Dict]:
        """
        Parse an entire log file
        """
        try:
            with open(file_path, 'r') as f:
                lines = f.readlines()
            return LogParser.parse_batch(lines, format_type)
        except Exception as e:
            print(f"Error parsing file: {e}")
            return []
    
    @staticmethod
    def extract_security_events(parsed_logs: List[Dict]) -> List[Dict]:
        """
        Extract security-relevant events from parsed logs
        """
        security_events = []
        
        for log in parsed_logs:
            if log.get('threats_detected'):
                event = {
                    'timestamp': log.get('timestamp', datetime.utcnow().isoformat()),
                    'source_ip': log.get('ip') or log.get('src_ip'),
                    'threat_types': log.get('threats_detected'),
                    'severity': LogParser.calculate_severity(log.get('threats_detected', [])),
                    'raw_log': log.get('raw_log'),
                    'format': log.get('format')
                }
                security_events.append(event)
        
        return security_events
    
    @staticmethod
    def calculate_severity(threats: List[str]) -> str:
        """
        Calculate severity based on detected threats
        """
        severity_map = {
            'sql_injection': 'Critical',
            'command_injection': 'Critical',
            'xss': 'High',
            'path_traversal': 'High',
            'brute_force': 'Medium'
        }
        
        severities = [severity_map.get(t, 'Low') for t in threats]
        
        if 'Critical' in severities:
            return 'Critical'
        elif 'High' in severities:
            return 'High'
        elif 'Medium' in severities:
            return 'Medium'
        else:
            return 'Low'
    
    @staticmethod
    def generate_summary(parsed_logs: List[Dict]) -> Dict:
        """
        Generate summary statistics from parsed logs
        """
        total_logs = len(parsed_logs)
        threat_counts = {}
        format_counts = {}
        
        for log in parsed_logs:
            # Count threats
            for threat in log.get('threats_detected', []):
                threat_counts[threat] = threat_counts.get(threat, 0) + 1
            
            # Count formats
            fmt = log.get('format', 'unknown')
            format_counts[fmt] = format_counts.get(fmt, 0) + 1
        
        return {
            'total_logs': total_logs,
            'logs_with_threats': sum(1 for log in parsed_logs if log.get('threats_detected')),
            'threat_breakdown': threat_counts,
            'format_breakdown': format_counts,
            'threat_percentage': round(
                (sum(1 for log in parsed_logs if log.get('threats_detected')) / total_logs * 100)
                if total_logs > 0 else 0, 2
            )
        }

# Sample log lines for testing
SAMPLE_LOGS = {
    'syslog': [
        'Dec 25 10:30:45 webserver sshd[12345]: Failed password for invalid user admin from 192.168.1.100 port 22 ssh2',
        'Dec 25 10:31:20 webserver kernel: [UFW BLOCK] IN=eth0 OUT= SRC=185.220.101.50 DST=10.0.0.1'
    ],
    'apache': [
        '192.168.1.50 - - [25/Dec/2024:10:30:45 +0000] "GET /admin.php?id=1 OR 1=1-- HTTP/1.1" 403 1234',
        '10.0.0.100 - - [25/Dec/2024:10:31:10 +0000] "POST /login.php HTTP/1.1" 401 567'
    ],
    'firewall': [
        '2024-12-25 10:30:45 BLOCK TCP 45.33.32.100:54321 -> 192.168.1.10:22',
        '2024-12-25 10:31:00 ALLOW TCP 192.168.1.50:45678 -> 10.0.0.1:443'
    ]
}

# Create processing directory
import os
os.makedirs('app/processing', exist_ok=True)
