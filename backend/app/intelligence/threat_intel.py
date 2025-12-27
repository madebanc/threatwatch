import requests
from datetime import datetime, timedelta
from app import db
from app.models import ThreatLog
import json

class ThreatIntelligence:
    """
    Threat Intelligence Integration
    Integrates with external threat feeds and enriches event data
    """
    
    # Known malicious IP ranges (example data)
    KNOWN_MALICIOUS_IPS = {
        '45.33.32': {'type': 'Botnet', 'severity': 'High', 'source': 'Spamhaus'},
        '185.220.101': {'type': 'Tor Exit Node', 'severity': 'Medium', 'source': 'TorProject'},
        '198.51.100': {'type': 'Scanning Network', 'severity': 'High', 'source': 'AbuseIPDB'}
    }
    
    # Threat signatures
    THREAT_SIGNATURES = {
        'port_scan': {
            'pattern': 'Multiple port access attempts',
            'indicators': ['rapid_connections', 'sequential_ports'],
            'severity': 'Medium'
        },
        'sql_injection': {
            'pattern': 'SQL syntax in requests',
            'indicators': ['union_select', 'drop_table', 'or_1=1'],
            'severity': 'High'
        },
        'brute_force': {
            'pattern': 'Repeated authentication failures',
            'indicators': ['multiple_login_attempts', 'dictionary_attack'],
            'severity': 'High'
        },
        'ddos': {
            'pattern': 'Abnormal traffic volume',
            'indicators': ['high_request_rate', 'distributed_sources'],
            'severity': 'Critical'
        }
    }
    
    # MITRE ATT&CK Framework mappings
    MITRE_ATTACK_MAPPING = {
        'Port Scan': {
            'tactic': 'Discovery',
            'technique': 'T1046',
            'technique_name': 'Network Service Scanning'
        },
        'SQL Injection': {
            'tactic': 'Initial Access',
            'technique': 'T1190',
            'technique_name': 'Exploit Public-Facing Application'
        },
        'Brute Force': {
            'tactic': 'Credential Access',
            'technique': 'T1110',
            'technique_name': 'Brute Force'
        },
        'DDoS': {
            'tactic': 'Impact',
            'technique': 'T1498',
            'technique_name': 'Network Denial of Service'
        },
        'Malware': {
            'tactic': 'Execution',
            'technique': 'T1204',
            'technique_name': 'User Execution'
        },
        'Data Exfiltration': {
            'tactic': 'Exfiltration',
            'technique': 'T1041',
            'technique_name': 'Exfiltration Over C2 Channel'
        }
    }
    
    @staticmethod
    def enrich_threat_data(threat_event):
        """
        Enrich threat event with intelligence data
        """
        enriched = threat_event.copy()
        
        # Check against known malicious IPs
        source_ip = threat_event.get('source_ip', '')
        ip_prefix = '.'.join(source_ip.split('.')[:3])
        
        if ip_prefix in ThreatIntelligence.KNOWN_MALICIOUS_IPS:
            mal_info = ThreatIntelligence.KNOWN_MALICIOUS_IPS[ip_prefix]
            enriched['threat_intel'] = {
                'is_known_malicious': True,
                'malicious_type': mal_info['type'],
                'intel_source': mal_info['source'],
                'reputation_score': 0.9
            }
        else:
            enriched['threat_intel'] = {
                'is_known_malicious': False,
                'reputation_score': 0.5
            }
        
        # Add MITRE ATT&CK mapping
        threat_type = threat_event.get('threat_type', '')
        if threat_type in ThreatIntelligence.MITRE_ATTACK_MAPPING:
            enriched['mitre_attack'] = ThreatIntelligence.MITRE_ATTACK_MAPPING[threat_type]
        
        # Add threat signature matching
        enriched['signatures_matched'] = ThreatIntelligence.match_signatures(threat_event)
        
        return enriched
    
    @staticmethod
    def match_signatures(threat_event):
        """
        Match threat event against known signatures
        """
        matched = []
        threat_type = threat_event.get('threat_type', '').lower().replace(' ', '_')
        
        if threat_type in ThreatIntelligence.THREAT_SIGNATURES:
            signature = ThreatIntelligence.THREAT_SIGNATURES[threat_type]
            matched.append({
                'signature_name': threat_type,
                'pattern': signature['pattern'],
                'severity': signature['severity']
            })
        
        return matched
    
    @staticmethod
    def get_threat_reputation(ip_address):
        """
        Get IP reputation score (0-1, where 1 is most malicious)
        In production, this would query external APIs like AbuseIPDB, VirusTotal, etc.
        """
        ip_prefix = '.'.join(ip_address.split('.')[:3])
        
        if ip_prefix in ThreatIntelligence.KNOWN_MALICIOUS_IPS:
            return 0.9
        
        # Simulate reputation lookup
        import random
        return round(random.uniform(0.1, 0.5), 2)
    
    @staticmethod
    def analyze_threat_trends():
        """
        Analyze threat trends over time
        """
        now = datetime.utcnow()
        last_24h = now - timedelta(hours=24)
        last_week = now - timedelta(days=7)
        
        # Get recent threats
        recent_threats = ThreatLog.query.filter(
            ThreatLog.timestamp >= last_24h
        ).all()
        
        weekly_threats = ThreatLog.query.filter(
            ThreatLog.timestamp >= last_week
        ).all()
        
        # Calculate trends
        threat_types_24h = {}
        threat_types_week = {}
        
        for threat in recent_threats:
            threat_types_24h[threat.threat_type] = threat_types_24h.get(threat.threat_type, 0) + 1
        
        for threat in weekly_threats:
            threat_types_week[threat.threat_type] = threat_types_week.get(threat.threat_type, 0) + 1
        
        # Identify emerging threats
        emerging = []
        for threat_type, count_24h in threat_types_24h.items():
            weekly_avg = threat_types_week.get(threat_type, 0) / 7
            if count_24h > weekly_avg * 2:  # 2x increase
                emerging.append({
                    'threat_type': threat_type,
                    'count_24h': count_24h,
                    'weekly_average': round(weekly_avg, 2),
                    'increase_percentage': round(((count_24h - weekly_avg) / weekly_avg * 100), 2) if weekly_avg > 0 else 0
                })
        
        return {
            'total_24h': len(recent_threats),
            'total_week': len(weekly_threats),
            'threat_types_24h': threat_types_24h,
            'emerging_threats': emerging,
            'trend': 'increasing' if len(recent_threats) > len(weekly_threats) / 7 else 'decreasing'
        }
    
    @staticmethod
    def generate_threat_report(threat_id):
        """
        Generate detailed threat intelligence report
        """
        threat = ThreatLog.query.get(threat_id)
        if not threat:
            return None
        
        enriched = ThreatIntelligence.enrich_threat_data(threat.to_dict())
        
        report = {
            'threat_id': threat.id,
            'timestamp': threat.timestamp.isoformat(),
            'threat_summary': {
                'type': threat.threat_type,
                'severity': threat.severity,
                'source_ip': threat.source_ip,
                'destination_ip': threat.destination_ip,
                'country': threat.country
            },
            'intelligence': enriched.get('threat_intel', {}),
            'mitre_attack': enriched.get('mitre_attack', {}),
            'signatures': enriched.get('signatures_matched', []),
            'reputation': ThreatIntelligence.get_threat_reputation(threat.source_ip),
            'recommendations': ThreatIntelligence.get_recommendations(threat)
        }
        
        return report
    
    @staticmethod
    def get_recommendations(threat):
        """
        Get remediation recommendations based on threat type
        """
        recommendations = {
            'Port Scan': [
                'Implement rate limiting on network services',
                'Configure firewall to block scanning sources',
                'Enable intrusion detection system (IDS)',
                'Monitor for unusual port access patterns'
            ],
            'SQL Injection': [
                'Use parameterized queries',
                'Implement input validation and sanitization',
                'Apply least privilege principle to database users',
                'Keep database software up to date',
                'Enable WAF (Web Application Firewall)'
            ],
            'Brute Force': [
                'Implement account lockout policies',
                'Use multi-factor authentication (MFA)',
                'Monitor for repeated authentication failures',
                'Block source IP after threshold violations',
                'Use CAPTCHA for login attempts'
            ],
            'DDoS': [
                'Enable DDoS protection service',
                'Implement rate limiting',
                'Use CDN for traffic distribution',
                'Configure auto-scaling',
                'Block malicious traffic at network edge'
            ],
            'Malware': [
                'Isolate infected systems',
                'Run full antivirus scan',
                'Check for lateral movement',
                'Review and patch vulnerabilities',
                'Implement application whitelisting'
            ]
        }
        
        return recommendations.get(threat.threat_type, ['Contact security team for analysis'])

# Create intelligence directory
import os
os.makedirs('app/intelligence', exist_ok=True)
