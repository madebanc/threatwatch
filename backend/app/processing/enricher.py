"""
Data Enricher - Add GeoIP and threat intelligence
Developer: OYANOGBEZINA DANIEL
"""

import geoip2.database
import geoip2.errors
import requests
from flask import current_app

class DataEnricher:
    """Enrich events with additional context"""
    
    def __init__(self):
        self.geoip_reader = None
        self._init_geoip()
    
    def _init_geoip(self):
        """Initialize GeoIP database reader"""
        try:
            db_path = current_app.config.get('GEOIP_DATABASE_PATH')
            if db_path:
                self.geoip_reader = geoip2.database.Reader(db_path)
        except Exception as e:
            print(f"GeoIP init failed: {e}")
    
    def enrich(self, event_data):
        """Enrich event with all available data"""
        
        # GeoIP enrichment
        if event_data.get('source_ip'):
            geo_data = self.get_geolocation(event_data['source_ip'])
            event_data.update(geo_data)
            
            # Threat score from reputation
            threat_score = self.get_ip_reputation(event_data['source_ip'])
            event_data['threat_score'] = threat_score
            event_data['is_malicious'] = threat_score > 75
        
        return event_data
    
    def get_geolocation(self, ip_address):
        """Get geolocation for IP address"""
        
        if not self.geoip_reader:
            return {}
        
        try:
            response = self.geoip_reader.city(ip_address)
            return {
                'source_country': response.country.iso_code,
                'source_city': response.city.name,
                'source_latitude': response.location.latitude,
                'source_longitude': response.location.longitude
            }
        except geoip2.errors.AddressNotFoundError:
            return {}
        except Exception as e:
            print(f"GeoIP lookup error: {e}")
            return {}
    
    def get_ip_reputation(self, ip_address):
        """Check IP reputation using AbuseIPDB"""
        
        api_key = current_app.config.get('ABUSEIPDB_API_KEY')
        if not api_key:
            return 0
        
        try:
            url = 'https://api.abuseipdb.com/api/v2/check'
            headers = {
                'Key': api_key,
                'Accept': 'application/json'
            }
            params = {
                'ipAddress': ip_address,
                'maxAgeInDays': '90'
            }
            
            response = requests.get(url, headers=headers, params=params, timeout=5)
            
            if response.status_code == 200:
                data = response.json()
                return data.get('data', {}).get('abuseConfidenceScore', 0)
        
        except Exception as e:
            print(f"IP reputation check failed: {e}")
        
        return 0
