import ipinfo
import requests
from django.conf import settings
from django.core.cache import cache
import json

class IPInfoService:
    def __init__(self):
        self.access_token = getattr(settings, 'IPINFO_ACCESS_TOKEN', None)
        self.handler = ipinfo.getHandler(self.access_token) if self.access_token else None
    
    def get_ip_details(self, ip_address):
        """
        Get detailed information about an IP address from ipinfo.io
        Returns dict with IP details or None if failed
        """
        # Cache key for IP details (cache for 1 hour)
        cache_key = f'ip_details_{ip_address}'
        cached_data = cache.get(cache_key)
        
        if cached_data:
            return cached_data
        
        try:
            if self.handler:
                # Using ipinfo python library with token
                details = self.handler.getDetails(ip_address)
                ip_data = details.all
            else:
                # Fallback to free API (no token, limited)
                response = requests.get(f'https://ipinfo.io/{ip_address}/json', timeout=5)
                if response.status_code == 200:
                    ip_data = response.json()
                else:
                    ip_data = self._get_basic_ip_info(ip_address)
            
            # Standardize the response format
            formatted_data = self._format_ip_data(ip_data, ip_address)
            
            # Cache the result for 1 hour
            cache.set(cache_key, formatted_data, 3600)
            
            return formatted_data
            
        except Exception as e:
            print(f"Error fetching IP details for {ip_address}: {e}")
            return self._get_basic_ip_info(ip_address)
    
    def _get_basic_ip_info(self, ip_address):
        """Fallback method to get basic IP information"""
        return {
            'ip': ip_address,
            'city': 'Unknown',
            'region': 'Unknown',
            'country': 'Unknown',
            'org': 'Unknown',
            'timezone': 'Unknown',
            'location': 'Unknown, Unknown',
            'error': 'Could not fetch detailed IP information'
        }
    
    def _format_ip_data(self, ip_data, original_ip):
        """Format IP data into a consistent structure"""
        return {
            'ip': ip_data.get('ip', original_ip),
            'city': ip_data.get('city', 'Unknown'),
            'region': ip_data.get('region', 'Unknown'),
            'country': ip_data.get('country', 'Unknown'),
            'country_name': self._get_country_name(ip_data.get('country')),
            'org': ip_data.get('org', ip_data.get('isp', 'Unknown')),
            'timezone': ip_data.get('timezone', 'Unknown'),
            'location': f"{ip_data.get('loc', 'Unknown, Unknown')}",
            'postal': ip_data.get('postal', 'Unknown'),
            'hostname': ip_data.get('hostname', 'Unknown'),
            'coordinates': ip_data.get('loc', 'Unknown'),
            'is_bogon': ip_data.get('bogon', False),
            'is_private': self._is_private_ip(original_ip),
        }
    
    def _get_country_name(self, country_code):
        """Convert country code to country name"""
        country_map = {
            'US': 'United States', 'GB': 'United Kingdom', 'CA': 'Canada',
            'AU': 'Australia', 'DE': 'Germany', 'FR': 'France', 'JP': 'Japan',
            'IN': 'India', 'CN': 'China', 'BR': 'Brazil', 'RU': 'Russia',
            # Add more country codes as needed
        }
        return country_map.get(country_code, country_code or 'Unknown')
    
    def _is_private_ip(self, ip_address):
        """Check if IP address is private/internal"""
        private_ranges = [
            '10.', '192.168.', '172.16.', '172.17.', '172.18.', '172.19.',
            '172.20.', '172.21.', '172.22.', '172.23.', '172.24.', '172.25.',
            '172.26.', '172.27.', '172.28.', '172.29.', '172.30.', '172.31.',
            '127.', '169.254.'
        ]
        return any(ip_address.startswith(prefix) for prefix in private_ranges)
    
    def get_ip_summary(self, ip_address):
        """Get a formatted summary string for IP details"""
        details = self.get_ip_details(ip_address)
        
        if details.get('error'):
            return f"IP: {ip_address} (Details unavailable)"
        
        summary_parts = []
        summary_parts.append(f"IP: {details['ip']}")
        
        if details['city'] != 'Unknown' and details['region'] != 'Unknown':
            summary_parts.append(f"Location: {details['city']}, {details['region']}")
        elif details['country_name'] != 'Unknown':
            summary_parts.append(f"Country: {details['country_name']}")
        
        if details['org'] != 'Unknown':
            # Shorten organization name if too long
            org = details['org']
            if len(org) > 30:
                org = org[:27] + '...'
            summary_parts.append(f"ISP: {org}")
        
        if details['is_private']:
            summary_parts.append("Type: Private/Internal IP")
        elif details['is_bogon']:
            summary_parts.append("Type: Bogon IP (Reserved)")
        
        return " | ".join(summary_parts)

# Create a global instance
ip_info_service = IPInfoService()