import os
import requests
import re

def extract_normalized_ip(alert_log):
    common_ip_keys = [
        "source_ip", "IpAddress", "src_ip", "src", "SourceIp", 
        "src_ip_addr", "client_ip", "c-ip", "sourceAddress", "srcAddress"
    ]
    for key in common_ip_keys:
        if key in alert_log and alert_log[key]:
            val = str(alert_log[key]).strip()
            if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', val):
                return val
    for key, value in alert_log.items():
        if isinstance(value, dict):
            nested_ip = extract_normalized_ip(value)
            if nested_ip:
                return nested_ip
    return "Unknown"

def enrich_ip_data(alert_log):
    ip_address = extract_normalized_ip(alert_log)
    if ip_address == "Unknown":
        return {"status": "Missing or unmapped IP telemetry fields, bypassing threat registry lookup."}

    api_key = os.environ.get("ABUSEIPDB_API_KEY")
    if not api_key:
        return {"status": "AbuseIPDB API key environment variable missing, bypassing lookup enrichment."}
        
    if ip_address.startswith("10.") or ip_address.startswith("192.168.") or ip_address.startswith("172.16.") or ip_address.startswith("127."):
        return {"status": f"Internal private network space [{ip_address}], bypassing external database tracking."}

    url = "https://api.abuseipdb.com/api/v2/check"
    querystring = {'ipAddress': ip_address, 'maxAgeInDays': '90'}
    headers = {'Accept': 'application/json', 'Key': api_key}
    
    try:
        response = requests.request(method='GET', url=url, headers=headers, params=querystring, timeout=3)
        if response.status_code == 200:
            data = response.json().get('data', {})
            return {
                "discovered_ip": ip_address,
                "abuse_score": f"{data.get('abuseConfidenceScore')}%",
                "total_reports": data.get('totalReports'),
                "country": data.get('countryName'),
                "isp": data.get('isp'),
                "usage_type": data.get('usageType')
            }
        return {"status": f"Threat feed offline or limits exceeded for IP: {ip_address}."}
    except Exception:
        return {"status": f"Network isolation node active: Proceeding with core forensic triage for {ip_address}."}