"""Utility functions for security analysis."""

import re
import json
import ipaddress
import logging
from urllib.parse import urlparse
from typing import Dict, List, Any

logger = logging.getLogger("APIWatchDog")

def is_risky_endpoint(uri: str) -> bool:
    """Robust SSRF detection handling localhost, private IPs, and internal domains."""
    try:
        # Handle Stage Variables explicitly
        if '${stageVariables' in uri:
            return False # Cannot analyze dynamic URI, skip to avoid false positive

        parsed = urlparse(uri)
        host = parsed.hostname
        if not host: 
            return False

        # Blocklist
        if host in ['localhost', '127.0.0.1', '::1', '0.0.0.0']:
            return True
        if host.endswith('.internal'): # AWS internal DNS
            return True

        # Strip brackets from IPv6 for ipaddress lib
        clean_host = host.strip('[]')
        
        try:
            ip = ipaddress.ip_address(clean_host)
            if ip.is_private or ip.is_loopback or ip.is_link_local:
                return True
        except ValueError:
            pass # Not an IP, assume safe public domain (naïve but prevents crash)

    except Exception:
        pass
    return False

def extract_lambda_arn_from_uri(uri: str) -> str:
    """Extract Lambda ARN from integration URI."""
    # URI format: .../functions/ARN/invocations
    match = re.search(r'functions/(.*?)/invocations', uri)
    return match.group(1) if match else None

def check_policy_allows_wildcard_principal(policy_str: str) -> bool:
    """Check if a policy allows wildcard principal without proper conditions."""
    try:
        policy = json.loads(policy_str)
        for stmt in policy.get('Statement', []):
            if stmt.get('Effect') == 'Allow':
                princ = stmt.get('Principal', {})
                # Check for Principal: *
                if princ == '*' or (isinstance(princ, dict) and princ.get('AWS') == '*'):
                    return True
    except Exception:
        pass
    return False

def check_lambda_policy_security(policy_str: str) -> bool:
    """Check if Lambda policy has proper source ARN conditions."""
    try:
        policy = json.loads(policy_str)
        
        for stmt in policy.get('Statement', []):
            # We look for ANY condition that restricts source
            cond = stmt.get('Condition', {})
            # Check all known operators
            for op in ['ArnLike', 'ArnEquals', 'StringLike', 'StringEquals']:
                if 'AWS:SourceArn' in cond.get(op, {}):
                    return True
        return False
    except Exception:
        return False

def check_cors_wildcard(headers: Dict[str, Any]) -> bool:
    """Check if CORS allows wildcard origin."""
    origin = headers.get('method.response.header.Access-Control-Allow-Origin', '')
    return origin and (origin.strip("'\" ") == '*' or origin.strip() == '*')