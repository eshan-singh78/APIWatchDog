"""Infrastructure components analyzer (domains, keys, VPC endpoints, etc.)."""

import json
import logging
from datetime import datetime, timezone
from typing import Dict, List, Any
from ..utils import check_policy_allows_wildcard_principal

logger = logging.getLogger("APIWatchDog")

class InfrastructureAnalyzer:
    """Analyzes infrastructure components like custom domains, API keys, and VPC endpoints."""
    
    def __init__(self, client_manager, permission_checker):
        self.client_manager = client_manager
        self.perms = permission_checker.perms
    
    def analyze_custom_domains_v1(self, client, region: str) -> List[Dict]:
        """Analyze custom domains for security configurations."""
        findings = []
        try:
            paginator = client.get_paginator('get_domain_names')
            for page in paginator.paginate():
                for domain in page.get('items', []):
                    name = domain['domainName']
                    
                    # Check for weak TLS policy
                    if domain.get('securityPolicy') == 'TLS_1_0':
                        findings.append({
                            "region": region, "api_id": "N/A", "api_name": name, 
                            "api_type": "Domain", "risk": "MEDIUM", "endpoint": name, 
                            "finding_details": "Weak TLS 1.0 policy."
                        })
        except Exception as e:
            logger.debug(f"Domain analysis error: {e}")
        
        return findings
    
    def analyze_api_keys(self, client, region: str) -> List[Dict]:
        """Analyze API keys for rotation and age issues."""
        findings = []
        try:
            paginator = client.get_paginator('get_api_keys')
            for page in paginator.paginate(includeValues=False):
                for key in page.get('items', []):
                    created = key.get('createdDate')
                    if created:
                        # Fix timezone aware comparison
                        if created.tzinfo is None:
                            created = created.replace(tzinfo=timezone.utc)
                        
                        # Check if key is older than 90 days
                        if (datetime.now(timezone.utc) - created).days > 90:
                            findings.append({
                                "region": region, "api_id": "N/A", 
                                "api_name": key.get('name', 'N/A'), "api_type": "Key", 
                                "risk": "LOW", "endpoint": key['id'], 
                                "finding_details": "Old API Key (>90 days)."
                            })
        except Exception as e:
            logger.debug(f"API Key analysis error: {e}")
        
        return findings
    
    def analyze_vpc_endpoints(self, region: str) -> List[Dict]:
        """Analyze VPC endpoints for API Gateway."""
        findings = []
        if not self.perms['ec2']:
            return findings
        
        try:
            ec2 = self.client_manager.get_client('ec2', region)
            resp = ec2.describe_vpc_endpoints(
                Filters=[{
                    'Name': 'service-name', 
                    'Values': [f'com.amazonaws.{region}.execute-api']
                }]
            )
            
            for vpce in resp.get('VpcEndpoints', []):
                vpce_id = vpce['VpcEndpointId']
                policy_str = vpce.get('PolicyDocument')
                
                if not policy_str:
                    findings.append({
                        "region": region, "api_id": "N/A", "api_name": vpce_id, 
                        "api_type": "VPCE", "risk": "MEDIUM", "endpoint": "Policy", 
                        "finding_details": "VPC Endpoint policy is missing (default allows all)."
                    })
                    continue
                
                # Check for overly permissive policy
                if check_policy_allows_wildcard_principal(policy_str):
                    findings.append({
                        "region": region, "api_id": "N/A", "api_name": vpce_id, 
                        "api_type": "VPCE", "risk": "MEDIUM", "endpoint": "Policy", 
                        "finding_details": "VPC Endpoint policy appears permissive (*)."
                    })
                    
        except Exception as e:
            logger.debug(f"VPCE analysis error: {e}")
        
        return findings
    
    def check_shield_advanced(self) -> List[Dict]:
        """Check if AWS Shield Advanced is enabled."""
        findings = []
        if not self.perms['shield']:
            return findings
        
        try:
            shield = self.client_manager.get_client('shield', 'us-east-1')
            sub = shield.describe_subscription()
            if sub.get('Subscription', {}).get('SubscriptionState') == 'ACTIVE':
                findings.append({
                    "region": "Global", "api_id": "N/A", "api_name": "Shield Advanced",
                    "api_type": "Account", "endpoint": "N/A", "risk": "INFO",
                    "finding_details": "AWS Shield Advanced is ACTIVE."
                })
        except Exception as e:
            logger.debug(f"Shield check failed: {e}")
        
        return findings