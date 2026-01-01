"""HTTP API (v2) analyzer."""

import logging
from typing import Dict, List, Any

logger = logging.getLogger("APIWatchDog")

class HttpApiAnalyzer:
    """Analyzes HTTP API Gateway (v2) for security issues."""
    
    def __init__(self, client_manager, permission_checker):
        self.client_manager = client_manager
        self.perms = permission_checker.perms
    
    def analyze_http_api(self, client: Any, api: Dict, region: str, waf_map: Dict) -> List[Dict]:
        """Analyze a single HTTP API for security issues."""
        findings = []
        api_id = api['ApiId']
        name = api.get('Name', 'N/A')
        base = {"region": region, "api_id": api_id, "api_name": name, "api_type": "HTTP"}
        
        try:
            # Analyze routes for authentication
            findings.extend(self._analyze_routes(client, api_id, base))
            
            # Analyze stages and WAF protection
            findings.extend(self._analyze_stages(client, api_id, base, waf_map))
            
        except Exception as e:
            logger.debug(f"HTTP API analysis error: {e}")
        
        return findings
    
    def _analyze_routes(self, client, api_id: str, base: Dict) -> List[Dict]:
        """Analyze HTTP API routes for authentication issues."""
        findings = []
        try:
            paginator = client.get_paginator('get_routes')
            for page in paginator.paginate(ApiId=api_id):
                for route in page['Items']:
                    if route.get('AuthorizationType') == 'NONE':
                        # Default route is more critical
                        risk = "CRITICAL" if route['RouteKey'] == '$default' else "HIGH"
                        findings.append({
                            **base, "risk": risk, "endpoint": route['RouteKey'], 
                            "finding_details": "No Authentication."
                        })
        except Exception as e:
            logger.debug(f"Route analysis error: {e}")
        
        return findings
    
    def _analyze_stages(self, client, api_id: str, base: Dict, waf_map: Dict) -> List[Dict]:
        """Analyze HTTP API stages for WAF protection."""
        findings = []
        try:
            stages = client.get_stages(ApiId=api_id).get('Items', [])
            for stage in stages:
                s_name = stage['StageName']
                arn = f"arn:aws:apigateway:{base['region']}::/apis/{api_id}/stages/{s_name}"
                
                # WAF protection check
                if self.perms['wafv2'] and arn not in waf_map:
                    findings.append({
                        **base, "risk": "MEDIUM", "endpoint": f"Stage: {s_name}", 
                        "finding_details": "No WAFv2 protection."
                    })
        except Exception as e:
            logger.debug(f"Stage analysis error: {e}")
        
        return findings