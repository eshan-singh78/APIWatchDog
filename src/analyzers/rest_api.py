"""REST API (v1) analyzer."""

import json
import logging
from typing import Dict, List, Any
from botocore.exceptions import ClientError
from ..utils import is_risky_endpoint, extract_lambda_arn_from_uri, check_lambda_policy_security, check_cors_wildcard

logger = logging.getLogger("APIWatchDog")

class RestApiAnalyzer:
    """Analyzes REST API Gateway (v1) for security issues."""
    
    def __init__(self, client_manager, permission_checker):
        self.client_manager = client_manager
        self.perms = permission_checker.perms
    
    def analyze_rest_api(self, client: Any, api: Dict, region: str, waf_map: Dict) -> List[Dict]:
        """Analyze a single REST API for security issues."""
        findings = []
        api_id = api['id']
        name = api.get('name', 'N/A')
        base = {"region": region, "api_id": api_id, "api_name": name, "api_type": "REST"}

        # Policy Check for Private APIs
        if 'PRIVATE' in api.get('endpointConfiguration', {}).get('types', []):
            findings.extend(self._check_private_policy(api.get('policy'), base))

        # Stages & WAF Analysis
        findings.extend(self._analyze_stages(client, api_id, base, waf_map))
        
        # Resources & Methods Analysis
        findings.extend(self._analyze_resources(client, api_id, base))
        
        return findings
    
    def _check_private_policy(self, policy_str: str, base: Dict) -> List[Dict]:
        """Check private API resource policy for security issues."""
        findings = []
        if not policy_str:
            return [{**base, "risk": "CRITICAL", "endpoint": "Policy", 
                    "finding_details": "Private API has NO resource policy."}]
        
        try:
            policy = json.loads(policy_str)
            for stmt in policy.get('Statement', []):
                if stmt.get('Effect') == 'Allow':
                    princ = stmt.get('Principal', {})
                    # Check for Principal: *
                    if princ == '*' or (isinstance(princ, dict) and princ.get('AWS') == '*'):
                        # Check if conditions restrict VPC
                        cond = stmt.get('Condition', {})
                        if not any(k in str(cond) for k in ['SourceVpc', 'SourceVpce']):
                            findings.append({
                                **base, "risk": "CRITICAL", "endpoint": "Policy", 
                                "finding_details": "Private API Policy allows '*' without VPC condition."
                            })
        except Exception:
            pass
        return findings
    
    def _analyze_stages(self, client, api_id: str, base: Dict, waf_map: Dict) -> List[Dict]:
        """Analyze API stages for security configurations."""
        findings = []
        try:
            stages = client.get_stages(restApiId=api_id).get('item', [])
            
            # Check for zombie API
            if not stages and not client.get_resources(restApiId=api_id, limit=1).get('items'):
                findings.append({
                    **base, "risk": "LOW", "endpoint": "N/A", 
                    "finding_details": "Zombie API: No stages and no resources."
                })

            for stage in stages:
                s_name = stage['stageName']
                arn = f"arn:aws:apigateway:{base['region']}::/restapis/{api_id}/stages/{s_name}"
                
                # WAF Check (O(1) lookup)
                if self.perms['wafv2'] and arn not in waf_map:
                    findings.append({
                        **base, "risk": "MEDIUM", "endpoint": f"Stage: {s_name}", 
                        "finding_details": "Stage not protected by WAFv2."
                    })
                
                # X-Ray Tracing Check
                if not stage.get('tracingEnabled'):
                    findings.append({
                        **base, "risk": "LOW", "endpoint": f"Stage: {s_name}", 
                        "finding_details": "X-Ray tracing disabled."
                    })
        except Exception as e:
            logger.debug(f"Stage check error: {e}")
        
        return findings
    
    def _analyze_resources(self, client, api_id: str, base: Dict) -> List[Dict]:
        """Analyze API resources and methods."""
        findings = []
        try:
            paginator = client.get_paginator('get_resources')
            for page in paginator.paginate(restApiId=api_id):
                for res in page.get('items', []):
                    path = res.get('path', '')
                    for method in res.get('resourceMethods', {}):
                        # Handle OPTIONS method for CORS
                        if method == 'OPTIONS':
                            self._check_cors(client, api_id, res['id'], path, base, findings)
                            continue

                        try:
                            # Get method details
                            meth = client.get_method(restApiId=api_id, resourceId=res['id'], httpMethod=method)
                            
                            # Authentication Check
                            if meth.get('authorizationType') == 'NONE' and not meth.get('apiKeyRequired'):
                                findings.append({
                                    **base, "risk": "CRITICAL", "endpoint": f"{method} {path}", 
                                    "finding_details": "Unauthenticated Endpoint."
                                })

                            # Integration Analysis
                            self._analyze_integration(client, api_id, res['id'], method, path, base, findings)

                        except Exception as e:
                            logger.debug(f"Method check error: {e}")
                            continue
        except Exception as e:
            logger.debug(f"Resource check error: {e}")
        return findings
    
    def _analyze_integration(self, client, api_id: str, res_id: str, method: str, path: str, base: Dict, findings: List):
        """Analyze integration for SSRF, Mock, and Lambda security issues."""
        try:
            integ = client.get_integration(restApiId=api_id, resourceId=res_id, httpMethod=method)
            itype = integ.get('type')
            uri = integ.get('uri', '')

            # MOCK integration check
            if itype == 'MOCK':
                findings.append({
                    **base, "risk": "HIGH", "endpoint": f"{method} {path}", 
                    "finding_details": "MOCK integration in use."
                })

            # SSRF Check for HTTP integrations
            if itype in ['HTTP_PROXY', 'HTTP']:
                if is_risky_endpoint(uri):
                    findings.append({
                        **base, "risk": "HIGH", "endpoint": f"{method} {path}", 
                        "finding_details": f"Potential SSRF: Integration points to internal/local URI ({uri})."
                    })

            # Lambda integration security check
            if self.perms['lambda'] and 'lambda' in uri:
                self._check_lambda_policy(uri, base, f"{method} {path}", findings)

        except Exception as e:
            logger.debug(f"Integration analysis error: {e}")
    
    def _check_lambda_policy(self, uri: str, base: Dict, endpoint: str, findings: List):
        """Check Lambda resource policy for security issues."""
        arn = extract_lambda_arn_from_uri(uri)
        if not arn:
            return
        
        if '${' in arn: 
            findings.append({
                **base, "risk": "LOW", "endpoint": endpoint, 
                "finding_details": "Lambda integration uses Stage Variables. Manual review recommended."
            })
            return

        try:
            lam = self.client_manager.get_client('lambda', base['region'])
            policy_res = lam.get_policy(FunctionName=arn)
            policy_str = policy_res['Policy']
            
            if not check_lambda_policy_security(policy_str):
                findings.append({
                    **base, "risk": "MEDIUM", "endpoint": endpoint, 
                    "finding_details": f"Lambda {arn.split(':')[-1]} policy may be overly permissive (no SourceArn condition found)."
                })

        except ClientError as e:
            # ResourceNotFound means no policy exists (secure by default usually)
            if e.response['Error']['Code'] != 'ResourceNotFoundException':
                logger.warning(f"Lambda check failed: {e}")
    
    def _check_cors(self, client, api_id: str, res_id: str, path: str, base: Dict, findings: List):
        """Check CORS configuration for security issues."""
        try:
            resp = client.get_method_response(
                restApiId=api_id, resourceId=res_id, 
                httpMethod='OPTIONS', statusCode='200'
            )
            headers = resp.get('responseParameters', {})
            
            if check_cors_wildcard(headers):
                findings.append({
                    **base, "risk": "MEDIUM", "endpoint": f"OPTIONS {path}", 
                    "finding_details": "CORS allows '*' origin."
                })
        except Exception:
            pass