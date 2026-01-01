"""Main scanner orchestration."""

import logging
import threading
from typing import List, Dict, Any, Optional
from concurrent.futures import ThreadPoolExecutor, as_completed

from .aws_client import AWSClientManager
from .permissions import PermissionChecker
from .waf_manager import WAFManager
from .analyzers.rest_api import RestApiAnalyzer
from .analyzers.http_api import HttpApiAnalyzer
from .analyzers.infrastructure import InfrastructureAnalyzer

logger = logging.getLogger("APIWatchDog")

class APIGatewayScanner:
    """Main scanner class that orchestrates all security analysis."""
    
    def __init__(self, access_key: Optional[str] = None, secret_key: Optional[str] = None, 
                 session_token: Optional[str] = None, profile: Optional[str] = None):
        """Initialize the scanner with AWS credentials."""
        self.results: List[Dict[str, Any]] = []
        self.results_lock = threading.Lock()
        
        # Initialize components
        self.client_manager = AWSClientManager(access_key, secret_key, session_token, profile)
        self.permission_checker = PermissionChecker(self.client_manager)
        self.waf_manager = WAFManager(self.client_manager, self.permission_checker)
        
        # Initialize analyzers
        self.rest_analyzer = RestApiAnalyzer(self.client_manager, self.permission_checker)
        self.http_analyzer = HttpApiAnalyzer(self.client_manager, self.permission_checker)
        self.infra_analyzer = InfrastructureAnalyzer(self.client_manager, self.permission_checker)
    
    def check_permissions(self) -> bool:
        """Check required permissions."""
        return self.permission_checker.check_permissions()
    
    def scan_regions(self, regions: List[str]) -> List[Dict[str, Any]]:
        """Scan multiple regions for API Gateway security issues."""
        if 'all' in regions:
            regions = self.client_manager.get_available_regions()

        logger.info(f"Scanning {len(regions)} region(s)...")

        # Global Shield Check (Once)
        shield_findings = self.infra_analyzer.check_shield_advanced()
        with self.results_lock:
            self.results.extend(shield_findings)

        # Scan regions in parallel
        with ThreadPoolExecutor(max_workers=10) as executor:
            futures = {executor.submit(self.scan_region, region): region for region in regions}
            
            for future in as_completed(futures):
                try:
                    region_results = future.result()
                    with self.results_lock:
                        self.results.extend(region_results)
                except Exception as e:
                    logger.error(f"Region scan failed: {e}")
        
        return self.results
    
    def scan_region(self, region: str) -> List[Dict[str, Any]]:
        """Scan a single region for API Gateway security issues."""
        logger.info(f"Scanning {region}")
        findings = []
        
        try:
            # Pre-fetch WAF map for optimization
            waf_map = self.waf_manager.build_waf_map(region)

            # Scan REST APIs (v1)
            if self.permission_checker.perms['apigateway']:
                findings.extend(self._scan_rest_apis(region, waf_map))
                
                # Infrastructure components for REST APIs
                apigw_client = self.client_manager.get_client('apigateway', region)
                findings.extend(self.infra_analyzer.analyze_custom_domains_v1(apigw_client, region))
                findings.extend(self.infra_analyzer.analyze_api_keys(apigw_client, region))

            # Scan HTTP APIs (v2)
            if self.permission_checker.perms['apigatewayv2']:
                findings.extend(self._scan_http_apis(region, waf_map))

            # Scan VPC Endpoints
            findings.extend(self.infra_analyzer.analyze_vpc_endpoints(region))

        except Exception as e:
            logger.error(f"[{region}] Scan failed: {e}")
            
        return findings
    
    def _scan_rest_apis(self, region: str, waf_map: Dict) -> List[Dict]:
        """Scan REST APIs in a region."""
        findings = []
        try:
            apigw = self.client_manager.get_client('apigateway', region)
            paginator = apigw.get_paginator('get_rest_apis')
            
            for page in paginator.paginate(PaginationConfig={'PageSize': 50}):
                for api in page.get('items', []):
                    api_findings = self.rest_analyzer.analyze_rest_api(apigw, api, region, waf_map)
                    findings.extend(api_findings)
        except Exception as e:
            logger.error(f"REST API scan failed in {region}: {e}")
        
        return findings
    
    def _scan_http_apis(self, region: str, waf_map: Dict) -> List[Dict]:
        """Scan HTTP APIs in a region."""
        findings = []
        try:
            apigwv2 = self.client_manager.get_client('apigatewayv2', region)
            paginator = apigwv2.get_paginator('get_apis')
            
            for page in paginator.paginate(PaginationConfig={'PageSize': 50}):
                for api in page.get('Items', []):
                    api_findings = self.http_analyzer.analyze_http_api(apigwv2, api, region, waf_map)
                    findings.extend(api_findings)
        except Exception as e:
            logger.error(f"HTTP API scan failed in {region}: {e}")
        
        return findings