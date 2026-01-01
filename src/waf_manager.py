"""WAF (Web Application Firewall) management and analysis."""

import logging
from typing import Dict

logger = logging.getLogger("APIWatchDog")

class WAFManager:
    """Manages WAF-related operations and analysis."""
    
    def __init__(self, client_manager, permission_checker):
        self.client_manager = client_manager
        self.perms = permission_checker.perms
    
    def build_waf_map(self, region: str) -> Dict[str, str]:
        """
        Pre-fetches all WebACL associations for the region to avoid N+1 throttling.
        Returns: { ResourceArn: WebACLArn }
        """
        waf_map = {}
        if not self.perms['wafv2']:
            return waf_map

        try:
            waf_client = self.client_manager.get_client('wafv2', region)
            paginator = waf_client.get_paginator('list_web_acls')
            
            # 1. Get all WebACLs
            web_acls = []
            for page in paginator.paginate(Scope='REGIONAL'):
                web_acls.extend(page.get('WebACLs', []))

            # 2. For each WebACL, get its resources
            # Note: This is still O(W) where W is num_acls, but better than O(Stages)
            for acl in web_acls:
                acl_arn = acl['ARN']
                try:
                    res = waf_client.list_resources_for_web_acl(
                        WebACLArn=acl_arn, ResourceType='API_GATEWAY_STAGE'
                    )
                    for resource_arn in res.get('ResourceArns', []):
                        waf_map[resource_arn] = acl_arn
                except Exception as e:
                    logger.debug(f"[{region}] Failed to list resources for ACL {acl_arn}: {e}")
                    continue
                    
        except Exception as e:
            logger.warning(f"[{region}] Failed to build WAF map: {e}")
            
        return waf_map