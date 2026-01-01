"""Permission checking functionality."""

import logging
from botocore.exceptions import ClientError
from .aws_client import AWSClientManager

logger = logging.getLogger("APIWatchDog")

class PermissionChecker:
    """Checks AWS IAM permissions for various services."""
    
    def __init__(self, client_manager: AWSClientManager):
        self.client_manager = client_manager
        self.perms = {
            'apigateway': False,
            'apigatewayv2': False,
            'lambda': False,
            'ec2': False,
            'wafv2': False,
            'shield': False
        }
    
    def check_permissions(self) -> bool:
        """
        Verifies IAM permissions and sets capability flags (Soft Fail).
        Returns False only if critical API Gateway permissions are missing.
        """
        logger.info("Verifying permissions...")
        
        # Map service key to a specific check call (service, region, func, kwargs)
        checks = {
            'apigateway': ('apigateway', 'us-east-1', 'get_rest_apis', {'limit': 1}),
            'apigatewayv2': ('apigatewayv2', 'us-east-1', 'get_apis', {'MaxResults': '1'}),
            'lambda': ('lambda', 'us-east-1', 'list_functions', {'MaxItems': 1}),
            'ec2': ('ec2', 'us-east-1', 'describe_vpc_endpoints', {'MaxResults': 1}),
            'wafv2': ('wafv2', 'us-east-1', 'list_web_acls', {'Scope': 'REGIONAL', 'Limit': 1}),
            'shield': ('shield', 'us-east-1', 'describe_subscription', {})
        }

        for key, (svc, region, func, kwargs) in checks.items():
            try:
                client = self.client_manager.get_client(svc, region)
                getattr(client, func)(**kwargs)
                self.perms[key] = True
            except ClientError as e:
                code = e.response['Error']['Code']
                # ResourceNotFound is fine (service works, just empty/wrong ID)
                if code in ['ResourceNotFoundException', 'WAFInvalidParameterException']:
                    self.perms[key] = True
                elif code == 'AccessDeniedException':
                    logger.warning(f"Missing permission for {svc}:{func}. Related scans will be skipped.")
                else:
                    logger.warning(f"Error checking {svc}:{func}: {e}. Assuming permission missing.")
            except Exception as e:
                logger.warning(f"Error checking {svc}:{func}: {e}")

        # Critical failure only if we can't scan API Gateway itself
        if not self.perms['apigateway'] and not self.perms['apigatewayv2']:
            print("Fatal Error: Missing permissions for apigateway:GetRestApis OR apigatewayv2:GetApis.")
            return False
            
        return True