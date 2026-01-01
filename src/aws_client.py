"""AWS client initialization and authentication."""

import boto3
import logging
import sys
from typing import Optional
from botocore.exceptions import ClientError
from .config import BOTO_CONFIG

logger = logging.getLogger("APIWatchDog")

class AWSClientManager:
    """Manages AWS client initialization and authentication."""
    
    def __init__(self, access_key: Optional[str] = None, secret_key: Optional[str] = None, 
                 session_token: Optional[str] = None, profile: Optional[str] = None):
        """Initialize AWS session with provided credentials."""
        self.session = None
        self.account_id = None
        self._initialize_session(access_key, secret_key, session_token, profile)
    
    def _initialize_session(self, access_key: Optional[str], secret_key: Optional[str], 
                          session_token: Optional[str], profile: Optional[str]):
        """Initialize the AWS session."""
        try:
            if profile:
                logger.info(f"Using AWS profile: {profile}")
                self.session = boto3.Session(profile_name=profile)
            elif access_key and secret_key:
                logger.info("Using provided AWS access/secret keys.")
                self.session = boto3.Session(
                    aws_access_key_id=access_key,
                    aws_secret_access_key=secret_key,
                    aws_session_token=session_token
                )
            else:
                logger.info("Using default AWS credentials (environment variables or IAM role).")
                self.session = boto3.Session()
                
            # Verify credentials
            sts_client = self.session.client('sts', config=BOTO_CONFIG)
            identity = sts_client.get_caller_identity()
            self.account_id = identity['Account']
            logger.info(f"Successfully authenticated as: {identity['Arn']}")
            
        except Exception as e:
            print(f"Error initializing AWS session: {e}")
            sys.exit(1)
    
    def get_client(self, service: str, region: str):
        """Get a boto3 client for the specified service and region."""
        return self.session.client(service, region_name=region, config=BOTO_CONFIG)
    
    def get_available_regions(self, service: str = 'apigateway') -> list:
        """Get available regions for a service."""
        try:
            return self.session.get_available_regions(service)
        except Exception as e:
            logger.warning(f"Could not fetch regions dynamically: {e}")
            from .config import DEFAULT_REGIONS
            return DEFAULT_REGIONS