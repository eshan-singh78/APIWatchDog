"""Configuration and constants for APIWatchDog scanner."""

from botocore.config import Config

# Boto3 configuration with timeouts and retries
BOTO_CONFIG = Config(
    connect_timeout=5,
    read_timeout=10,
    retries={'max_attempts': 3}
)

# Risk level colors for display
RISK_COLORS = {
    "CRITICAL": "red",
    "HIGH": "orange1", 
    "MEDIUM": "yellow",
    "LOW": "blue",
    "INFO": "green"
}

# Risk level priority for sorting
RISK_PRIORITY = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

# Default regions fallback
DEFAULT_REGIONS = [
    "us-east-1", "us-east-2", "us-west-1", "us-west-2",
    "eu-west-1", "eu-central-1", "ap-southeast-1", "ap-northeast-1"
]