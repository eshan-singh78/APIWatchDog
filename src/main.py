#!/usr/bin/env python3
"""
APIWatchDog: AWS API Gateway Security Scanner

Main entry point for the modularized API Gateway scanner.
"""

import argparse
import logging
import sys

from .scanner import APIGatewayScanner
from .output import OutputManager

def setup_logging(verbose: bool = False):
    """Configure logging for the application."""
    level = logging.INFO if verbose else logging.WARNING
    logging.basicConfig(
        level=level,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )

def parse_arguments():
    """Parse command line arguments."""
    parser = argparse.ArgumentParser(
        description="APIWatchDog: AWS API Gateway Security Scanner"
    )
    parser.add_argument(
        '--region', nargs='+', default=['all'],
        help='AWS regions to scan (default: all)'
    )
    parser.add_argument(
        '--profile',
        help='AWS profile to use'
    )
    parser.add_argument(
        '--access-key',
        help='AWS access key ID'
    )
    parser.add_argument(
        '--secret-key',
        help='AWS secret access key'
    )
    parser.add_argument(
        '--session-token',
        help='AWS session token'
    )
    parser.add_argument(
        '--export', choices=['json', 'csv'],
        help='Export results to file'
    )
    parser.add_argument(
        '--output',
        help='Output filename (auto-generated if not specified)'
    )
    parser.add_argument(
        '--verbose', action='store_true',
        help='Enable verbose logging'
    )
    
    return parser.parse_args()

def validate_arguments(args):
    """Validate command line arguments."""
    if (args.access_key and not args.secret_key) or (args.secret_key and not args.access_key):
        print("Error: Must provide both access key and secret key.")
        sys.exit(1)

def main():
    """Main entry point."""
    args = parse_arguments()
    validate_arguments(args)
    setup_logging(args.verbose)
    
    # Initialize scanner
    scanner = APIGatewayScanner(
        access_key=args.access_key,
        secret_key=args.secret_key,
        session_token=args.session_token,
        profile=args.profile
    )
    
    # Check permissions
    if not scanner.check_permissions():
        sys.exit(1)
    
    # Perform scan
    results = scanner.scan_regions(args.region)
    
    # Display and export results
    output_manager = OutputManager()
    output_manager.display_results(results)
    
    if args.export:
        output_manager.export_results(results, args.export, args.output)

if __name__ == "__main__":
    main()