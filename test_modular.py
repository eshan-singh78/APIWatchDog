#!/usr/bin/env python3
"""
Simple test to verify the modularized structure works correctly.
"""

def test_imports():
    """Test that all modules can be imported successfully."""
    try:
        # Test core modules
        from src.config import BOTO_CONFIG, RISK_COLORS
        from src.aws_client import AWSClientManager
        from src.permissions import PermissionChecker
        from src.scanner import APIGatewayScanner
        from src.waf_manager import WAFManager
        from src.output import OutputManager
        from src.utils import is_risky_endpoint, check_cors_wildcard
        
        # Test analyzer modules
        from src.analyzers.rest_api import RestApiAnalyzer
        from src.analyzers.http_api import HttpApiAnalyzer
        from src.analyzers.infrastructure import InfrastructureAnalyzer
        
        print("✓ All imports successful")
        return True
    except ImportError as e:
        print(f"✗ Import failed: {e}")
        return False

def test_utility_functions():
    """Test some utility functions."""
    from src.utils import is_risky_endpoint, check_cors_wildcard
    
    # Test SSRF detection
    assert is_risky_endpoint("http://localhost:8080/api") == True
    assert is_risky_endpoint("http://192.168.1.1/api") == True
    assert is_risky_endpoint("https://api.example.com/data") == False
    assert is_risky_endpoint("https://example.internal/api") == True
    
    # Test CORS wildcard detection
    assert check_cors_wildcard({"method.response.header.Access-Control-Allow-Origin": "*"}) == True
    assert check_cors_wildcard({"method.response.header.Access-Control-Allow-Origin": "https://example.com"}) == False
    
    print("✓ Utility functions working correctly")
    return True

def test_configuration():
    """Test configuration values."""
    from src.config import RISK_COLORS, RISK_PRIORITY, DEFAULT_REGIONS
    
    assert "CRITICAL" in RISK_COLORS
    assert "CRITICAL" in RISK_PRIORITY
    assert len(DEFAULT_REGIONS) > 0
    
    print("✓ Configuration loaded correctly")
    return True

def main():
    """Run all tests."""
    print("Testing modularized APIWatchDog structure...")
    print()
    
    tests = [
        test_imports,
        test_utility_functions,
        test_configuration
    ]
    
    passed = 0
    for test in tests:
        try:
            if test():
                passed += 1
        except Exception as e:
            print(f"✗ Test {test.__name__} failed: {e}")
    
    print()
    print(f"Tests passed: {passed}/{len(tests)}")
    
    if passed == len(tests):
        print("🎉 All tests passed! Modularization successful.")
        return 0
    else:
        print("❌ Some tests failed.")
        return 1

if __name__ == "__main__":
    exit(main())