# Migration Guide

## From Monolithic to Modular Structure

The APIWatchDog scanner has been refactored from a single monolithic file (`api_gateway_scanner.py`) into a well-organized modular structure.

### What Changed

#### Before (Monolithic)
```bash
python api_gateway_scanner.py --region us-east-1 --export json
```

#### After (Modular)
```bash
python main.py --region us-east-1 --export json
```

### Key Improvements

1. **Better Organization**: Code is now split into logical modules
2. **Easier Maintenance**: Each component has a specific responsibility
3. **Better Testing**: Individual modules can be tested in isolation
4. **Extensibility**: New analyzers can be easily added
5. **Reusability**: Components can be imported and used independently

### File Mapping

| Original Location | New Location | Purpose |
|------------------|--------------|---------|
| `APIGatewayScanner.__init__()` | `src/aws_client.py` | AWS authentication |
| `APIGatewayScanner._check_permissions()` | `src/permissions.py` | Permission checking |
| `APIGatewayScanner._build_waf_map()` | `src/waf_manager.py` | WAF operations |
| `APIGatewayScanner.analyze_rest_api()` | `src/analyzers/rest_api.py` | REST API analysis |
| `APIGatewayScanner.analyze_http_api()` | `src/analyzers/http_api.py` | HTTP API analysis |
| Infrastructure methods | `src/analyzers/infrastructure.py` | Infrastructure analysis |
| Utility functions | `src/utils.py` | Common utilities |
| Display/export methods | `src/output.py` | Output handling |
| Main orchestration | `src/scanner.py` | Main scanner logic |

### API Compatibility

The command-line interface remains exactly the same. All existing scripts and automation should work without modification.

### For Developers

If you were importing the original scanner programmatically:

#### Before
```python
from api_gateway_scanner import APIGatewayScanner
scanner = APIGatewayScanner(profile="my-profile")
results = scanner.scan_regions(["us-east-1"])
```

#### After
```python
from src.scanner import APIGatewayScanner
scanner = APIGatewayScanner(profile="my-profile")
results = scanner.scan_regions(["us-east-1"])
```

### Adding New Security Checks

#### Before
All code was in one large file, making it difficult to add new checks.

#### After
1. Choose the appropriate analyzer module (`rest_api.py`, `http_api.py`, or `infrastructure.py`)
2. Add your check method to the analyzer class
3. Call the method from the main analysis function
4. Add any utility functions to `src/utils.py`

### Backup

The original monolithic file has been preserved as `api_gateway_scanner_original.py` for reference.