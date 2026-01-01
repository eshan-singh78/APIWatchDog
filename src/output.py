"""Output formatting and export functionality."""

import json
import csv
from datetime import datetime
from typing import List, Dict, Any

try:
    from rich.console import Console
    from rich.table import Table
    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False

from .config import RISK_COLORS, RISK_PRIORITY

class OutputManager:
    """Handles result display and export functionality."""
    
    def __init__(self):
        self.console = Console() if RICH_AVAILABLE else None
    
    def display_results(self, results: List[Dict[str, Any]]):
        """Display scan results in a formatted table or JSON."""
        if not results:
            if RICH_AVAILABLE:
                self.console.print("[green]No vulnerabilities found.[/green]")
            else:
                print("No vulnerabilities found.")
            return
        
        if RICH_AVAILABLE:
            self._display_rich_table(results)
        else:
            self._display_json(results)
    
    def _display_rich_table(self, results: List[Dict[str, Any]]):
        """Display results using Rich table formatting."""
        table = Table(title="API Gateway Security Scan Results")
        table.add_column("Risk", style="bold")
        table.add_column("Region")
        table.add_column("API")
        table.add_column("Endpoint")
        table.add_column("Details")
        
        # Sort by risk priority
        sorted_results = sorted(results, key=lambda x: RISK_PRIORITY.index(x['risk']))
        
        for result in sorted_results:
            color = RISK_COLORS.get(result['risk'], "white")
            table.add_row(
                f"[{color}]{result['risk']}[/{color}]",
                result['region'],
                result['api_name'],
                result['endpoint'],
                result['finding_details']
            )
        
        self.console.print(table)
    
    def _display_json(self, results: List[Dict[str, Any]]):
        """Display results as formatted JSON."""
        print(json.dumps(results, indent=2, default=str))
    
    def export_results(self, results: List[Dict[str, Any]], format_type: str, filename: str = None):
        """Export results to file in specified format."""
        if not filename:
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            filename = f"api_gateway_scan_{timestamp}.{format_type}"
        
        if format_type == 'json':
            self._export_json(results, filename)
        elif format_type == 'csv':
            self._export_csv(results, filename)
        else:
            raise ValueError(f"Unsupported export format: {format_type}")
        
        if RICH_AVAILABLE:
            self.console.print(f"[bold green]Exported to {filename}[/bold green]")
        else:
            print(f"Exported to {filename}")
    
    def _export_json(self, results: List[Dict[str, Any]], filename: str):
        """Export results to JSON file."""
        with open(filename, 'w') as f:
            json.dump(results, f, indent=2, default=str)
    
    def _export_csv(self, results: List[Dict[str, Any]], filename: str):
        """Export results to CSV file."""
        if not results:
            return
        
        fieldnames = results[0].keys()
        with open(filename, 'w', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(results)