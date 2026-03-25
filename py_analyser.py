#!/usr/bin/env python3
"""
Static Analysis Tool for Python Web Application Vulnerabilities
SSOF 2025/2026 - Group 09

Entry point for the taint analyzer.
"""

import sys
import ast
import json
from pathlib import Path

from taint_analysis import Pattern, TaintAnalyzer


def main():
    """Main entry point for the analyzer."""
    if len(sys.argv) != 3:
        print("Usage: python py_analyser.py <slice_file.py> <patterns_file.json>", file=sys.stderr)
        sys.exit(1)
    
    slice_file = sys.argv[1]
    patterns_file = sys.argv[2]
    
    # Load the patterns file
    try:
        with open(patterns_file, 'r') as f:
            patterns_data = json.load(f)
    except Exception as e:
        print(f"Error loading patterns file: {e}", file=sys.stderr)
        sys.exit(1)
    
    # Parse patterns
    patterns = [Pattern.from_dict(p) for p in patterns_data]
    
    # Load and parse the Python slice
    try:
        with open(slice_file, 'r') as f:
            source_code = f.read()
        tree = ast.parse(source_code)
    except Exception as e:
        print(f"Error parsing slice file: {e}", file=sys.stderr)
        sys.exit(1)
    
    # Run the analysis
    analyzer = TaintAnalyzer(patterns)
    results = analyzer.analyze(tree)
    
    # Prepare output
    output_dir = Path("./output")
    output_dir.mkdir(exist_ok=True)
    
    # Generate output filename
    slice_path = Path(slice_file)
    output_filename = slice_path.stem + ".output.json"
    output_path = output_dir / output_filename
    
    # Write results to file
    with open(output_path, 'w') as f:
        json.dump(results, f, indent=4)
        f.write(' \n')  # Trailing space before newline
        f.write('\n')  # Extra newline at end
    
    print(f"Analysis complete. Results written to {output_path}")


if __name__ == "__main__":
    main()
