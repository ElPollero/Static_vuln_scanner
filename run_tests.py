#!/usr/bin/env python3
"""
Test script for validating taint analyzer against all test cases.
Runs the analyzer on all input cases and compares outputs with expected results.
"""

import json
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Tuple, Any


def normalize_json(data: Any) -> Any:
    """Normalize JSON data for comparison."""
    if isinstance(data, dict):
        return {k: normalize_json(v) for k, v in sorted(data.items())}
    elif isinstance(data, list):
        # For lists of vulnerabilities, sort by a consistent key
        if data and isinstance(data[0], dict) and 'vulnerability' in data[0]:
            # Sort vulnerabilities by (vulnerability, source, sink)
            def sort_key(v):
                vuln = v.get('vulnerability', '')
                source = tuple(v.get('source', []))
                sink = tuple(v.get('sink', []))
                return (vuln, source, sink)
            return [normalize_json(item) for item in sorted(data, key=sort_key)]
        return [normalize_json(item) for item in data]
    return data


def compare_outputs(actual: Any, expected: Any) -> Tuple[bool, str]:
    """
    Compare actual and expected outputs.
    Returns (matches, difference_message).
    """
    actual_norm = normalize_json(actual)
    expected_norm = normalize_json(expected)
    
    if actual_norm == expected_norm:
        return True, ""
    
    # Generate detailed diff message
    diff_msg = []
    
    if len(actual) != len(expected):
        diff_msg.append(f"  Different number of vulnerabilities: actual={len(actual)}, expected={len(expected)}")
    
    # Compare each vulnerability
    for i, (act_vuln, exp_vuln) in enumerate(zip(actual, expected)):
        if act_vuln != exp_vuln:
            diff_msg.append(f"  Vulnerability #{i+1} differs:")
            for key in set(act_vuln.keys()) | set(exp_vuln.keys()):
                act_val = act_vuln.get(key)
                exp_val = exp_vuln.get(key)
                if act_val != exp_val:
                    diff_msg.append(f"    {key}: actual={act_val}, expected={exp_val}")
    
    return False, "\n".join(diff_msg) if diff_msg else "  Outputs differ (see files for details)"


def find_test_cases(input_dir: Path) -> List[Tuple[Path, Path, Path]]:
    """
    Find all test cases in the input directory.
    Returns list of (python_file, patterns_file, expected_output_file) tuples.
    """
    test_cases = []
    
    for py_file in sorted(input_dir.rglob("*.py")):
        # Find corresponding patterns and output files
        patterns_file = py_file.with_suffix('.patterns.json')
        expected_output = py_file.with_suffix('.output.json')
        
        if patterns_file.exists() and expected_output.exists():
            test_cases.append((py_file, patterns_file, expected_output))
    
    return test_cases


def run_analyzer(py_file: Path, patterns_file: Path) -> Tuple[bool, Any, str]:
    """
    Run the analyzer on a test case.
    Returns (success, output_data, error_message).
    """
    try:
        # Run the analyzer
        result = subprocess.run(
            [sys.executable, "py_analyser.py", str(py_file), str(patterns_file)],
            capture_output=True,
            text=True,
            timeout=30
        )
        
        if result.returncode != 0:
            return False, None, f"Analyzer failed with return code {result.returncode}\n{result.stderr}"
        
        # Read the generated output
        output_file = Path("output") / (py_file.stem + ".output.json")
        if not output_file.exists():
            return False, None, f"Output file not created: {output_file}"
        
        with open(output_file, 'r') as f:
            output_data = json.load(f)
        
        return True, output_data, ""
        
    except subprocess.TimeoutExpired:
        return False, None, "Analyzer timed out (30s)"
    except Exception as e:
        return False, None, f"Error running analyzer: {e}"


def main():
    """Main test runner."""
    input_dir = Path("input")
    
    if not input_dir.exists():
        print("Error: input directory not found", file=sys.stderr)
        sys.exit(1)
    
    # Find all test cases
    test_cases = find_test_cases(input_dir)
    
    if not test_cases:
        print("No test cases found in input directory", file=sys.stderr)
        sys.exit(1)
    
    print(f"Found {len(test_cases)} test cases")
    print("=" * 80)
    
    # Track results
    total = 0
    passed = 0
    failed = 0
    errors = 0
    
    results = []
    
    for py_file, patterns_file, expected_output_file in test_cases:
        total += 1
        test_name = f"{py_file.parent.name}/{py_file.name}"
        
        print(f"\n[{total}/{len(test_cases)}] Testing: {test_name}")
        
        # Load expected output
        try:
            with open(expected_output_file, 'r') as f:
                expected_output = json.load(f)
        except Exception as e:
            print(f"  ❌ ERROR: Could not load expected output: {e}")
            errors += 1
            results.append({
                'test': test_name,
                'status': 'ERROR',
                'message': f"Could not load expected output: {e}"
            })
            continue
        
        # Run analyzer
        success, actual_output, error_msg = run_analyzer(py_file, patterns_file)
        
        if not success:
            print(f"  ❌ ERROR: {error_msg}")
            errors += 1
            results.append({
                'test': test_name,
                'status': 'ERROR',
                'message': error_msg
            })
            continue
        
        # Compare outputs
        matches, diff_msg = compare_outputs(actual_output, expected_output)
        
        if matches:
            print(f"  ✅")
            passed += 1
            results.append({
                'test': test_name,
                'status': 'PASSED'
            })
        else:
            print(f"  ❌")
            if diff_msg:
                print(diff_msg)
            failed += 1
            results.append({
                'test': test_name,
                'status': 'FAILED',
                'message': diff_msg
            })
    
    # Print summary
    print("\n" + "=" * 80)
    print("\nTEST SUMMARY")
    print("=" * 80)
    print(f"Total:  {total}")
    print(f"Passed: {passed} ({100*passed//total if total > 0 else 0}%)")
    print(f"Failed: {failed} ({100*failed//total if total > 0 else 0}%)")
    print(f"Errors: {errors} ({100*errors//total if total > 0 else 0}%)")
    
    # Show failed tests
    if failed > 0 or errors > 0:
        print("\n" + "=" * 80)
        print("FAILED/ERROR TESTS:")
        print("=" * 80)
        for result in results:
            if result['status'] != 'PASSED':
                print(f"\n{result['test']}: {result['status']}")
                if 'message' in result:
                    print(result['message'])
    
    # Exit with appropriate code
    sys.exit(0 if failed == 0 and errors == 0 else 1)


if __name__ == "__main__":
    main()
