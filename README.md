# Static_vuln_scanner

This project implements a static data flow analysis engine (**taint analysis**) for the Python language. The primary goal is to identify security vulnerabilities by tracking information flow from untrusted sources (**sources**) to sensitive destinations (**sinks**), verifying whether the data passes through appropriate cleaning mechanisms (**sanitizers**).

---

### Suggested Repository Names

* **PyTaint-Engine:** Focused on the technical nature of the analysis engine.
* **FlowGuard-Python:** Emphasis on protection and flow monitoring.
* **Static-Vuln-Scanner:** A more descriptive name for vulnerability detection.

---

### Core Features

The analyzer processes Python code and identifies potential security flaws based on extensible configurations:

* **Pattern-Based Analysis:** Uses JSON files to define custom vulnerabilities by specifying sources, sinks, and sanitizers.
* **Multi-Pattern Detection:** Ability to analyze a file against multiple vulnerability profiles (e.g., XSS and SQL Injection) simultaneously.
* **Constant Propagation:** Tracking literal values and variables throughout the code to reduce false negatives in complex flows.
* **Support for Complex Structures:** Handling of tuple unpacking, multiple assignments, and function calls with attributes.

---

### Project Architecture

* **`py_analyser.py`:** Main entry point of the application managing the CLI and file loading.
* **`taint_analysis/analyzer.py`:** Core engine responsible for executing flow analysis and vulnerability detection.
* **`taint_analysis/models.py`:** Definition of data structures used to represent vulnerabilities and the flow state.
* **`run_tests.py`:** Automation tool for running regression tests and validating the engine against known test cases.

---

### Usage

#### Running an Analysis
To analyze a specific Python file, run the following command:

```bash
python3 py_analyser.py <target_file.py> <vulnerability_patterns.json>
```

#### Run tests
```bash
python3 run_tests.py
```
#### Pattern Configuration
The system uses a JSON format to define what constitutes a vulnerability. Example structure:

JSON

```bash
[
  {
    "vulnerability": "Cross-site Scripting",
    "sources": ["input", "get_query_params"],
    "sanitizers": ["escape_html", "bleach.clean"],
    "sinks": ["render_template_string", "response.write"]
  }
]
```
#### Requirements
* Language: Python 3.x
* Modules: Standard library modules (json, sys, os)
