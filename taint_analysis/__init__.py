"""
Taint Analysis Package for Python Web Application Security
SSOF 2025/2026 - Group 09
"""

from .models import Pattern, TaintFlow, TaintInfo, Vulnerability
from .analyzer import TaintAnalyzer

__all__ = ['Pattern', 'TaintFlow', 'TaintInfo', 'Vulnerability', 'TaintAnalyzer']
