"""
Data models for taint analysis.
Defines the core data structures used throughout the analysis.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Set, Tuple


@dataclass
class Pattern:
    """Represents a vulnerability pattern from the input JSON."""
    vulnerability: str
    sources: Set[str]
    sanitizers: Set[str]
    sinks: Set[str]
    implicit: bool
    
    @classmethod
    def from_dict(cls, data: Dict) -> 'Pattern':
        """Create Pattern from JSON dictionary."""
        return cls(
            vulnerability=data['vulnerability'],
            sources=set(data['sources']),
            sanitizers=set(data['sanitizers']),
            sinks=set(data['sinks']),
            implicit=(data['implicit'].lower() == 'yes')
        )


@dataclass
class TaintFlow:
    """Represents a single taint flow path."""
    source: Tuple[str, int]  # (source_name, line)
    pattern_name: str  # Which vulnerability pattern this flow belongs to
    sanitizers: List[Tuple[str, int]] = field(default_factory=list)  # [(sanitizer_name, line), ...]
    implicit: bool = False  # Whether this is an implicit flow
    
    def copy(self) -> 'TaintFlow':
        """Create a deep copy of this TaintFlow."""
        return TaintFlow(
            source=self.source,
            pattern_name=self.pattern_name,
            sanitizers=self.sanitizers.copy(),
            implicit=self.implicit
        )


@dataclass
class TaintInfo:
    """Information about taint for a variable. Can contain multiple flows."""
    flows: List[TaintFlow] = field(default_factory=list)  # Multiple taint flows
    
    @property
    def is_tainted(self) -> bool:
        """Check if there is any taint."""
        return len(self.flows) > 0
    
    def copy(self) -> 'TaintInfo':
        """Create a deep copy of this TaintInfo."""
        return TaintInfo(
            flows=[f.copy() for f in self.flows]
        )
    
    def merge(self, other: 'TaintInfo') -> 'TaintInfo':
        """Merge two TaintInfo objects (combines all flows)."""
        merged = TaintInfo()
        seen = set()
        combined = self.flows.copy() + other.flows.copy()
        for f in combined:
            key = (f.source, f.pattern_name, tuple(f.sanitizers), f.implicit)
            if key not in seen:
                seen.add(key)
                merged.flows.append(f.copy())
        return merged


@dataclass
class Vulnerability:
    """Represents a detected vulnerability."""
    vulnerability: str
    source: Tuple[str, int]  # (source_name, line)
    sink: Tuple[str, int]  # (sink_name, line)
    flow_type: str  # "explicit" or "implicit"
    sanitizers: List[Tuple[str, int]]  # [(sanitizer_name, line), ...]
    
    def to_dict(self) -> Dict:
        """Convert to output JSON format."""
        return {
            "vulnerability": self.vulnerability,
            "source": list(self.source),
            "sink": list(self.sink),
            "flows": [[self.flow_type, [list(s) for s in self.sanitizers]]]
        }
