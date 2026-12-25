"""eml-triage: offline email-header and IOC triage.

Parses a saved .eml file, reconstructs the Received hop chain, runs a set of
deterministic header and attachment checks, and pulls out defanged indicators.
Nothing is executed, rendered, or fetched over the network.
"""

__version__ = "0.1.0"

from eml_triage.parser import ParsedEmail, parse_eml_bytes, parse_eml_file
from eml_triage.triage import TriageReport, analyze

__all__ = [
    "ParsedEmail",
    "TriageReport",
    "analyze",
    "parse_eml_bytes",
    "parse_eml_file",
    "__version__",
]
