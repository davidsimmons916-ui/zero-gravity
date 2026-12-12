"""Reference tests kept for traceability.

Four of them exercise modules that were moved out of the Lean Core into the Lagniappe archive
(deployment, service, execution_gateway19, mirage_integration). They are skipped here rather
than failing at import; run them against the archive if you need them.
"""
import importlib.util

_ARCHIVED = {
    "test_build007.py": "deployment",
    "test_build008.py": "service",
    "test_gateway19.py": "execution_gateway19",
    "test_mirage_integration.py": "mirage_integration",
}

collect_ignore = [test for test, module in _ARCHIVED.items()
                  if importlib.util.find_spec(module) is None]
