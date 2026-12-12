"""pytest setup: the reference_tests were written for Linux (uids, /proc, Unix sockets). On Windows they are skipped;
security_tests/test_platform.py covers the same chain on both systems."""
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))


def pytest_ignore_collect(collection_path, config):
    if os.name == 'nt' and 'reference_tests' in str(collection_path):
        return True
    return None  # let pytest's own rules (e.g. collect_ignore) decide
