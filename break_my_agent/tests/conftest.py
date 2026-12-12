"""Puts the pack and the Lean Core on the import path.
Since v2.6 the pack lives inside the core as break_my_agent/; the core is the parent folder.
ZG_CORE still overrides it (e.g. to test the pack against another core)."""
import os, sys
from pathlib import Path
PACK = Path(__file__).resolve().parents[1]
CORE = Path(os.environ.get('ZG_CORE', PACK.parent))
for p in (PACK, CORE):
    sys.path.insert(0, str(p))
