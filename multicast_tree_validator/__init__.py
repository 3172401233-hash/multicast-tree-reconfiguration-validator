"""Deterministic multicast tree reconfiguration validator.

The package is a self-contained discrete-event validator.  It models the
control-plane invariants needed during RP migration, source/root switching,
network partition recovery, and multicast group identifier reuse.
"""

from .acceptance import run_acceptance, run_campaign
from .scenario import SafeMulticastSimulation

__version__ = "1.0.0"
__all__ = ["SafeMulticastSimulation", "run_acceptance", "run_campaign", "__version__"]
