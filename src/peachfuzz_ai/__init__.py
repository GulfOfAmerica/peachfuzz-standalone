"""PeachFuzz AI defensive fuzzing harness."""
from .backends import BackendRunOutcome, BackendRunRequest, get_backend
from .engine import FuzzFinding, FuzzRunResult, PeachFuzzEngine
from .minimizer import DeltaMinimizer
from .peachtrace import PeachTraceEngine
from .reproducer import write_pytest_reproducer
from .sarif import collect_corpus_stats, findings_to_sarif, run_result_to_sarif, write_sarif
from .schema_mutators import SchemaAwareMutator
from .self_refine import SelfRefinementEngine
from .targets import get_target

__all__ = [
    "BackendRunOutcome",
    "BackendRunRequest",
    "DeltaMinimizer",
    "FuzzFinding",
    "FuzzRunResult",
    "PeachFuzzEngine",
    "PeachTraceEngine",
    "SchemaAwareMutator",
    "SelfRefinementEngine",
    "collect_corpus_stats",
    "findings_to_sarif",
    "get_backend",
    "get_target",
    "run_result_to_sarif",
    "write_pytest_reproducer",
    "write_sarif",
]
from ._version import __version__ as __version__
