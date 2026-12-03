"""boxlet-client: Python SDK for the boxlet serve API (ADR-015/ADR-021).

Speaks HTTP/1.1 over a Unix domain socket — no TCP, no third-party deps.
"""

from .client import (
    ApiError,
    BoxletClient,
    BoxletError,
    RunRecord,
    RunStatus,
    default_socket_path,
)
from .stdio import StdioClient
from .verify import (
    build_template_index,
    compose_templates,
    gc_snapshots,
    verify_receipt,
    verify_template,
)

__all__ = [
    "ApiError",
    "BoxletClient",
    "BoxletError",
    "RunRecord",
    "RunStatus",
    "StdioClient",
    "build_template_index",
    "compose_templates",
    "default_socket_path",
    "gc_snapshots",
    "verify_receipt",
    "verify_template",
]
__version__ = "0.1.0"
