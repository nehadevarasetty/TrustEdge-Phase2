"""Physical Phase 1 evaluator plane — isolated from Docker lab and host Phase 2.

Loads frozen Phase 1 algorithms only from the verified release pin tree.
Never imports host Phase 2 detection or nftables policy.
"""

from .adapter import adapt_envelope, AdapterError
from .pin import ReleasePin, PinVerificationError

__all__ = [
    'adapt_envelope',
    'AdapterError',
    'ReleasePin',
    'PinVerificationError',
]
