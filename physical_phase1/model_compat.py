"""Fail-closed sklearn model compatibility gate for physical Phase 1.

Additive layer outside frozen algorithm files. Does not weaken pin ``validate()``.
Requires exact runtime scikit-learn version match with stored metadata and
bundle ``sklearn_version``. Missing/malformed/mismatched versions fail closed.
"""
from __future__ import annotations

import pickle
from typing import Any


class ModelCompatError(RuntimeError):
    """Raised when a physical model must not be scored."""


def _norm_version(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        return None
    text = value.strip()
    return text or None


def require_exact_sklearn_version(
    *,
    stored: Any,
    runtime: Any,
    context: str,
) -> str:
    """Fail closed unless stored and runtime versions are exact non-empty matches."""
    stored_v = _norm_version(stored)
    runtime_v = _norm_version(runtime)
    if runtime_v is None:
        raise ModelCompatError(f'{context}: runtime sklearn_version missing')
    if stored_v is None:
        raise ModelCompatError(f'{context}: stored sklearn_version missing')
    if stored_v != runtime_v:
        raise ModelCompatError(
            f'{context}: sklearn_version mismatch stored={stored_v!r} runtime={runtime_v!r}')
    return runtime_v


def assert_bundle_metadata(bundle: Any, *, runtime_sklearn: str, context: str) -> None:
    """Post-deserialize metadata checks before any scoring."""
    if not isinstance(bundle, dict):
        raise ModelCompatError(f'{context}: model bundle is not a dict')
    require_exact_sklearn_version(
        stored=bundle.get('sklearn_version'),
        runtime=runtime_sklearn,
        context=f'{context}:bundle',
    )
    origin = bundle.get('origin')
    if origin not in (None, 'local_training', 'physical_training'):
        raise ModelCompatError(f'{context}: forbidden model origin={origin!r}')


def load_validated_physical_bundle(
    blob: bytes | None,
    *,
    metadata_sklearn_version: Any,
    runtime_sklearn_version: Any,
    detection_mod: Any,
    context: str = 'physical_model',
) -> dict[str, Any]:
    """Metadata gate → isolate pickle load → bundle gate → pin ``validate()`` if present.

    Scoring is prohibited until this returns successfully. On any failure raises
    ``ModelCompatError`` (wrapping unexpected load/validate errors).
    """
    if blob is None:
        raise ModelCompatError(f'{context}: model artifact missing')
    if not isinstance(blob, (bytes, bytearray)) or len(blob) == 0:
        raise ModelCompatError(f'{context}: model artifact empty or malformed')

    runtime = require_exact_sklearn_version(
        stored=metadata_sklearn_version,
        runtime=runtime_sklearn_version,
        context=f'{context}:metadata',
    )

    try:
        bundle = pickle.loads(bytes(blob))
    except Exception as exc:  # corrupt / incompatible pickle
        raise ModelCompatError(f'{context}: deserialize failed: {type(exc).__name__}') from exc

    try:
        assert_bundle_metadata(bundle, runtime_sklearn=runtime, context=context)
    except ModelCompatError:
        raise

    # Prefer frozen pin validate() — never bypass or weaken it.
    validate = getattr(detection_mod, 'validate', None)
    if callable(validate):
        try:
            validate(bundle)
        except Exception as exc:
            raise ModelCompatError(
                f'{context}: pin validate() rejected model: {exc}') from exc
    return bundle
