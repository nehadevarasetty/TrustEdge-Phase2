"""Fail-closed release pin verification for physical Phase 1 scoring."""
from __future__ import annotations

import hashlib
import importlib
import importlib.util
import inspect
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from types import ModuleType
from typing import Any


REQUIRED_HASHES: dict[str, str] = {
    'trustedge/detection.py':
        '01fa5d2fb926d16445ff970af44bf8ddb84c883e85cd566f8e0a26a25edee720',
    'trustedge/simulation.py':
        '41c82572add8d79e3ea2479891b2c190a1a9f375e81c9e90ed151851525b8fc4',
    'trustedge/trust.py':
        'dce7ee464a4725c108578e82ff40e55db109000fc39ef2151e6c5edccb75bbfa',
    'trustedge/features.py':
        '4a7a030f7b0d587a41bc5a3df0d3f8355c4364c5df3fa55020418ea59d7f8845',
    'trustedge/signatures.py':
        '05b94aee795c5f0c6cfc0a96a4ac3e1de20fe8caa7f38de4dbb31166de3b5a96',
    'trustedge/service.py':
        '8849b0115491bf4d79b6057133ca1e0f975c5e3064980e14d1b1d64e3660277c',
    'trustedge/registry.py':
        'ab420ad788bd4f897db6cba0c0c3ea06fb30acd0b8cbcea28360260be84539b7',
    'trustedge/storage.py':
        'b708d6fe361fda780dc3884606f5d26feaaa10467b661e2e049ea7037bd2ef22',
}

# Optional: verify only if the file is present / imported. Do not invent hashes.
OPTIONAL_HASHES: dict[str, str] = {
    'trustedge/collection.py':
        'e59e764d6f068725912a16b53a1b1b400adc13799af2f7bd6587468621742063',
}

FORBIDDEN_SOURCE_FRAGMENTS = (
    '/opt/trustedge/src/trustedge/',
)


class PinVerificationError(RuntimeError):
    """Raised when release pin verification fails closed."""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(65536), b''):
            h.update(chunk)
    return h.hexdigest()


@dataclass
class ReleasePin:
    """Load and verify frozen Phase 1 modules from an accepted release tree."""

    release_root: Path
    verified: dict[str, str] = field(default_factory=dict)
    imported_paths: dict[str, str] = field(default_factory=dict)
    sklearn_version: str | None = None
    _modules: dict[str, ModuleType] = field(default_factory=dict, repr=False)
    _ok: bool = False

    def __post_init__(self) -> None:
        self.release_root = Path(self.release_root).resolve()

    def build_manifest(self) -> dict[str, Any]:
        tree = self.release_root / 'trustedge'
        if not tree.is_dir():
            raise PinVerificationError(f'release tree missing: {tree}')
        manifest: dict[str, Any] = {
            'schema': 'physical-phase1-release-pin-v1',
            'release_root': str(self.release_root),
            'files': {},
            'optional': {},
            'ok': False,
        }
        for rel, expected in REQUIRED_HASHES.items():
            path = self.release_root / rel
            if not path.is_file():
                raise PinVerificationError(f'required pin file missing: {rel}')
            digest = sha256_file(path)
            manifest['files'][rel] = {
                'path': str(path.resolve()),
                'sha256': digest,
                'expected': expected,
                'match': digest == expected,
            }
            if digest != expected:
                raise PinVerificationError(
                    f'hash mismatch for {rel}: got {digest}, expected {expected}')
            self.verified[rel] = digest

        for rel, expected in OPTIONAL_HASHES.items():
            path = self.release_root / rel
            if not path.is_file():
                continue
            digest = sha256_file(path)
            match = digest == expected
            manifest['optional'][rel] = {
                'path': str(path.resolve()),
                'sha256': digest,
                'expected': expected,
                'match': match,
            }
            if not match:
                raise PinVerificationError(
                    f'optional hash mismatch for {rel}: got {digest}')
            self.verified[rel] = digest

        # policy.py: verify against release tree if present; never allow nftables use.
        policy = self.release_root / 'trustedge' / 'policy.py'
        if policy.is_file():
            digest = sha256_file(policy)
            manifest['optional']['trustedge/policy.py'] = {
                'path': str(policy.resolve()),
                'sha256': digest,
                'note': 'hashed for provenance; physical evaluator must not invoke nftables',
            }
            self.verified['trustedge/policy.py'] = digest

        manifest['ok'] = True
        return manifest

    def verify(self) -> dict[str, Any]:
        manifest = self.build_manifest()
        self._ok = True
        return manifest

    def _assert_ok(self) -> None:
        if not self._ok:
            raise PinVerificationError('release pin not verified; call verify() first')

    def _ensure_package(self) -> str:
        """Register an isolated package namespace rooted at the pin tree."""
        pkg = f'_physical_pin_{abs(hash(str(self.release_root))) & 0xffffffff:x}'
        te_name = f'{pkg}.trustedge'
        te_dir = str((self.release_root / 'trustedge').resolve())
        if pkg not in sys.modules:
            root = ModuleType(pkg)
            root.__path__ = [str(self.release_root.resolve())]  # type: ignore[attr-defined]
            sys.modules[pkg] = root
        if te_name not in sys.modules:
            te = ModuleType(te_name)
            te.__path__ = [te_dir]  # type: ignore[attr-defined]
            init_path = Path(te_dir) / '__init__.py'
            if init_path.is_file():
                spec = importlib.util.spec_from_file_location(
                    te_name, init_path, submodule_search_locations=[te_dir])
                if spec and spec.loader:
                    te = importlib.util.module_from_spec(spec)
                    te.__path__ = [te_dir]  # type: ignore[attr-defined]
                    sys.modules[te_name] = te
                    spec.loader.exec_module(te)
            sys.modules[te_name] = te
        return te_name

    def load_module(self, name: str) -> ModuleType:
        """Import ``trustedge.<name>`` from the pin tree only."""
        self._assert_ok()
        if name in self._modules:
            return self._modules[name]
        rel = f'trustedge/{name}.py'
        if rel in REQUIRED_HASHES and rel not in self.verified:
            raise PinVerificationError(f'{rel} was not verified')
        path = (self.release_root / 'trustedge' / f'{name}.py').resolve()
        if not path.is_file():
            raise PinVerificationError(f'module file missing: {path}')
        digest = sha256_file(path)
        expected = REQUIRED_HASHES.get(rel) or OPTIONAL_HASHES.get(rel) or self.verified.get(rel)
        if expected and digest != expected:
            raise PinVerificationError(f'import-time hash mismatch for {rel}')
        if rel in REQUIRED_HASHES and digest != REQUIRED_HASHES[rel]:
            raise PinVerificationError(f'refused to load unverified {rel}')

        te_name = self._ensure_package()
        mod_name = f'{te_name}.{name}'
        te_dir = str((self.release_root / 'trustedge').resolve())
        spec = importlib.util.spec_from_file_location(
            mod_name, path, submodule_search_locations=[te_dir],
        )
        if spec is None or spec.loader is None:
            raise PinVerificationError(f'cannot load spec for {path}')
        module = importlib.util.module_from_spec(spec)
        # Package context required for relative imports (from .features import ...).
        module.__package__ = te_name
        sys.modules[mod_name] = module
        try:
            spec.loader.exec_module(module)
        except Exception as exc:
            sys.modules.pop(mod_name, None)
            raise PinVerificationError(f'failed to import {name}: {exc}') from exc

        src = inspect.getsourcefile(module) or getattr(module, '__file__', None)
        if not src:
            raise PinVerificationError(f'cannot resolve source file for {name}')
        src_path = Path(src).resolve()
        if src_path != path:
            raise PinVerificationError(
                f'imported path mismatch for {name}: {src_path} != {path}')
        text = str(src_path)
        for frag in FORBIDDEN_SOURCE_FRAGMENTS:
            if frag in text:
                raise PinVerificationError(f'forbidden source root: {text}')
        wt = Path(__file__).resolve().parents[1] / 'trustedge' / f'{name}.py'
        if wt.is_file() and src_path == wt.resolve() and src_path != path:
            raise PinVerificationError(f'refused dirty working-tree module: {src_path}')

        self.imported_paths[name] = str(src_path)
        self._modules[name] = module
        return module

    def load_scoring_stack(self) -> dict[str, ModuleType]:
        """Load features, detection, trust (and signatures) after pin verify."""
        self._assert_ok()
        # Order matters for relative imports.
        features = self.load_module('features')
        signatures = self.load_module('signatures')
        detection = self.load_module('detection')
        trust = self.load_module('trust')
        try:
            import sklearn
            self.sklearn_version = sklearn.__version__
        except ImportError as exc:
            raise PinVerificationError('sklearn required for physical scoring') from exc
        # Guard: detection must not be host Phase 2 path.
        det_path = self.imported_paths.get('detection', '')
        if det_path.endswith('/opt/trustedge/src/trustedge/detection.py') or \
                '/opt/trustedge/src/trustedge/' in det_path:
            raise PinVerificationError('refused host Phase 2 detection path')
        return {
            'features': features,
            'signatures': signatures,
            'detection': detection,
            'trust': trust,
        }

    def to_state(self) -> dict[str, Any]:
        return {
            'ok': self._ok,
            'release_root': str(self.release_root),
            'verified': dict(self.verified),
            'imported_paths': dict(self.imported_paths),
            'sklearn_version': self.sklearn_version,
        }
