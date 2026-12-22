"""Evidence types: a missing signal is never a human-authorship verdict."""
from __future__ import annotations

import json
import os
from collections.abc import Mapping, MutableMapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

Status = Literal['detected', 'not_detected', 'inconclusive', 'unavailable', 'error', 'timeout', 'skipped']


@dataclass(frozen=True)
class ImageInput:
    path: Path
    mime: str
    size: int
    sha256: str
    source_url: str = field(default='', repr=False)

    @property
    def is_video(self) -> bool:
        return self.mime.startswith('video/')

    @property
    def media_kind(self) -> Literal['image', 'video']:
        return 'video' if self.is_video else 'image'

    def read_bytes(self) -> bytes:
        return self.path.read_bytes()


@dataclass
class Evidence:
    provider: str
    status: Status
    summary: str
    strong: bool = False
    details: dict[str, Any] = field(default_factory=dict)

    @property
    def decisive(self) -> bool:
        return self.status == 'detected' and self.strong


@dataclass
class VisualOpinion:
    verdict: str  # likely_ai | likely_human | uncertain
    confidence: int | None
    reasons: list[str]
    model: str
    raw_text: str = ''


@dataclass
class Report:
    evidence: list[Evidence] = field(default_factory=list)
    opinion: VisualOpinion | None = None
    llm_note: str = ''
    cached: bool = False
    llm_status: Literal['skipped', 'completed', 'timeout', 'error'] = 'skipped'
    media_kind: Literal['image', 'video'] = 'image'

    @property
    def decisive(self) -> bool:
        return any(e.decisive for e in self.evidence)

# Configuration helpers
CONFIG_GROUPS: dict[str, tuple[str, ...]] = {
    'vision': ('llm_enabled', 'llm_provider_id', 'llm_timeout'),
    'openai': ('openai_enabled', 'openai_key', 'request_timeout'),
    'synthid': (
        'synthid_enabled',
        'synthid_refresh_token',
        'synthid_push_filename',
        'synthid_bg_token',
        'synthid_timeout',
    ),
    'c2pa': ('auto_update_trust', 'trust_bundle_path', 'local_timeout'),
    'network': ('proxy',),
    'limits': ('cooldown_seconds', 'cache_seconds', 'max_mb', 'max_video_mb', 'max_pixels'),
}

_DEFAULTS: dict[str, Any] = {
    'llm_enabled': True,
    'llm_provider_id': '',
    'llm_timeout': 90,
    'openai_enabled': False,
    'openai_key': '',
    'request_timeout': 35,
    'synthid_enabled': False,
    'synthid_refresh_token': '',
    'synthid_push_filename': '',
    'synthid_bg_token': '',
    'synthid_timeout': 60,
    'auto_update_trust': True,
    'trust_bundle_path': '',
    'local_timeout': 15,
    'proxy': '',
    'cooldown_seconds': 10,
    'cache_seconds': 300,
    'max_mb': 20,
    'max_video_mb': 100,
    'max_pixels': 60_000_000,
}


def secret(value: str) -> str:
    """env:NAME reads a deployment secret without storing it in plugin JSON."""
    value = str(value or '').strip()
    return os.environ.get(value[4:], '').strip() if value.startswith('env:') else value


def number(value: Any, default: int, low: int, high: int) -> int:
    try:
        if isinstance(value, bool):
            raise ValueError
        return max(low, min(high, int(value)))
    except (ValueError, TypeError):
        return default


def flag(value: Any, default: bool = False) -> bool:
    return value if isinstance(value, bool) else default


def _flatten_config(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Merge grouped config sections with legacy flat keys without losing user values."""
    merged: dict[str, Any] = {}
    # 1. Start with any legacy top-level flat keys
    for key in _DEFAULTS:
        if key in raw:
            merged[key] = raw[key]
    # 2. Overlay grouped values; if a legacy flat value is non-default while the newly
    #    initialized group slot still holds its schema default, preserve the legacy value.
    for group_name, keys in CONFIG_GROUPS.items():
        section = raw.get(group_name)
        if not isinstance(section, Mapping):
            continue
        for key in keys:
            if key not in section:
                continue
            group_val = section[key]
            if key in merged and group_val == _DEFAULTS[key] and merged[key] != _DEFAULTS[key]:
                continue
            merged[key] = group_val
    return merged


def migrate_legacy_config(config: MutableMapping[str, Any]) -> bool:
    """Migrate legacy flat plugin config keys into grouped sections in place.

    Returns True if any legacy keys were moved or removed.
    """
    if not isinstance(config, MutableMapping):
        return False
    changed = False
    for group_name, keys in CONFIG_GROUPS.items():
        legacy_present = [k for k in keys if k in config]
        if not legacy_present:
            continue
        section = config.get(group_name)
        if not isinstance(section, MutableMapping):
            section = {}
            config[group_name] = section
            changed = True
        for key in legacy_present:
            old_val = config.pop(key)
            changed = True
            default_val = _DEFAULTS[key]
            cur_val = section.get(key, default_val)
            if key not in section or (cur_val == default_val and old_val != default_val):
                section[key] = old_val
    return changed


def migrate_legacy_config_file(config_path: Path) -> bool:
    """Atomically migrate a legacy flat plugin config file before AstrBotConfig prunes unknown keys."""
    if not config_path.is_file():
        return False
    try:
        raw = config_path.read_text(encoding='utf-8-sig')
        data = json.loads(raw)
    except (OSError, UnicodeError, ValueError):
        return False
    if not isinstance(data, dict) or not migrate_legacy_config(data):
        return False
    tmp = config_path.with_name(config_path.name + '.migrate.tmp')
    try:
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=4), encoding='utf-8')
        os.replace(tmp, config_path)
        return True
    except OSError:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        return False


@dataclass(repr=False)
class Settings:
    max_mb: int = 20
    max_video_mb: int = 100
    max_pixels: int = 60_000_000
    cache_seconds: int = 300
    cooldown_seconds: int = 10
    local_timeout: int = 15
    request_timeout: int = 35
    llm_timeout: int = 90
    proxy: str = ''
    trust_bundle_path: str = ''
    auto_update_trust: bool = True
    openai_enabled: bool = False
    openai_key: str = field(default='', repr=False)
    synthid_enabled: bool = False
    synthid_refresh_token: str = field(default='', repr=False)
    synthid_push_filename: str = field(default='', repr=False)
    synthid_bg_token: str = field(default='', repr=False)
    synthid_timeout: int = 60
    llm_enabled: bool = True
    llm_provider_id: str = ''

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> 'Settings':
        flat = _flatten_config(raw)
        s = cls()
        limits = {
            'max_mb': (20, 1, 50),
            'max_video_mb': (100, 1, 100),
            'max_pixels': (60_000_000, 100_000, 120_000_000),
            'cache_seconds': (300, 0, 86400),
            'cooldown_seconds': (10, 0, 300),
            'local_timeout': (15, 2, 60),
            'request_timeout': (35, 5, 120),
            'synthid_timeout': (60, 5, 120),
            'llm_timeout': (90, 5, 300),
        }
        for key, (default, low, high) in limits.items():
            setattr(s, key, number(flat.get(key), default, low, high))
        for key in ('auto_update_trust', 'openai_enabled', 'synthid_enabled', 'llm_enabled'):
            setattr(s, key, flag(flat.get(key), getattr(s, key)))
        for key in ('proxy', 'trust_bundle_path', 'llm_provider_id', 'synthid_push_filename'):
            setattr(s, key, str(flat.get(key, getattr(s, key)) or '').strip())
        s.openai_key = secret(str(flat.get('openai_key', '') or ''))
        # Secrets may be provided directly or as env:NAME. repr=False keeps them out of logs.
        s.synthid_refresh_token = secret(str(flat.get('synthid_refresh_token', '') or ''))
        s.synthid_bg_token = secret(str(flat.get('synthid_bg_token', '') or ''))
        return s
