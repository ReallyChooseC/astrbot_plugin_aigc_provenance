from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import io
import os
import re
import warnings
from pathlib import Path
from urllib.parse import unquote, urlsplit

from PIL import Image

from .models import ImageInput
from .network import SafeError, download

_MIME_SUFFIX = {
    'image/png': '.png',
    'image/jpeg': '.jpg',
    'image/webp': '.webp',
    'image/bmp': '.bmp',
    'image/tiff': '.tiff',
    'image/gif': '.gif',
    'image/avif': '.avif',
    'image/heic': '.heic',
    'image/heif': '.heif',
    'video/mp4': '.mp4',
    'video/quicktime': '.mov',
    'video/webm': '.webm',
}

_PILLOW_MIMES = {
    'PNG': 'image/png',
    'JPEG': 'image/jpeg',
    'WEBP': 'image/webp',
    'BMP': 'image/bmp',
    'TIFF': 'image/tiff',
    'GIF': 'image/gif',
    'AVIF': 'image/avif',
    'HEIF': 'image/heif',
}


def _detect_isobmff_or_video_mime(data: bytes) -> str | None:
    if len(data) >= 16 and data[4:8] == b'ftyp':
        brands = [data[8:12].decode('latin1', errors='ignore')]
        end = min(len(data), 64)
        for off in range(16, end - 3, 4):
            brands.append(data[off:off + 4].decode('latin1', errors='ignore'))
        if any(b in ('avif', 'avis') for b in brands):
            return 'image/avif'
        if any(b in ('heic', 'heix', 'hevc', 'hevx') for b in brands):
            return 'image/heic'
        if any(b in ('mif1', 'msf1') for b in brands):
            return 'image/heif'
        if brands[0] == 'qt  ':
            return 'video/quicktime'
        return 'video/mp4'
    if len(data) >= 4 and data[:4] == b'\x1a\x45\xdf\xa3':
        return 'video/webm'
    return None


def checked_image(data: bytes, max_pixels: int, *, allow_video: bool = False) -> str:
    """Validate without saving/re-encoding: preserve provenance bytes exactly."""
    magic_mime = _detect_isobmff_or_video_mime(data)
    if magic_mime and magic_mime.startswith('video/'):
        if not allow_video:
            raise SafeError('当前模式仅支持静态图片。')
        return magic_mime

    try:
        with warnings.catch_warnings():
            warnings.simplefilter('error', Image.DecompressionBombWarning)
            with Image.open(io.BytesIO(data)) as image:
                if image.width * image.height > max_pixels:
                    raise SafeError('图片像素数超过上限。')
                mime = _PILLOW_MIMES.get(image.format or '')
                if not mime:
                    raise SafeError('目前支持 PNG、JPEG、WebP、BMP、TIFF、AVIF、HEIC/HEIF 及静态 GIF 图片，请换一种格式发送。')
                if getattr(image, 'n_frames', 1) > 1:
                    raise SafeError('暂不支持动图，请发送原始静态图片或视频。')
                image.verify()
                return mime
    except SafeError:
        raise
    except Exception as exc:
        if magic_mime in ('image/avif', 'image/heic', 'image/heif'):
            return magic_mime
        raise SafeError('图片损坏、格式不支持，或超过安全上限。') from exc


def local_file(value: str) -> Path:
    """Resolve a local attachment path or file URI; no directory whitelist."""
    if value.startswith('file:'):
        u = urlsplit(value)
        value = ('//' + u.netloc + u.path) if u.netloc not in ('', 'localhost') else unquote(u.path)
        if os.name == 'nt' and re.match(r'^/[A-Za-z]:/', value):
            value = value[1:]
    p = Path(value).expanduser()
    if not p.is_file():
        raise SafeError('原文件不存在，请重新发送。')
    return p


def read_limited(path: Path, max_bytes: int) -> bytes:
    with path.open('rb') as f:
        data = f.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise SafeError('文件过大。')
    return data


async def ingest(source: str, directory: Path, *, max_bytes: int, max_pixels: int,
                 allow_video: bool = True, max_video_bytes: int | None = None,
                 media_kind_hint: str = 'image') -> ImageInput:
    if not isinstance(source, str) or not source:
        raise SafeError('消息中没有可读取的原图或视频。')
    limit_bytes = (max_video_bytes or max_bytes) if (allow_video and media_kind_hint == 'video') else max_bytes
    source_url = ''
    if source.startswith(('https://', 'http://')):
        data = await download(source, limit_bytes)
        source_url = source
    elif source.startswith(('base64://', 'data:')):
        if source.startswith('base64://'):
            text = source[9:]
        else:
            head, sep, text = source.partition(',')
            if not sep or not (head.lower().startswith('data:image/') or head.lower().startswith('data:video/')) or ';base64' not in head.lower():
                raise SafeError('媒体内联数据无效。')
        if len(text) > ((limit_bytes + 2) // 3) * 4 + 4:
            raise SafeError('文件过大。')
        try:
            data = base64.b64decode(text, validate=True)
        except (ValueError, binascii.Error) as exc:
            raise SafeError('媒体 Base64 数据无效。') from exc
    else:
        p = await asyncio.to_thread(local_file, source)
        data = await asyncio.to_thread(read_limited, p, limit_bytes)
    if not data or len(data) > limit_bytes:
        raise SafeError('文件为空或过大。')
    mime = await asyncio.to_thread(checked_image, data, max_pixels, allow_video=allow_video)
    if not mime.startswith('video/') and len(data) > max_bytes:
        raise SafeError('图片文件过大。')
    suffix = _MIME_SUFFIX[mime]
    path = directory / ('input' + suffix)
    await asyncio.to_thread(path.write_bytes, data)
    return ImageInput(path, mime, len(data), hashlib.sha256(data).hexdigest(), source_url)

# Attachment components and quoted messages
IMAGE_NAME = re.compile(r'\.(?:png|jpe?g|webp|gif|bmp|avif|heic|heif|tiff?)$', re.IGNORECASE)
VIDEO_NAME = re.compile(r'\.(?:mp4|m4v|mov|webm)$', re.IGNORECASE)
NATURAL_PATTERN = r'(?i)^\s*ai吗[?？]?\s*$'


class NoMediaError(SafeError):
    """Raised when a message carries no image or video attachment."""


def value(obj, key: str, default=None):
    return obj.get(key, default) if isinstance(obj, dict) else getattr(obj, key, default)


def kind(component) -> str:
    raw = value(component, 'type', '')
    return str(getattr(raw, 'value', raw)).lower()


def body(component):
    data = value(component, 'data')
    return data if isinstance(data, dict) else component


def media_kind_of(component) -> str | None:
    c_kind = kind(component)
    if c_kind == 'image':
        return 'image'
    if c_kind == 'video':
        return 'video'
    if c_kind == 'file':
        payload = body(component)
        name = str(value(payload, 'name', '') or value(payload, 'file_name', '') or value(payload, 'title', '') or '')
        if IMAGE_NAME.search(name):
            return 'image'
        if VIDEO_NAME.search(name):
            return 'video'
    return None


def sources(component) -> list[str]:
    payload = body(component)
    if media_kind_of(component) is None:
        return []
    candidates = [value(payload, k, '') for k in ('url', 'file', 'path', 'src')]
    candidates = [v for v in candidates if isinstance(v, str) and v.strip()]
    # Prefer a platform-provided download URL to an opaque QQ/Telegram file ID.
    unique = list(dict.fromkeys(candidates))
    usable = [s for s in unique if s.startswith(('http://', 'https://', 'base64://', 'data:image/', 'data:video/', 'file:'))
              or s.startswith(('/', '\\')) or re.match(r'^[A-Za-z]:[\\/]', s)]
    return usable


def _file_id_of(component) -> str:
    if kind(component) != 'file' or media_kind_of(component) is None:
        return ''
    payload = body(component)
    for k in ('file_id', 'id', 'file'):
        raw = value(payload, k, '')
        if isinstance(raw, str) and raw.strip():
            return raw.strip()
    return ''


def _pick_with_kind(chain: list) -> tuple[str, str] | None:
    # Only the first actual attached image or video is examined per invocation.
    for c in chain:
        m_kind = media_kind_of(c)
        if m_kind is None:
            continue
        candidates = sources(c)
        if candidates:
            return candidates[0], m_kind
    return None


def pick(chain: list) -> str | None:
    found = _pick_with_kind(chain)
    return found[0] if found else None


def has_media_candidate(event) -> bool:
    """Fast local check: True if message has an image/video/file or a reply that may contain one."""
    chain = list(getattr(event.message_obj, 'message', []) or [])
    for c in chain:
        if media_kind_of(c) is not None or kind(c) == 'reply':
            return True
    return False


async def _resolve_onebot_file_url(event, chain: list) -> tuple[str, str] | None:
    if event.get_platform_name() != 'aiocqhttp' or getattr(event, 'bot', None) is None:
        return None
    for c in chain:
        m_kind = media_kind_of(c)
        file_id = _file_id_of(c)
        if not m_kind or not file_id:
            continue
        group_id = str(event.get_group_id() or '')
        try:
            async with asyncio.timeout(10):
                if group_id and group_id.isdigit():
                    res = await event.bot.call_action('get_group_file_url', group_id=int(group_id), file_id=file_id)
                else:
                    res = await event.bot.call_action('get_private_file_url', file_id=file_id)
            data = res.get('data', res) if isinstance(res, dict) else {}
            url = data.get('url', '') if isinstance(data, dict) else ''
            if isinstance(url, str) and url.startswith(('http://', 'https://')):
                return url, m_kind
        except Exception:
            continue
    return None


async def extract_source(event) -> str:
    chain = list(getattr(event.message_obj, 'message', []) or [])
    if found := _pick_with_kind(chain):
        event._aigc_provenance_source_message_id = getattr(event.message_obj, 'message_id', None)
        event._aigc_provenance_media_kind = found[1]
        return found[0]
    if resolved := await _resolve_onebot_file_url(event, chain):
        event._aigc_provenance_source_message_id = getattr(event.message_obj, 'message_id', None)
        event._aigc_provenance_media_kind = resolved[1]
        return resolved[0]
    replies = [c for c in chain if kind(c) == 'reply']
    for reply in replies:
        quoted = value(reply, 'chain') or []
        if isinstance(quoted, list):
            if found := _pick_with_kind(quoted):
                event._aigc_provenance_source_message_id = value(body(reply), 'id')
                event._aigc_provenance_media_kind = found[1]
                return found[0]
            if resolved := await _resolve_onebot_file_url(event, quoted):
                event._aigc_provenance_source_message_id = value(body(reply), 'id')
                event._aigc_provenance_media_kind = resolved[1]
                return resolved[0]
    # OneBot may provide only an ID; fetch exactly that replied message, never arbitrary text IDs.
    if replies and event.get_platform_name() == 'aiocqhttp' and getattr(event, 'bot', None) is not None:
        raw_id = value(body(replies[0]), 'id')
        if not re.fullmatch(r'-?\d{1,20}', str(raw_id or '')):
            raise SafeError('无法读取这条引用消息，请直接发送原图或视频。')
        try:
            async with asyncio.timeout(10):
                raw = await event.bot.get_msg(message_id=int(raw_id))
        except Exception as exc:
            raise SafeError('没能获取到回复的图片或视频，请直接发送原文件。') from exc
        data = raw.get('data', raw) if isinstance(raw, dict) else {}
        if not isinstance(data, dict):
            raise SafeError('无法读取引用消息中的媒体信息，请直接发送原文件。')
        current_group = str(event.get_group_id() or '')
        returned_group = str(data.get('group_id') or '')
        if returned_group and returned_group != current_group:
            raise SafeError('引用内容不属于当前会话。')
        quoted = data.get('message')
        if isinstance(quoted, list):
            if found := _pick_with_kind(quoted):
                event._aigc_provenance_source_message_id = raw_id
                event._aigc_provenance_media_kind = found[1]
                return found[0]
            if resolved := await _resolve_onebot_file_url(event, quoted):
                event._aigc_provenance_source_message_id = raw_id
                event._aigc_provenance_media_kind = resolved[1]
                return resolved[0]
    raise NoMediaError('请发送一张图片或视频并输入 ai吗，或回复图片/视频发送“ai吗”。')
