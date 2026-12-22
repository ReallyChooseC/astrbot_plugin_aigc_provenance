"""SynthID web detection: response codecs, HTTP transport, login state and AstrBot adapter.

Kept in one module so the wire format and its state machine can be reviewed together.
"""
from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import json
import math
import os
import re
import tempfile
import time
import uuid
import weakref
from contextlib import asynccontextmanager
from dataclasses import dataclass, field, replace
from datetime import timezone
from decimal import Decimal, InvalidOperation
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any

import httpx
from astrbot.api import logger

from .models import Evidence, ImageInput, Settings
from .synthid_browser import BrowserError, browser_extra_budget, ensure_browser, mint_token

RPC_ID = 'vZ4jac'
DROPZONE = '/synthid-demo-drop-zone/ttl_1d/'
MAX_REPLY = 4 << 20


class SynthIdError(Exception):
    """Only a category and optional numeric metadata can reach the UI."""

    def __init__(self, kind, message='', code=None, retry_after=None, network_code=None):
        super().__init__(kind)
        self.kind = kind
        self.message = message
        self.code = code
        self.retry_after = retry_after
        self.network_code = network_code


def compact(value) -> str:
    return json.dumps(value, separators=(',', ':'), allow_nan=False)


def detection_form(mime: str, location: str) -> dict[str, str]:
    media = [mime] + [None] * 5 + [location]
    options = [None, [[media]], 0]
    if mime.startswith('video/'):
        options.extend([None] * 3 + [30])
    method = [RPC_ID, compact([options]), None, 'generic']
    return {'f.req': compact([[method]])}


def _quota_wait(message: Any) -> int | None:
    """Parse the service's human duration without retaining its user identifier."""
    if not isinstance(message, str) or not (message.startswith(';') and message.endswith(';')):
        return None
    prefix, split, clock = message[1:-1].casefold().partition('. please wait for ')
    if not split or len(clock) > 48 or len(prefix) > 320:
        return None
    label, _, target = prefix.partition(' quota exceeded for user ')
    account, _, medium = target.partition(' and modality ')
    if (
        medium not in {'image', 'video', 'audio'}
        or not re.fullmatch('[a-z][ a-z0-9_-]*', label)
        or not re.fullmatch('[a-z0-9_-]+', account)
    ):
        return None
    remaining = clock.removeprefix('-')
    if not remaining:
        return None
    total = Decimal(0)
    for unit, scale in zip('hms', (3600, 60, 1)):
        amount, found, tail = remaining.partition(unit)
        if found:
            digits = r'[0-9]{1,9}' + (r'(?:\.[0-9]{1,9})?' if unit == 's' else '')
            if not re.fullmatch(digits, amount):
                return None
            total += Decimal(amount) * scale
            remaining = tail
    return None if remaining else math.ceil(total)


def _batches(text: str):
    # Validate JSON inside each declared byte window. The leading separator LF
    # can be counted by the sender or excluded from its reported length.
    if len(text) > MAX_REPLY:
        raise ValueError
    raw = text.lstrip().removeprefix(")]}'").encode('utf-8')
    if len(raw) > MAX_REPLY:
        raise ValueError
    pos = 0
    header = re.compile(rb'\s*(\d{1,8})[ \t]*\r?\n')
    while pos < len(raw):
        match = header.match(raw, pos)
        if match is None:
            if not raw[pos:].strip():
                return
            rows = json.loads(raw[pos:].decode())
            pos = len(raw)
        else:
            begin = match.end()
            end = begin + int(match[1])
            if end <= begin or end > len(raw) + 1:
                raise ValueError
            # A header immediately following a counted separator can contribute
            # its first digit to the lookahead window. Never consume that digit.
            if end > len(raw) or raw[end - 1] not in b'] \r\t\n':
                end -= 1
            rows = json.loads(raw[begin:end].decode())
            pos = end
        if not isinstance(rows, list):
            raise ValueError
        yield from rows


def _slot(row, index):
    return row[index] if isinstance(row, list) and index < len(row) else None


def _duration(record):
    if not isinstance(record, list):
        raise ValueError
    units = _slot(record, 3)
    if units is None:
        return 0
    if not isinstance(units, list):
        raise ValueError
    total = Decimal(0)
    for value, limit, divisor in zip(units, (10**12, 10**9 - 1), (1, 10**9)):
        if value is not None:
            if not re.fullmatch(r'\d{1,13}(?:\.\d{1,9})?', str(value)):
                raise ValueError
            number = Decimal(str(value))
            if number > limit:
                raise ValueError
            total += number / divisor
    return math.ceil(total)


def _rpc_failure(info):
    number = _slot(info, 0)
    if type(number) is not int:
        raise ValueError
    category = {3: 'request', 7: 'permission', 8: 'rate-limit', 13: 'server', 16: 'auth'}.get(
        number, 'response'
    )
    delay = _quota_wait(_slot(info, 1)) if number in {7, 8} else None
    if delay is not None:
        category = 'rate-limit'
    return SynthIdError(category, code=number, retry_after=delay)


def _verdict(row):
    state = _slot(row, 0)
    if type(state) is not int:
        raise ValueError
    match state:
        case 1:
            why = _slot(row, 9)
            return dict(status='uncertain', reason=why if type(why) is int else None)
        case 2:
            return dict(status='not_detected')
        case 3:
            kind, brand, level = (_slot(row, n) for n in (10, 11, 12))
            origin = None
            if type(kind) is int:
                if kind == 1:
                    origin = 'google'
                if kind == 2 and isinstance(brand, str):
                    visible = ''.join(ch if ch.isprintable() else ' ' for ch in brand)
                    origin = ' '.join(visible.split())[:96].strip() or None
            grades = {4: 'medium', 5: 'high', 6: 'very-high'}
            return dict(
                status='detected',
                source=origin,
                confidence=grades.get(level) if type(level) is int else None,
            )
        case _:
            raise ValueError


def parse_synthid_response(text: str) -> dict[str, Any]:
    try:
        for packet in _batches(text):
            if not isinstance(packet, list) or packet[:2] != ['wrb.fr', RPC_ID]:
                continue
            content = _slot(packet, 2)
            if content is None:
                raise _rpc_failure(_slot(packet, 5))
            if not isinstance(content, str):
                raise ValueError
            result = _slot(json.loads(content), 0)
            quota = _slot(result, 6)
            if quota is not None and quota != []:
                return dict(status='quota_exceeded', retry_after_seconds=_duration(_slot(quota, 0)))
            return _verdict(_slot(_slot(result, 4), 0))
    except (ValueError, TypeError, RecursionError, InvalidOperation, AttributeError):
        pass
    raise SynthIdError('response')

#------- stored login state and per-account admission -------
_IDENTIFIER = re.compile(r'[\w-]{1,128}', re.ASCII)


def _printable(value):
    return (
        isinstance(value, str)
        and 0 < len(value) <= 65536
        and value.isascii()
        and value.isprintable()
        and ' ' not in value
    )


def decode_jwt_claims(token: str) -> dict:
    """Read expiry and account hints only. The server authenticates the token."""
    try:
        _, encoded, _ = token.split('.')
        value = json.loads(base64.urlsafe_b64decode(encoded + '=' * (-len(encoded) % 4)))
        if isinstance(value, dict):
            return value
    except (ValueError, binascii.Error, AttributeError, RecursionError):
        pass
    return {}


def _owner(payload):
    ids = [payload[k] for k in ('sub', 'user_id') if k in payload]
    if ids and all(isinstance(x, str) and _IDENTIFIER.fullmatch(x) and x == ids[0] for x in ids):
        return ids[0]
    return ''


@dataclass(frozen=True, repr=False)
class SynthIdCredentials:
    refresh_token: str
    push_filename: str = ''
    bg_token: str = ''
    user_id: str = ''

    @property
    def automatic(self):
        return not self.push_filename


def parse_credentials(refresh_token: str, push_filename: str, bg_token: str) -> SynthIdCredentials:
    values = (refresh_token, push_filename, bg_token)
    if not all(isinstance(item, str) for item in values):
        raise SynthIdError('config')
    refresh, path, proof = (item.strip() for item in values)
    if not _printable(refresh):
        raise SynthIdError('config')
    if not path and not proof:
        return SynthIdCredentials(refresh)
    path = path.removeprefix(DROPZONE)
    match path.split('/'):
        case ['users', uid, 'files', key] if _IDENTIFIER.fullmatch(uid) and _IDENTIFIER.fullmatch(key):
            pass
        case _:
            raise SynthIdError('config')
    if proof.startswith('['):
        try:
            entry = json.loads(proof)
        except (ValueError, RecursionError):
            raise SynthIdError('config') from None
        if not isinstance(entry, list) or len(entry) < 6:
            raise SynthIdError('config')
        if entry[0] not in (None, '') and _owner(decode_jwt_claims(entry[0])) != uid:
            raise SynthIdError('config')
        proof = entry[5]
    if not _printable(proof) or not proof.startswith('!') or len(proof) == 1:
        raise SynthIdError('config')
    return SynthIdCredentials(refresh, path, proof, uid)


def credentials_complete(refresh_token, push_filename, bg_token):
    try:
        parse_credentials(refresh_token, push_filename, bg_token)
    except SynthIdError:
        return False
    return True


@dataclass(frozen=True, repr=False)
class Login:
    uid: str
    access: str
    renewal: str
    expiry: float
    stamp: int

    @classmethod
    def parse(cls, access, renewal, expected, stamp):
        claims = decode_jwt_claims(access)
        uid = _owner(claims)
        expires = claims.get('exp')
        if (
            not uid
            or (expected and uid != expected)
            or not _printable(renewal)
            or not _printable(access)
            or type(expires) not in (int, float)
            or not math.isfinite(expires)
            or type(stamp) is not int
            or stamp < 0
        ):
            raise ValueError
        return cls(uid, access, renewal, expires, stamp)


def fingerprint(value):
    return hashlib.blake2b(value.encode(), digest_size=24, person=b'astr-synthid-v2').hexdigest()


class SessionStore:
    """Read older installations in place. New stores use a versioned key."""

    def __init__(self, root: Path, config: SynthIdCredentials):
        self.config = config
        self.directory = root / 'synthid-manual'
        self.key = fingerprint(config.refresh_token)
        self.path = self.directory / ('session-' + self.key + '.json')
        self.current: Login | None = None

    def _legacy_files(self):
        # v0.3.1 files can be indexed before or after account discovery.
        for name in dict.fromkeys((self.config.user_id, '')):
            legacy = hashlib.sha256(
                b'\x00'.join((name.encode(), self.config.refresh_token.encode()))
            ).hexdigest()
            yield self.directory / (legacy + '.json')

    def _load(self):
        for path in (self.path, *self._legacy_files()):
            try:
                if path.is_symlink() or path.stat().st_size > 256 * 1024:
                    continue
                record = json.loads(path.read_bytes())
                session = Login.parse(
                    record['idToken'], record['refreshToken'], self.config.user_id, record['updatedAt']
                )
                return path, session
            except FileNotFoundError:
                continue
            except (KeyError, TypeError, ValueError, OSError, OverflowError, RecursionError):
                logger.warning('SynthID 跳过不可用的会话文件。')
        return self.path, None

    async def restore(self):
        path, saved = await asyncio.to_thread(self._load)
        if saved and (not self.current or self.current.stamp < saved.stamp):
            self.current = saved
            self.path = path

    def _write(self, value: Login):
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        doc = dict(idToken=value.access, updatedAt=value.stamp, refreshToken=value.renewal)
        file = tempfile.NamedTemporaryFile(dir=self.directory, delete=False)
        try:
            with file:
                file.write(compact(doc).encode())
                file.flush()
                os.fsync(file.fileno())
            os.replace(file.name, self.path)
        finally:
            Path(file.name).unlink(missing_ok=True)

    async def remember(self, response):
        try:
            existing = self.current
            expected = existing.uid if existing else self.config.user_id
            replacement = response.get('refresh_token') or self.renewal
            session = Login.parse(response['id_token'], replacement, expected, time.time_ns() // 1000000)
            if response.get('user_id', session.uid) != session.uid or session.expiry <= time.time():
                raise ValueError
        except (ValueError, KeyError, AttributeError, TypeError, OverflowError):
            raise SynthIdError('response') from None
        self.current = session
        try:
            await asyncio.to_thread(self._write, session)
        except OSError:
            logger.warning('SynthID 会话只保存在内存中。请检查数据目录的写入权限。')
        return session

    @property
    def renewal(self):
        return self.current.renewal if self.current else self.config.refresh_token


@dataclass
class _Lane:
    mutex: asyncio.Lock = field(default_factory=asyncio.Lock)
    active: int = 0
    until: float = 0

    def check(self, now):
        if self.until > now:
            raise SynthIdError('rate-limit', retry_after=math.ceil(self.until - now))


_pools = weakref.WeakKeyDictionary()


@asynccontextmanager
async def serialize(key: str):
    """Admission includes the current job. Use monotonic deadlines across instances."""
    loop = asyncio.get_running_loop()
    lanes = _pools.setdefault(loop, {})
    lane = lanes.setdefault(key, _Lane())

    def release_idle():
        if lane.active == 0 and lane.until <= loop.time() and lanes.get(key) is lane:
            lanes.pop(key)

    lane.check(loop.time())
    if lane.active >= 4:
        raise SynthIdError('busy')
    lane.active += 1
    try:
        async with lane.mutex:
            lane.check(loop.time())
            try:
                yield
            except SynthIdError as err:
                if err.kind == 'rate-limit':
                    lane.until = loop.time() + (err.retry_after or 60)
                    loop.call_at(lane.until, release_idle)
                raise
    finally:
        lane.active -= 1
        release_idle()

#------- web transport -------
SITE = 'https://synthid.com'
UPLOAD = 'https://content-push.googleapis.com/upload/'
RENEW = 'https://securetoken.googleapis.com/v1/token?key=AIzaSyCjADz3UffE3DF5HZ--7MgVEXrbt6Bgcck'
RPC = SITE + '/_/WatermarkApp/data/batchexecute'
FORM = 'application/x-www-form-urlencoded;charset=UTF-8'
MEDIA = {f'image/{x}': x for x in 'png bmp webp avif gif heif heic tiff'.split()}
MEDIA.update({'image/jpeg': 'jpg', 'video/quicktime': 'mov', 'video/webm': 'webm', 'video/mp4': 'mp4'})


def retry_delay(value):
    try:
        seconds = float(value)
    except (TypeError, ValueError, OverflowError):
        try:
            dt = parsedate_to_datetime(value)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            seconds = dt.timestamp() - time.time()
        except (TypeError, ValueError, OverflowError, OSError, AttributeError):
            return 60
    return math.ceil(seconds) if 0 < seconds < 10**12 else 60


def check_status(status, headers, renewing):
    if 200 <= status < 300:
        return
    if status == 429:
        raise SynthIdError('rate-limit', code=status, retry_after=retry_delay(headers.get('retry-after')))
    if status == 401 or (renewing and status in (400, 403)):
        raise SynthIdError('auth', code=status)
    if status in (408, 504):
        raise SynthIdError('timeout', code=status)
    category = {403: 'permission', 400: 'request', 413: 'request', 415: 'request'}
    raise SynthIdError(category.get(status, 'server' if status >= 500 else 'response'), code=status)


class WebService:
    def __init__(self, client, timeout):
        self.client = client
        self.timeout = timeout

    async def exchange(self, endpoint, *, headers=None, **options):
        common = {
            'Referer': SITE + '/',
            'Origin': SITE,
            'User-Agent': (
                'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
                '(KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36'
            ),
        }
        async with self.client.stream(
            'POST',
            endpoint,
            headers=common | (headers or {}),
            timeout=self.timeout,
            follow_redirects=False,
            **options,
        ) as res:
            check_status(res.status_code, res.headers, endpoint == RENEW)
            body = bytearray()
            async for part in res.aiter_bytes():
                if len(part) + len(body) > MAX_REPLY:
                    raise SynthIdError('response')
                body.extend(part)
            try:
                return res.headers, body.decode('utf-8')
            except UnicodeError:
                raise SynthIdError('response') from None

    async def login(self, store, *, renew=False):
        if not renew and store.current and store.current.expiry > time.time() + 180:
            return store.current
        _, raw = await self.exchange(
            RENEW, data=dict(refresh_token=store.renewal, grant_type='refresh_token')
        )
        try:
            reply = json.loads(raw)
        except (ValueError, RecursionError):
            raise SynthIdError('response') from None
        return await store.remember(reply)

    async def upload(self, media, data, destination):
        # These fixed application identifiers are part of the captured web request.
        base = {
            'Push-Filename': destination,
            'Push-ID': 'feeds/szvztmw263lqqp',
            'Authorization': 'Basic amI5dChNbS0qNjFlczJJVzpyZyRHNUp1QENpV29OJVNS',
            'Content-Type': FORM,
        }
        kind = media.partition('/')[0]
        start, _ = await self.exchange(
            UPLOAD,
            content=f'file_name {kind}.{MEDIA[media]}'.encode(),
            headers=base
            | {
                'X-Goog-Upload-Command': 'start',
                'X-Goog-Upload-Header-Content-Length': str(len(data)),
                'X-Goog-Upload-Protocol': 'resumable',
            },
        )
        try:
            url = httpx.URL(start.get('x-goog-upload-url', ''))
        except httpx.InvalidURL:
            raise SynthIdError('response') from None
        if (
            url.scheme != 'https'
            or url.host != 'content-push.googleapis.com'
            or url.port not in (None, 443)
            or url.userinfo
            or url.fragment
            or not (url.path == '/upload' or url.path.startswith('/upload/'))
        ):
            raise SynthIdError('response')
        status, location = await self.exchange(
            url,
            content=data,
            headers=base | {'X-Goog-Upload-Offset': '0', 'X-Goog-Upload-Command': 'upload, finalize'},
        )
        expected = DROPZONE + destination
        if status.get('x-goog-upload-status') != 'final' or location.strip() != expected:
            raise SynthIdError('response')
        return expected

    async def verify(self, media, data, access, path, proof):
        blob = await self.upload(media, data, path)
        source = '/' + media.partition('/')[0] + '-detection'
        request = detection_form(media, blob)
        context = compact([access] + [None] * 4 + [proof])
        _, raw = await self.exchange(
            RPC,
            params={'rpcids': RPC_ID, 'source-path': source, 'hl': 'en-US', 'rt': 'c'},
            headers={'X-Same-Domain': '1', 'Content-Type': FORM, 'X-Goog-Ext-525006476-Jspb': context},
            data=request,
        )
        verdict = parse_synthid_response(raw)
        if verdict['status'] == 'quota_exceeded':
            raise SynthIdError('rate-limit', retry_after=verdict['retry_after_seconds'])
        return verdict

#------- AstrBot adapter -------
_BRANDS = {label.casefold(): label for label in ('OpenAI', 'Google', 'Apple', 'Kakao', 'HeyGen', 'NVIDIA')}
_LIMITATIONS = {
    6: '素材可能经过修改，或仅有部分区域包含生成内容',
    3: '可用于识别水印的细节太少',
    2: '像素尺寸不足，请发送更高分辨率的版本',
    1: '没有可供分析的内容',
    7: '时长超出检测范围',
    4: '每秒可用的画面太少',
    5: '画质不满足检测条件，请尝试原文件',
}
_GUIDANCE = {
    'permission': '服务未接受本次校验。请检查账号权限和校验配置。',
    'auth': '会话已失效，请重新配置 refresh_token。',
    'config': '请检查 refresh_token。旧版的两个手动参数需同时保留或同时清空。',
    'request': '请检查媒体格式和大小。图片上限为 20 MiB，视频上限为 100 MiB。',
    'response': '无法识别服务响应，未得出检测结论。',
    'busy': '当前账号已有多项检测任务，请等前面的任务完成。',
    'server': '服务暂时没有正常响应。',
    'cancelled': '插件已停止，本次未完成检测。',
    'file': '原文件无法读取，请重新发送。',
}
_BROWSER_HINT = {
    'deps': '自动安装 Chromium 运行库失败，请检查软件源和安装权限',
    'launch': '请检查浏览器可执行权限、共享库和 dynamic loader',
    'missing': '请检查 SYNTHID_BROWSER_PATH 所指向的程序',
    'timeout': '页面响应过慢，请检查连接',
    'protocol': '页面未返回预期的校验数据',
    'download': '浏览器组件下载中断，请检查代理配置',
    'network': '无法载入校验页面，请检查 DNS 和代理',
}


def display_source(source: str | None) -> str:
    return _BRANDS.get(source.casefold(), source) if source else ''


def format_synthid(result: dict, noun: str = '图片') -> str:
    match result:
        case {'status': 'detected'}:
            source = display_source(result.get('source'))
            if source:
                return f'{noun}带有 {source} 生成内容的 SynthID 水印。'
            return f'{noun}含 SynthID 水印，生成平台未知。'
        case {'status': 'not_detected'}:
            return f'未从该{noun}检出 SynthID 水印，来源仍待确认。'
        case {'status': 'uncertain'}:
            hint = _LIMITATIONS.get(result.get('reason'), '现有信息不足')
            return f'SynthID 无法确认{noun}来源。{hint}。'
        case _:
            raise SynthIdError('response')


def _diagnostic(error):
    stage, _, detail = error.message.partition(': ')
    return (stage if stage in _BROWSER_HINT else 'unknown'), detail


def describe_synthid_failure(error: SynthIdError, noun: str = '图片') -> str:
    if error.kind == 'browser':
        stage, _ = _diagnostic(error)
        advice = _BROWSER_HINT.get(stage, '请检查 Chromium 环境')
        return f'SynthID 自动校验浏览器未能生成令牌（{stage}）：{advice}。日志已附带 stage/detail。'
    if error.kind == 'rate-limit':
        if error.retry_after:
            return f'SynthID 当前限流，请等待 {error.retry_after} 秒后再提交。'
        return 'SynthID 可用额度不足，请稍后再提交。'
    if error.kind == 'network':
        labels = {
            'ENOTFOUND': '域名解析异常',
            'ECONNREFUSED': '对端拒绝连接',
            'ECONNRESET': '连接中断',
            'EAI_AGAIN': 'DNS 暂时不可用',
            'ETIMEDOUT': '连接超时',
        }
        note = labels.get(error.network_code)
        return (
            '连不上 SynthID'
            + (f'（{note}）' if note else '')
            + '，请检查插件中的「检测接口代理」和网络连接。'
        )
    if error.kind == 'timeout':
        return f'SynthID 检测超时，未取得{noun}结果。可在设置中延长等待时间。'
    return 'SynthID ' + _GUIDANCE.get(error.kind, '未完成本次检测。')


def _read_media(item: ImageInput):
    limit = (100 if item.is_video else 20) << 20
    if item.mime not in MEDIA or not 0 < item.size <= limit:
        raise SynthIdError('request')
    with item.path.open('rb') as file:
        data = file.read(item.size + 1)
    if len(data) != item.size:
        raise SynthIdError('file')
    return data


class SynthIdDetector:
    name = 'SynthID'

    def __init__(self, cfg: Settings, http, directory: Path):
        self.cfg = cfg
        self.http = http
        self.directory = directory
        self._closed = False
        self.store = None
        try:
            config = parse_credentials(
                cfg.synthid_refresh_token, cfg.synthid_push_filename, cfg.synthid_bg_token
            )
        except SynthIdError:
            return
        self.store = SessionStore(directory, config)

    def configured(self):
        return self.store is not None

    def mode_text(self):
        if not self.cfg.synthid_enabled:
            return '未启用'
        if self.store:
            return '自动校验' if self.store.config.automatic else '手动凭据'
        pair = [bool(self.cfg.synthid_push_filename.strip()), bool(self.cfg.synthid_bg_token.strip())]
        if any(pair) and (not all(pair) or not self.cfg.synthid_refresh_token):
            return '凭据不完整'
        return '凭据无效' if self.cfg.synthid_refresh_token else '未配置'

    def close(self):
        self._closed = True

    def timeout_for(self, image):
        return max(self.cfg.synthid_timeout, 120 if image.is_video else 0)

    def guard_timeout(self, image):
        extra = browser_extra_budget(self.directory) if self.store and self.store.config.automatic else 0
        return self.timeout_for(image) + extra + 5

    async def _mint_bg(self, user_id, timeout):
        try:
            executable = await ensure_browser(self.http, self.directory)
            return await asyncio.to_thread(
                mint_token,
                executable,
                user_id,
                self.directory / 'synthid-browser' / 'profiles',
                proxy=self.cfg.proxy,
                timeout=timeout,
            )
        except BrowserError as exc:
            raise SynthIdError('browser', f'{exc.kind}: {exc.message}') from None

    def _check_open(self):
        if self._closed:
            raise SynthIdError('cancelled')

    async def _attempt(self, service, login, item, data):
        self._check_open()
        config = self.store.config
        if config.automatic:
            name, proof = await self._mint_bg(login.uid, max(8, min(service.timeout, 40)))
            config = parse_credentials(config.refresh_token, name, proof)
        if config.user_id != login.uid:
            raise SynthIdError('config')
        self._check_open()
        return await service.verify(item.mime, data, login.access, config.push_filename, config.bg_token)

    async def _run(self, item):
        store = self.store
        if not store:
            raise SynthIdError('config')
        self._check_open()
        service = WebService(self.http.client, self.timeout_for(item))
        # Serialize refreshes even when automatic sign-in has not yet resolved the UID.
        async with serialize('session-' + store.key):
            self._check_open()
            data = await asyncio.to_thread(_read_media, item)
            await store.restore()
            login = await service.login(store)
            async with serialize('account-' + fingerprint(login.uid)):
                try:
                    return await self._attempt(service, login, item, data)
                except SynthIdError as err:
                    if err.kind != 'auth':
                        raise
                self._check_open()
                updated = await service.login(store, renew=True)
                return await self._attempt(service, updated, item, data)

    def _failure(self, error, noun):
        info = {'error_type': error.kind}
        if error.kind == 'browser':
            stage, message = _diagnostic(error)
            for secret in (self.cfg.synthid_refresh_token, self.cfg.synthid_bg_token, self.cfg.proxy):
                if secret:
                    message = message.replace(secret, '[redacted]')
            message = re.sub(r'https?://\S+|[A-Za-z0-9_.!-]{48,}', '[redacted]', message)
            info.update(stage=stage, detail=' '.join(message.split())[:240])
        if error.retry_after is not None:
            info['retry_after_seconds'] = error.retry_after
        if error.code is not None:
            info['code'] = error.code
        status = {'config': 'unavailable', 'timeout': 'timeout'}.get(error.kind, 'error')
        return Evidence(self.name, status, describe_synthid_failure(error, noun), details=info)

    async def __call__(self, image: ImageInput) -> Evidence:
        if not self.cfg.synthid_enabled:
            return Evidence(self.name, 'skipped', 'SynthID 已关闭。')
        image = replace(image, mime=image.mime.partition(';')[0].strip().lower())
        noun = '视频' if image.is_video else '图片'
        try:
            async with asyncio.timeout(self.guard_timeout(image) - 5):
                verdict = await self._run(image)
            kind = verdict['status']
            info = {k: v for k, v in verdict.items() if k != 'status'}
            if kind == 'detected':
                info['source'] = display_source(info.get('source')) or None
                info['signals'] = [dict(type='synthid', model=info['source'] or 'AI')]
            return Evidence(
                self.name,
                'inconclusive' if kind == 'uncertain' else kind,
                format_synthid(verdict, noun),
                kind == 'detected',
                info,
            )
        except SynthIdError as err:
            return self._failure(err, noun)
        except (httpx.TimeoutException, TimeoutError):
            category = 'timeout'
        except httpx.HTTPError as exc:
            network_code = None
            if isinstance(exc, httpx.ConnectError):
                network_code = 'ENOTFOUND' if 'getaddrinfo' in str(exc).lower() else 'ECONNREFUSED'
            elif isinstance(exc, (httpx.ReadError, httpx.WriteError, httpx.RemoteProtocolError)):
                network_code = 'ECONNRESET'
            return self._failure(SynthIdError('network', network_code=network_code), noun)
        except OSError:
            category = 'file'
        except Exception as exc:
            # Avoid exposing response bodies and session material in framework logs.
            return Evidence(
                self.name,
                'error',
                'SynthID 检测发生内部错误。',
                details={'error_type': 'internal', 'detail': type(exc).__name__},
            )
        return self._failure(SynthIdError(category), noun)
