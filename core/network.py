"""Bounded HTTP for trusted providers and DNS-pinned image downloads."""
from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin, urlsplit

import aiohttp
import httpx


class SafeError(Exception):
    """Messages are safe to show: never include credentials, URLs, or raw bodies."""


@dataclass
class JsonResponse:
    status: int
    data: Any
    headers: dict[str, str]


class HTTP:
    def __init__(self, timeout: float = 35, proxy: str = '', *, transport=None):
        self.client = httpx.AsyncClient(
            timeout=timeout, proxy=proxy or None, follow_redirects=False,
            trust_env=False, transport=transport,
            limits=httpx.Limits(max_connections=16, max_keepalive_connections=8),
        )

    async def json(self, method: str, url: str, *, max_bytes: int = 2_000_000, **kwargs) -> JsonResponse:
        async with self.client.stream(method, url, **kwargs) as res:
            chunks = bytearray()
            async for chunk in res.aiter_bytes():
                chunks.extend(chunk)
                if len(chunks) > max_bytes:
                    raise SafeError('检测服务的响应过大。')
            # Failed HTTP statuses need no body; do not echo provider error messages.
            data: Any = None
            if 200 <= res.status_code < 300 and chunks:
                try:
                    data = json.loads(chunks)
                except (ValueError, UnicodeError) as exc:
                    raise SafeError('检测服务返回的不是有效 JSON。') from exc
            return JsonResponse(res.status_code, data, dict(res.headers))

    async def empty(self, method: str, url: str, **kwargs) -> int:
        async with self.client.stream(method, url, **kwargs) as res:
            return res.status_code

    async def close(self) -> None:
        await self.client.aclose()


def provider_error(provider: str, status: int) -> SafeError:
    text = {
        400: '请求被拒绝；请检查支持的图片格式和服务配置。',
        401: '凭据无效或已过期。',
        403: '没有访问权限，或该服务尚未向此项目开放。',
        404: '接口或模型不可用，或此账户没有访问权限。',
        413: '图片超过服务允许的大小。',
        429: '服务端限流；本次没有完成检测，请稍后重试。',
    }.get(status, '检测请求失败。')
    return SafeError(f'{provider}：{text}（HTTP {status}）')


def endpoint(value: str, *, https_only: bool = True) -> str:
    p = urlsplit(value)
    if p.scheme not in ({'https'} if https_only else {'http', 'https'}) or not p.hostname:
        raise SafeError('服务端点必须是有效的 HTTPS 地址。')
    if p.username or p.password or p.query or p.fragment:
        raise SafeError('服务端点不能包含密码、查询参数或片段。')
    return value.rstrip('/')


def same_origin(a: str, b: str) -> bool:
    def origin(u: str):
        p = urlsplit(u)
        return p.scheme, p.hostname, p.port or (443 if p.scheme == 'https' else 80)
    return origin(a) == origin(b)


def validate_image_url(url: str) -> None:
    p = urlsplit(url)
    if p.scheme not in ('https', 'http') or not p.hostname or p.username or p.password:
        raise SafeError('图片地址无效。')
    if p.fragment:
        raise SafeError('图片地址不能包含 URL 片段。')
    return


async def download(url: str, max_bytes: int) -> bytes:
    connector = aiohttp.TCPConnector(use_dns_cache=False)
    timeout = aiohttp.ClientTimeout(total=35, connect=10)
    # No proxy for untrusted media URLs: a remote proxy would resolve DNS again.
    async with aiohttp.ClientSession(connector=connector, timeout=timeout, trust_env=False,
                                     auto_decompress=False) as session:
        async with asyncio.timeout(40):
            for _ in range(4):
                validate_image_url(url)
                async with session.get(url, allow_redirects=False) as res:
                    if res.status in (301, 302, 303, 307, 308):
                        if not res.headers.get('Location'):
                            raise SafeError('图片重定向缺少目标。')
                        url = urljoin(url, res.headers['Location'])
                        continue
                    if res.status != 200:
                        raise SafeError(f'下载图片失败（HTTP {res.status}）。')
                    if res.content_length and res.content_length > max_bytes:
                        raise SafeError('图片文件过大。')
                    data = bytearray()
                    async for chunk in res.content.iter_chunked(65536):
                        data.extend(chunk)
                        if len(data) > max_bytes:
                            raise SafeError('图片文件过大。')
                    return bytes(data)
    raise SafeError('图片重定向次数过多。')
