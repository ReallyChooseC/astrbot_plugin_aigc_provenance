from __future__ import annotations

import asyncio
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any

import httpx

from .models import Evidence, ImageInput
from .network import SafeError, download, provider_error

TRUST_BASE = 'https://raw.githubusercontent.com/c2pa-org/conformance-public/main/trust-list/'
TRUST_FILES = ('C2PA-TRUST-LIST.pem', 'C2PA-TSA-TRUST-LIST.pem')
# AI-training permissions are NOT a declaration that pixels were generated.
AI_ACTIONS = {'c2pa.ai_generative', 'c2pa.trained_algorithmic_media', 'cawg.ai_inference'}
AI_SOURCES = {'trainedalgorithmicmedia', 'compositewithtrainedalgorithmicmedia'}


def clean(value: Any, length: int = 150) -> str:
    return re.sub(r'[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]', ' ', str(value or ''))[:length].strip()


def actions(manifest: dict) -> list[dict]:
    found: list[dict] = []
    for item in manifest.get('assertions', []) or []:
        if not isinstance(item, dict):
            continue
        label = str(item.get('label', '')).lower()
        if label == 'c2pa.actions' or label.startswith('c2pa.actions.'):
            data = item.get('data') or {}
            if isinstance(data, dict):
                found.extend(a for a in data.get('actions', []) if isinstance(a, dict))
    store = manifest.get('assertion_store') or {}
    if isinstance(store, dict):
        for label, data in store.items():
            if isinstance(label, str) and (label == 'c2pa.actions' or label.startswith('c2pa.actions.')) and isinstance(data, dict):
                found.extend(a for a in data.get('actions', []) if isinstance(a, dict))
    return found


def ai_action(a: dict) -> bool:
    source = str(a.get('digitalSourceType', '')).rstrip('/').rsplit('/', 1)[-1].lower()
    return str(a.get('action', '')).lower() in AI_ACTIONS or source in AI_SOURCES


def has_failures(node: Any) -> bool:
    if isinstance(node, dict):
        return any((key in ('failure', 'error') and bool(value)) or has_failures(value)
                   for key, value in node.items())
    if isinstance(node, list):
        return any(has_failures(x) for x in node)
    return False


def parse_c2pa(data: Any, *, anchors_loaded: bool) -> Evidence:
    if not isinstance(data, dict):
        return Evidence('C2PA', 'error', 'C2PA 响应格式无效。')
    manifests = data.get('manifests')
    if not manifests:
        return Evidence('C2PA', 'not_detected', '图片中没有找到可读取的 C2PA 凭证。')
    if not isinstance(manifests, dict):
        return Evidence('C2PA', 'error', 'C2PA 凭证结构无效。')
    active = data.get('active_manifest')
    m = manifests.get(active)
    if not isinstance(m, dict):
        return Evidence('C2PA', 'inconclusive', '有来源凭证，但无法确定当前有效凭证。')
    state = str(data.get('validation_state', '')).lower()
    validation = data.get('validation_results') or {}
    # No inference of "trusted" from a substring or a few success codes.
    trusted = anchors_loaded and state == 'trusted' and not has_failures(validation)
    # In legacy JSON, validation_status is a list of non-success validation findings.
    if data.get('validation_status'):
        trusted = False
    claim = m.get('claim') or {}
    sig = m.get('signature_info') or m.get('signature') or {}
    if not isinstance(claim, dict) or not isinstance(sig, dict):
        return Evidence('C2PA', 'error', 'C2PA 声明或签名信息结构无效。')
    generator = m.get('claim_generator') or claim.get('claim_generator') or ''
    if not generator:
        infos = m.get('claim_generator_info') or claim.get('claim_generator_info') or []
        if isinstance(infos, dict):
            infos = [infos]
        generator = ', '.join(clean(i.get('name')) for i in infos if isinstance(i, dict))
    issuer = clean(sig.get('issuer') or sig.get('cert_issuer') or '')
    details = {'validation_state': state or 'unknown', 'issuer': issuer,
               'generator_claim': clean(generator), 'anchors_loaded': anchors_loaded}
    ai = any(ai_action(a) for a in actions(m))
    if ai and trusted:
        return Evidence('C2PA', 'detected',
                        '凭证验证通过，记录显示图片含有 AI 生成或编辑的内容。', True, details)
    if ai:
        return Evidence('C2PA', 'inconclusive',
                        '凭证标注了 AI 内容，但签名或信任关系尚未验证，暂时无法确认。', False, details)
    if state == 'invalid' or has_failures(validation):
        return Evidence('C2PA', 'inconclusive', '存在内容凭证，但验证未通过。', False, details)
    return Evidence('C2PA', 'not_detected',
                    '找到了凭证，但其中没有可确认的 AI 生成或编辑记录。', False, details)


class TrustStore:
    def __init__(self, directory: Path, explicit_path: str = '', *, proxy: str = ''):
        self.explicit = explicit_path
        self.proxy = str(proxy or '').strip()
        self.path = Path(explicit_path).expanduser() if explicit_path else directory / 'c2pa-trust.json'

    async def _download_trust_file(self, url: str, max_bytes: int) -> bytes:
        if not self.proxy:
            return await download(url, max_bytes)
        # Only public official C2PA trust-list PEM URLs use the configured proxy.
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(20.0, connect=10.0),
            proxy=self.proxy,
            follow_redirects=True,
            trust_env=False,
        ) as client:
            async with client.stream('GET', url) as res:
                if res.status_code != 200:
                    raise SafeError(f'下载官方信任列表失败（HTTP {res.status_code}）。')
                data = bytearray()
                async for chunk in res.aiter_bytes():
                    data.extend(chunk)
                    if len(data) > max_bytes:
                        raise SafeError('官方信任列表文件过大。')
                return bytes(data)

    def usable(self) -> bool:
        try:
            if not self.path.is_file() or self.path.stat().st_size > 1_000_000:
                return False
            text = self.path.read_text('utf-8')
            from cryptography import x509
            if text.lstrip().startswith('{'):
                content = json.loads(text)
                roots = content.get('anchors', [])
                if not isinstance(roots, list) or not any(r.get('trust_kind') == 'manifest' for r in roots if isinstance(r, dict)):
                    return False
                return all(isinstance(r, dict) and bool(x509.load_pem_x509_certificates(
                    str(r.get('trust_anchors', '')).encode())) for r in roots)
            return bool(x509.load_pem_x509_certificates(text.encode()))
        except (OSError, UnicodeError, ValueError, TypeError, AttributeError):
            return False

    async def refresh(self, force: bool = False) -> bool:
        if self.explicit:
            return self.usable()
        if not force and self.usable() and time.time() - self.path.stat().st_mtime < 7 * 86400:
            return True
        # Downloads only public certificates, never user images. All-or-nothing update.
        blobs = await asyncio.gather(*(self._download_trust_file(TRUST_BASE + name, 300_000) for name in TRUST_FILES))
        for blob in blobs:
            from cryptography import x509
            try:
                certs = x509.load_pem_x509_certificates(blob)
            except ValueError as exc:
                raise SafeError('官方信任列表不是有效的 PEM 证书。') from exc
            if not certs:
                raise SafeError('官方信任列表为空。')
        tmp = self.path.with_suffix('.tmp')
        trust = {'anchors': [
            {'trust_kind': 'manifest', 'trust_anchors': blobs[0].decode('utf-8')},
            {'trust_kind': 'tsa', 'trust_anchors': blobs[1].decode('utf-8')},
        ]}
        await asyncio.to_thread(tmp.write_text, json.dumps(trust), encoding='utf-8')
        await asyncio.to_thread(os.replace, tmp, self.path)
        return True


class LocalDetector:
    def __init__(self, trust: TrustStore, timeout: int):
        self.trust = trust
        self.timeout = timeout

    async def __call__(self, image: ImageInput) -> Evidence:
        loaded = self.trust.usable()
        worker = Path(__file__).with_name('c2pa_worker.py')
        env = {k: v for k, v in os.environ.items()
               if k in ('PATH', 'SYSTEMROOT', 'SystemRoot', 'WINDIR', 'TEMP', 'TMP', 'TMPDIR',
                        'LANG', 'LC_ALL', 'LD_LIBRARY_PATH', 'DYLD_LIBRARY_PATH')}
        proc = await asyncio.create_subprocess_exec(
            sys.executable, '-I', str(worker), str(image.path), str(self.trust.path) if loaded else '',
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL, env=env,
        )
        try:
            async with asyncio.timeout(self.timeout):
                assert proc.stdout is not None
                chunks = bytearray()
                while part := await proc.stdout.read(65536):
                    chunks.extend(part)
                    if len(chunks) > 2_100_000:
                        raise SafeError('C2PA 检测输出过大。')
                await proc.wait()
            if proc.returncode != 0:
                return Evidence('C2PA', 'error', '本地 C2PA 检测进程未正常完成。')
            result = json.loads(chunks)
            if result.get('status') == 'ok':
                return parse_c2pa(result.get('data'), anchors_loaded=loaded)
            if result.get('status') == 'unavailable':
                return Evidence('C2PA', 'unavailable', 'c2pa-python 未安装或原生库无法加载。')
            return Evidence('C2PA', 'error', 'C2PA 读取或验证失败。')
        except TimeoutError:
            return Evidence('C2PA', 'timeout', '本地 C2PA 检测超时。')
        except (ValueError, SafeError):
            return Evidence('C2PA', 'error', '本地 C2PA 检测未能产生有效结果。')
        finally:
            if proc.returncode is None:
                proc.kill()
                await proc.wait()

# Official OpenAI provenance channel
OPENAI_URL = 'https://api.openai.com/v1/content_provenance_checks'

def parse_openai(data: Any) -> Evidence:
    if not isinstance(data, dict) or not isinstance(data.get('results'), list) or not data['results']:
        return Evidence('OpenAI', 'inconclusive', '接口未返回可识别的来源检测结果。')
    signals, details = [], []
    recognized = 0
    malformed = False
    for r in data['results']:
        if not isinstance(r, dict) or r.get('type') not in ('c2pa', 'synthid'):
            malformed = True
            continue
        if r.get('outcome') not in ('detected', 'not_detected'):
            malformed = True
            continue
        recognized += 1
        if r['outcome'] != 'detected':
            continue
        if r['type'] == 'c2pa':
            issuer = str(r.get('issuer', '')).strip()
            # The official endpoint defines detected as an OpenAI-issued AI credential.
            # Reject internally inconsistent positive payloads rather than trusting a keyword.
            if (r.get('validation_state') not in ('trusted', 'valid')
                    or issuer not in ('OpenAI', 'OpenAI OpCo, LLC', 'OpenAI, LLC', 'OpenAI, L.L.C.')):
                malformed = True
                continue
            signals.append('OpenAI C2PA')
        else:
            signals.append('OpenAI SynthID')
        details.append({'type': r['type'], 'model': clean(r.get('model')),
                        'generated_at': clean(r.get('generated_at')),
                        'issuer': clean(r.get('issuer'))})
    if signals:
        return Evidence('OpenAI', 'detected', '检出 OpenAI 来源信号：' + '、'.join(signals) + '。',
                        True, {'signals': details})
    if malformed or not recognized:
        return Evidence('OpenAI', 'inconclusive', '接口返回的结果不完整或相互矛盾，暂时无法判断。')
    return Evidence('OpenAI', 'not_detected', '未检出此接口支持的 OpenAI 来源信号。')


class OpenAIDetector:
    name = 'OpenAI'

    def __init__(self, cfg: Settings, http: HTTP):
        self.cfg, self.http = cfg, http

    async def __call__(self, image: ImageInput) -> Evidence:
        if not self.cfg.openai_key:
            return Evidence(self.name, 'unavailable', '已启用，但未配置 OpenAI API Key。')
        response = await self.http.json(
            'POST',
            OPENAI_URL,
            headers={'Authorization': 'Bearer ' + self.cfg.openai_key},
            files={'file': (image.path.name, await asyncio.to_thread(image.read_bytes), image.mime)},
        )
        if response.status in (400, 415) and image.is_video:
            # OpenAI may reject certain video uploads; skip gracefully rather than failing the whole check.
            return Evidence(self.name, 'skipped', 'OpenAI 接口暂不支持该视频格式。')
        if response.status != 200:
            raise provider_error(self.name, response.status)
        return parse_openai(response.data)


async def guarded(detector, image: ImageInput, seconds: int) -> Evidence:
    try:
        async with asyncio.timeout(seconds):
            return await detector(image)
    except TimeoutError:
        return Evidence(detector.name, 'timeout', '检测超时，请稍后重试。')
    except SafeError as exc:
        return Evidence(detector.name, 'error', str(exc))
    except httpx.TimeoutException:
        return Evidence(detector.name, 'timeout', '网络请求超时，请稍后重试。')
    except Exception as exc:
        return Evidence(detector.name, 'error', '检测失败；请检查依赖、凭据、网络及服务权限。',
                        details={'error_type': type(exc).__name__})
