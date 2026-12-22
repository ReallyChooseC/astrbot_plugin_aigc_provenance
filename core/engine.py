"""Local C2PA first, enabled OpenAI provenance second, visual opinion last (images only)."""
from __future__ import annotations

import asyncio
import copy
import time
from collections import OrderedDict
from collections.abc import Awaitable, Callable

from .network import SafeError
from .local import guarded, clean
from .models import Evidence, ImageInput, Report, Settings, VisualOpinion

VisualCallback = Callable[[ImageInput], Awaitable[VisualOpinion]]


class Engine:
    def __init__(self, cfg: Settings, local, detectors: list):
        self.cfg, self.local, self.detectors = cfg, local, detectors
        self.epoch = 0
        self.cache: OrderedDict[tuple, tuple[float, Report]] = OrderedDict()

    def clear_cache(self) -> None:
        self.cache.clear()
        self.epoch += 1

    async def check(self, image: ImageInput, scope: str, *, local_only: bool = False,
                    visual: VisualCallback | None = None, model_key: str = '') -> Report:
        # User+session and selected LLM are included: no cross-user cache disclosure.
        key = (self.epoch, scope, image.sha256, local_only, model_key)
        now = time.monotonic()
        for old in [k for k, (expiry, _) in self.cache.items() if expiry <= now]:
            del self.cache[old]
        if key in self.cache:
            self.cache.move_to_end(key)
            result = copy.deepcopy(self.cache[key][1])
            result.cached = True
            return result
        try:
            async with asyncio.timeout(self.cfg.local_timeout + 3):
                local = await self.local(image)
        except TimeoutError:
            local = Evidence('C2PA', 'timeout', '本地凭证检查超时。')
        except Exception as exc:
            local = Evidence('C2PA', 'error', '本地凭证检查失败。', details={'error_type': type(exc).__name__})
        report = Report([local], media_kind=image.media_kind)
        if local.decisive:
            report.llm_note = '已通过本地凭证确认，本次未上传文件。'
        elif local_only:
            report.llm_note = '本地模式：仅检查文件凭证，未上传文件。'
        else:
            if self.detectors:
                default_timeout = max(self.cfg.request_timeout, 120) if image.is_video else self.cfg.request_timeout

                def detector_timeout(detector):
                    # Detectors with their own timeout knob (SynthID) get their
                    # budget plus a small guard margin; OpenAI keeps request_timeout.
                    guard = getattr(detector, 'guard_timeout', None)
                    return guard(image) if callable(guard) else default_timeout

                results = await asyncio.gather(*(guarded(d, image, detector_timeout(d)) for d in self.detectors))
                report.evidence.extend(results)
            if report.decisive:
                report.llm_note = '已查到来源信息，无需再让模型看图。'
            elif image.is_video:
                report.llm_note = '视频不支持模型看图判断。'
            elif self.cfg.llm_enabled and visual is not None:
                try:
                    # The visual callback times only its first stream event.
                    report.opinion = await visual(image)
                    report.llm_status = 'completed'
                except TimeoutError:
                    report.llm_status = 'timeout'
                    report.llm_note = '模型判断失败'
                except SafeError as exc:
                    report.llm_status = 'error'
                    report.llm_note = str(exc)
                except Exception as exc:
                    report.llm_status = 'error'
                    report.llm_note = f'模型判断失败（{type(exc).__name__}）'
            else:
                report.llm_note = '未使用模型看图：功能未开启或模型不可用。'
        # Do not cache failures, incomplete evidence or unconfirmed statements.
        cacheable = all(e.status in ('detected', 'not_detected') for e in report.evidence)
        if not local_only and not image.is_video and not report.decisive and self.cfg.llm_enabled and report.opinion is None:
            cacheable = False
        if cacheable and self.cfg.cache_seconds:
            self.cache[key] = (time.monotonic() + self.cfg.cache_seconds, copy.deepcopy(report))
            while len(self.cache) > 128:
                self.cache.popitem(last=False)
        return report

# User-facing result rendering
VERDICT = {
    'likely_ai': '更像 AI 生成 / 编辑',
    'likely_human': '更像真实拍摄 / 人工创作',
    'uncertain': '暂时无法判断',
}


def detected_source(evidence: Evidence, media_kind: str = 'image') -> str:
    noun = '视频' if media_kind == 'video' else '图片'
    provider = clean(evidence.provider)
    details = evidence.details
    if provider == 'C2PA':
        parts = [f'检测到来源凭证，{noun}含有 AI 生成或编辑内容。']
        if issuer := clean(details.get('issuer')):
            parts.append(f'来源：{issuer}。')
        if generator := clean(details.get('generator_claim')):
            parts.append(f'生成工具：{generator}。')
        return ''.join(parts)
    if provider == 'SynthID':
        source = clean(details.get('source')) or '未知'
        return f'{noun}中检出 SynthID 水印，标记来源为{source}。'

    signals = [s for s in details.get('signals', []) if isinstance(s, dict)]
    kinds = {str(s.get('type', '')).lower() for s in signals}
    watermark = bool(kinds & {'synthid', 'watermark'})
    credential = 'c2pa' in kinds
    label = ('隐形水印和来源凭证' if watermark and credential else
             '隐形水印' if watermark else '来源凭证' if credential else '来源信息')
    text = f'检测到 {provider} {label}。'
    models = list(dict.fromkeys(clean(s.get('model') or s.get('modelName')) for s in signals))
    models = [m for m in models if m]
    if models:
        text += '生成模型：' + '、'.join(models[:4]) + '。'
    return text


def undetected_source(report: Report) -> str:
    online = [e for e in report.evidence if e.provider != 'C2PA' and e.status != 'skipped']
    if online:
        if all(e.status == 'not_detected' for e in online):
            return '未检测到隐形水印。'
        return '隐形水印检测未完成。'
    if report.evidence and all(e.status in ('not_detected', 'skipped') for e in report.evidence):
        if report.media_kind == 'video':
            return '未检测到视频来源凭证或水印（视频不支持模型看图判断）。'
        return '未检测到来源凭证。'
    return '未能确认图片来源。' if report.media_kind != 'video' else '未能确认视频来源。'


def render(report: Report) -> str:
    if report.decisive:
        return '\n'.join(detected_source(e, report.media_kind) for e in report.evidence if e.decisive)
    if report.llm_status in ('timeout', 'error'):
        return '模型判断失败'
    if report.opinion is not None:
        opinion = report.opinion
        confidence = (f'置信度 {opinion.confidence}%' if opinion.confidence is not None
                      else '置信度未提供')
        lines = [undetected_source(report), '',
                 f'{clean(opinion.model, 100) or "看图模型"} 判断：{VERDICT[opinion.verdict]}（{confidence}）']
        lines.extend('- ' + clean(reason, 180) for reason in opinion.reasons[:4] if clean(reason))
        return '\n'.join(lines)
    failures = [e for e in report.evidence if e.status in ('error', 'unavailable', 'timeout')]
    if failures:
        # A SynthID-only failure keeps its actionable reason (credentials,
        # quota, network); other provider errors keep the existing short text.
        if all(e.provider == 'SynthID' for e in failures):
            return failures[0].summary
        return '模型判断失败'
    uncertain = next((e for e in report.evidence
                      if e.provider == 'SynthID' and e.status == 'inconclusive'), None)
    if uncertain is not None:
        return uncertain.summary
    return undetected_source(report)
