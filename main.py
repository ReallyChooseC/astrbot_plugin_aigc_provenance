"""AstrBot entrypoint. No third-party media upload occurs without explicit detector configuration."""
from __future__ import annotations

import asyncio
import re
import shutil
import tempfile
import time
from pathlib import Path

# Top-level import of c2pa ensures AstrBot's startup loader catches ModuleNotFoundError
# on clean Docker container rebuilds and installs requirements.txt automatically on first boot.
import c2pa  # noqa: F401

from astrbot.api import AstrBotConfig, logger
from astrbot.api.event import AstrMessageEvent, filter
from astrbot.api.message_components import Plain, Reply
from astrbot.api.star import Context, Star, StarTools
from astrbot.core.utils.astrbot_path import get_astrbot_data_path

from .core.engine import Engine
from .core.images import ingest
from .core.local import LocalDetector, TrustStore
from .core.images import NATURAL_PATTERN, NoMediaError, extract_source, has_media_candidate
from .core.network import HTTP, SafeError
from .core.visual import select_visual_provider
from .core.local import OpenAIDetector
from .core.engine import render
from .core.models import Settings, migrate_legacy_config, migrate_legacy_config_file
from .core.synthid import SynthIdDetector
from .core.visual import ask_visual

PLUGIN_NAME = 'astrbot_plugin_aigc_provenance'
_NATURAL_TRIGGER = re.compile(NATURAL_PATTERN)


def _migrate_on_import() -> None:
    """Migrate legacy flat config files on disk before AstrBotConfig prunes unknown keys."""
    try:
        config_dir = Path(get_astrbot_data_path()) / 'config'
        dir_name = Path(__file__).resolve().parent.name
        for name in dict.fromkeys((dir_name, PLUGIN_NAME)):
            migrate_legacy_config_file(config_dir / f'{name}_config.json')
    except Exception:
        pass


_migrate_on_import()


class NaturalCheckFilter(filter.CustomFilter):
    def filter(self, event: AstrMessageEvent, cfg: AstrBotConfig) -> bool:
        return bool(_NATURAL_TRIGGER.fullmatch(event.get_message_str()))


class ProvenancePlugin(Star):
    def __init__(self, context: Context, config: AstrBotConfig):
        super().__init__(context)
        if migrate_legacy_config(config):
            save = getattr(config, 'save_config', None)
            if callable(save):
                try:
                    save()
                except Exception:
                    logger.warning('[aigc_provenance] 旧版扁平配置迁移保存失败，本次仍按兼容模式加载。')
        self.cfg = Settings.from_dict(config)
        self.directory = StarTools.get_data_dir(PLUGIN_NAME)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.work = self.directory / 'tmp'
        self.work.mkdir(parents=True, exist_ok=True)
        self.trust = TrustStore(self.directory, self.cfg.trust_bundle_path, proxy=self.cfg.proxy)
        self.http = HTTP(self.cfg.request_timeout, self.cfg.proxy)
        self.synthid = SynthIdDetector(self.cfg, self.http, self.directory)
        detectors = [OpenAIDetector(self.cfg, self.http)] if self.cfg.openai_enabled else []
        if self.cfg.synthid_enabled:
            detectors.append(self.synthid)
        self.engine = Engine(self.cfg, LocalDetector(self.trust, self.cfg.local_timeout), detectors)
        self.tasks: set[asyncio.Task] = set()
        self.closed = False
        self.trust_lock = asyncio.Lock()
        self._cooldowns: dict[str, float] = {}

    async def initialize(self) -> None:
        if self.cfg.auto_update_trust:
            try:
                async with asyncio.timeout(12):
                    async with self.trust_lock:
                        await self.trust.refresh()
            except Exception as exc:
                logger.warning(f'[aigc_provenance] C2PA 信任列表更新失败（{type(exc).__name__}），将使用已有缓存。')
        logger.info('[aigc_provenance] AI 图片检测插件已加载。')

    def _try_acquire_cooldown(self, event: AstrMessageEvent) -> tuple[bool, tuple[str, float | None] | None]:
        if self.cfg.cooldown_seconds <= 0:
            return True, None
        key = str(event.unified_msg_origin)
        now = time.monotonic()
        prev = self._cooldowns.get(key)
        if prev is not None and now - prev < self.cfg.cooldown_seconds:
            return False, None
        self._cooldowns[key] = now
        for other in [k for k, ts in self._cooldowns.items() if now - ts >= self.cfg.cooldown_seconds]:
            del self._cooldowns[other]
        return True, (key, prev)

    def _release_cooldown(self, token: tuple[str, float | None] | None) -> None:
        if token is None:
            return
        key, prev = token
        if prev is None:
            self._cooldowns.pop(key, None)
        else:
            self._cooldowns[key] = prev

    @staticmethod
    def _log_report(report) -> None:
        if report.cached:
            return
        for ev in report.evidence:
            extra = ''
            if isinstance(ev.details, dict):
                parts = [f'{k}={ev.details[k]}' for k in ('error_type', 'stage', 'detail', 'code', 'retry_after_seconds', 'reason')
                         if ev.details.get(k) not in (None, '')]
                if parts:
                    extra = ' [' + ', '.join(parts) + ']'
            if ev.status in ('error', 'timeout', 'unavailable'):
                logger.warning(f'[aigc_provenance] {ev.provider} 检测未完成（status={ev.status}）：{ev.summary}{extra}')
            elif ev.status == 'inconclusive':
                logger.info(f'[aigc_provenance] {ev.provider} 未能确认（status={ev.status}）：{ev.summary}{extra}')
            elif ev.status == 'skipped':
                logger.info(f'[aigc_provenance] {ev.provider} 已跳过：{ev.summary}')
        if report.llm_status in ('error', 'timeout'):
            logger.warning(f'[aigc_provenance] 模型看图判断失败（status={report.llm_status}）：{report.llm_note}')

    async def _process(self, event: AstrMessageEvent, local_only: bool = False, *,
                       silent_no_media: bool = False) -> str | None:
        if self.closed:
            return '插件正在卸载，请稍后重试。'
        task = asyncio.current_task()
        if task is not None:
            self.tasks.add(task)
        job = None
        try:
            source = await extract_source(event)
            media_kind = getattr(event, '_aigc_provenance_media_kind', 'image')
            job = Path(tempfile.mkdtemp(prefix='job-', dir=self.work))
            image = await ingest(
                source,
                job,
                max_bytes=self.cfg.max_mb * 1024 * 1024,
                max_video_bytes=self.cfg.max_video_mb * 1024 * 1024,
                max_pixels=self.cfg.max_pixels,
                allow_video=True,
                media_kind_hint=media_kind,
            )
            provider = self.cfg.llm_provider_id
            # Looking up a configured model ID makes no external inference request.
            if self.cfg.llm_enabled and not local_only and not image.is_video and not provider:
                try:
                    provider = await select_visual_provider(self.context, event.unified_msg_origin)
                except Exception:
                    provider = ''

            async def visual(img):
                return await ask_visual(self.context, provider, img,
                                        first_response_timeout=self.cfg.llm_timeout)

            model_key = provider or ''
            if self.cfg.llm_enabled and not local_only and not image.is_video and provider:
                configured = self.context.get_provider_by_id(provider)
                if configured is not None and callable(getattr(configured, 'get_model', None)):
                    model_key += '|' + str(configured.get_model())
            scope = str(event.unified_msg_origin) + '|' + str(event.get_sender_id())
            result = await self.engine.check(image, scope, local_only=local_only,
                                             visual=visual, model_key=model_key)
            self._log_report(result)
            return render(result)
        except NoMediaError as exc:
            if silent_no_media:
                return None
            return '无法完成检测：' + str(exc)
        except SafeError as exc:
            logger.warning(f'[aigc_provenance] 媒体预处理失败：{exc}')
            return '无法完成检测：' + str(exc)
        except Exception as exc:
            # Do not log raw exceptions: HTTP URLs can contain tokens and image contents are private.
            logger.warning(f'[aigc_provenance] 媒体检测出错（{type(exc).__name__}），请检查依赖和插件配置。')
            return '检测出错了，请管理员检查依赖和插件配置。'
        finally:
            if job is not None:
                shutil.rmtree(job, ignore_errors=True)
            if task is not None:
                self.tasks.discard(task)

    @filter.command('ai吗')
    async def check(self, event: AstrMessageEvent, mode: str = ''):
        """发送或回复一张图片或视频，输入 ai吗 查看检测结果。"""
        if getattr(event, '_aigc_provenance_handled', False):
            return
        event._aigc_provenance_handled = True
        event.should_call_llm(False)
        if mode == '状态':
            async for result in self._status(event):
                yield result
            return
        if mode == '更新信任库':
            async for result in self._refresh_trust(event):
                yield result
            return
        if mode not in ('', '本地', 'local'):
            text = '用法：发送或回复一张图片或视频，再输入 ai吗。只查本地凭证用 /ai吗 本地。'
        else:
            ok, cd_token = self._try_acquire_cooldown(event)
            if not ok:
                event.stop_event()
                return
            text = await self._process(event, mode in ('本地', 'local'))
            if text is not None and text.startswith('无法完成检测：请发送一张图片或视频'):
                self._release_cooldown(cd_token)
        if text is not None:
            yield self._reply_result(event, text)
        event.stop_event()

    @staticmethod
    def _reply_result(event: AstrMessageEvent, text: str):
        source_id = getattr(event, '_aigc_provenance_source_message_id', None)
        if source_id is None or source_id == '':
            source_id = getattr(event.message_obj, 'message_id', None)
        chain = []
        if source_id is not None and source_id != '':
            chain.append(Reply(id=str(source_id)))
        chain.append(Plain(text))
        return event.chain_result(chain).use_t2i(False).use_markdown(False).stop_event()

    @filter.custom_filter(NaturalCheckFilter)
    async def natural_check(self, event: AstrMessageEvent):
        """接收不带斜杠的 ai吗 消息；无图片/视频时静默放行，不打扰正常聊天。"""
        if not _NATURAL_TRIGGER.fullmatch(event.get_message_str()):
            return
        if getattr(event, '_aigc_provenance_handled', False):
            return
        if not has_media_candidate(event):
            return
        ok, cd_token = self._try_acquire_cooldown(event)
        if not ok:
            return
        event._aigc_provenance_handled = True
        text = await self._process(event, silent_no_media=True)
        if text is None:
            event._aigc_provenance_handled = False
            self._release_cooldown(cd_token)
            return
        event.should_call_llm(False)
        yield self._reply_result(event, text)
        event.stop_event()

    async def _status(self, event: AstrMessageEvent):
        """查看已开启的检测方式和信任列表状态。"""
        def state(on):
            return '已启用' if on else '未启用'
        text = ('C2PA：已启用；信任列表' + ('可用' if self.trust.usable() else '不可用')
                + '\nOpenAI：' + state(self.cfg.openai_enabled)
                + '\nSynthID：' + state(self.cfg.synthid_enabled)
                + (f'（{self.synthid.mode_text()}）' if self.cfg.synthid_enabled else '')
                + '\n模型看图：' + state(self.cfg.llm_enabled)
                + f'\n冷却时间：{self.cfg.cooldown_seconds} 秒'
                + '\n以上为开关状态，接口是否可用需实际检测。')
        yield event.plain_result(text)
        event.stop_event()

    async def _refresh_trust(self, event: AstrMessageEvent):
        """管理员刷新 C2PA 公共证书缓存；不会上传图片。"""
        if not event.is_admin():
            yield event.plain_result('只有管理员可以更新信任库。')
            event.stop_event()
            return
        try:
            async with asyncio.timeout(15):
                async with self.trust_lock:
                    okay = await self.trust.refresh(force=True)
            self.engine.clear_cache()
            text = 'C2PA 信任列表已就绪。' if okay else '没有可用的信任列表，请检查配置。'
        except Exception:
            text = '信任列表更新失败，已保留原有列表。'
        yield event.plain_result(text)
        event.stop_event()

    async def terminate(self) -> None:
        self.closed = True
        tasks = [t for t in self.tasks if t is not asyncio.current_task()]
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        self.synthid.close()
        self.engine.clear_cache()
        await self.http.close()
