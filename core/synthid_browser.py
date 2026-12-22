"""Self-contained Chromium helper for SynthID's browser-issued proof token.

The integration has three layers: provision a Chromium executable on the host,
drive it through the DevTools Protocol, and run the challenge program returned
by the public verification service.  Everything here uses the standard library
(and the host's existing httpx transport); neither Node.js nor a browser
automation package is required.

v0.3.3 replaces the earlier BotGuard bridge with an independently structured
implementation: a validated WebSocket transport, a guarded DevTools session,
a single page-side probe object, trusted pointer input and explicit challenge
validation. Page scripts are ordinary package assets; the current BotGuard interpreter is
bundled for local loading, with a network fallback for subsequent versions.
The public entry points are ``ensure_browser`` and ``mint_token``.
"""
from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import json
import math
import os
import platform
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import uuid
import zipfile
from pathlib import Path
from typing import Any
from urllib.parse import quote, unquote, urlsplit

from astrbot.api import logger

SITE = 'https://synthid.com/'
CHALLENGE_ENDPOINT = 'https://waa-pa.clients6.google.com/$rpc/google.internal.waa.v1.Waa/Create'
CHALLENGE_KEY = 'AIzaSyBGb5fGAyC-pRcRU6MUHb__b_vKha71HRE'
CHALLENGE_CALLER = ['UzdguikIn08nBCK5a0xw']
# Names used by earlier integrations; keep them as aliases for callers/tests.
ORIGIN = SITE
CREATE_URL = CHALLENGE_ENDPOINT
CREATE_API_KEY = CHALLENGE_KEY
CREATE_BODY = '["UzdguikIn08nBCK5a0xw"]'
INTERPRETER_HOSTS = frozenset({'www.google.com', 'www.gstatic.com'})
CFT_INDEX = 'https://googlechromelabs.github.io/chrome-for-testing/last-known-good-versions-with-downloads.json'
SCRIPT_DIR = Path(__file__).resolve().with_name('browser_scripts')

# Wire limits are deliberately below the size of an unbounded peer response.
MAX_SCRIPT_BYTES = 2 * 1024 * 1024
MAX_CHALLENGE_BYTES = 512 * 1024
MAX_DOWNLOAD_BYTES = 320 * 1024 * 1024
MAX_UNPACKED_BYTES = 3 * MAX_DOWNLOAD_BYTES
MAX_TOKEN_BYTES = 512 * 1024
MAX_FRAME_BYTES = 32 * 1024 * 1024
TOKEN_RE = re.compile(r'^![\x21-\x7e]+$')
ACCOUNT_RE = re.compile(r'[A-Za-z0-9_-]{1,128}')
GLOBAL_RE = re.compile(r'[A-Za-z_$][A-Za-z0-9_$]{0,63}')

BROWSER_DIR_NAME = 'synthid-browser'
AUTO_DOWNLOAD_BUDGET = 600


class BrowserError(Exception):
    """A safe-to-log category and short technical detail, never page material."""

    def __init__(self, kind: str, message: str):
        super().__init__(message)
        self.kind = kind
        self.message = message


# ---------------------------------------------------------------------------
# Locating and provisioning an executable
# ---------------------------------------------------------------------------

def _platform_tag() -> str:
    """Return the Chrome for Testing archive tag for this interpreter."""
    os_name, cpu = sys.platform, platform.machine().casefold()
    if os_name == 'win32':
        return 'win64' if struct.calcsize('P') == 8 else 'win32'
    if os_name == 'darwin':
        return 'mac-arm64' if cpu in {'arm64', 'aarch64'} else 'mac-x64'
    if os_name.startswith('linux') and cpu in {'x86_64', 'amd64', 'x64'}:
        return 'linux64'
    return ''


def _platform_folders() -> list[Path]:
    """Well-known browser directories, in preference order."""
    if sys.platform == 'win32':
        roots = (os.environ.get('PROGRAMFILES'), os.environ.get('PROGRAMFILES(X86)'), os.environ.get('LOCALAPPDATA'))
        suffixes = (
            ('Google', 'Chrome', 'Application', 'chrome.exe'),
            ('Microsoft', 'Edge', 'Application', 'msedge.exe'),
            ('Chromium', 'Application', 'chrome.exe'),
        )
        return [Path(root).joinpath(*suffix) for root in roots if root for suffix in suffixes]
    if sys.platform == 'darwin':
        return [Path('/Applications') / name / 'Contents' / 'MacOS' / binary
                for name, binary in (('Google Chrome.app', 'Google Chrome'), ('Microsoft Edge.app', 'Microsoft Edge'),
                                     ('Chromium.app', 'Chromium'))]
    return [Path('/usr/bin') / item for item in
            ('google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser', 'microsoft-edge')]


def _installed_names() -> tuple[str, ...]:
    if sys.platform == 'win32':
        return ('chrome.exe', 'msedge.exe', 'chrome-headless-shell.exe')
    return ('google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser', 'microsoft-edge',
            'chrome-headless-shell')


def _bundled_executables(directory: Path) -> list[Path]:
    cache = Path(directory) / BROWSER_DIR_NAME
    if not cache.is_dir():
        return []
    names = {'chrome-headless-shell', 'chrome-headless-shell.exe', 'headless_shell', 'chrome', 'chromium'}
    candidates = [item for item in cache.rglob('*') if item.name in names and item.is_file()]
    return sorted(candidates, key=lambda item: (len(item.parts), item.as_posix()))


def _usable_file(path: Path) -> bool:
    try:
        return path.is_file()
    except OSError:
        return False


def find_browser(directory: Path, explicit: str | None = None) -> Path | None:
    """Resolve an override, then a system browser, then a previously cached one."""
    setting = explicit if explicit is not None else os.environ.get('SYNTHID_BROWSER_PATH', '')
    requested = setting.strip().strip('"')
    if requested:
        candidate = Path(requested).expanduser()
        return candidate if _usable_file(candidate) else None
    if explicit is None and os.environ.get('SYNTHID_BROWSER_DISABLE_SYSTEM') != '1':
        seen: set[str] = set()
        for candidate in _platform_folders():
            if _usable_file(candidate):
                return candidate
        for name in _installed_names():
            located = shutil.which(name)
            if located and located not in seen:
                seen.add(located)
                candidate = Path(located)
                if _usable_file(candidate):
                    return candidate
    cached = _bundled_executables(directory)
    return cached[0] if cached else None


# Chromium's shared-library layout on Debian/Ubuntu; the *t64 names are used by
# newer releases and the plain names by older releases.  Only installed names
# reported by apt-cache are passed to apt-get.
CHROMIUM_DEPENDENCIES: tuple[tuple[str, ...], ...] = (
    ('libnss3',), ('libnspr4',), ('libdbus-1-3',), ('libdrm2',), ('libgbm1',), ('libxkbcommon0',),
    ('libxcomposite1',), ('libxdamage1',), ('libxfixes3',), ('libxrandr2',), ('libx11-6',),
    ('libxext6',), ('libxcb1',), ('libx11-xcb1',), ('libxcb-dri3-0',), ('libxshmfence1',),
    ('libxrender1',), ('libxi6',), ('libxtst6',), ('libxcursor1',), ('libexpat1',),
    ('libglib2.0-0t64', 'libglib2.0-0'), ('libatk-bridge2.0-0t64', 'libatk-bridge2.0-0'),
    ('libatspi2.0-0t64', 'libatspi2.0-0'), ('libatk1.0-0t64', 'libatk1.0-0'),
    ('libcups2t64', 'libcups2'), ('libasound2t64', 'libasound2'), ('libpango-1.0-0',),
    ('libcairo2',), ('libfontconfig1',), ('libfreetype6',), ('libudev1',),
)
_dependency_locks: dict[str, asyncio.Lock] = {}
_dependency_ready: set[str] = set()


def _unresolved_libraries(executable: Path) -> list[str]:
    """Ask the dynamic loader which NEEDED libraries have no resolution."""
    if not sys.platform.startswith('linux'):
        return []
    try:
        result = subprocess.run(['ldd', str(executable)], capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.SubprocessError):
        return []
    unresolved: set[str] = set()
    for line in (result.stdout + '\n' + result.stderr).splitlines():
        name, marker, rest = line.strip().partition(' ')
        if name and marker and rest.lstrip().startswith('=> not found'):
            unresolved.add(name)
    return sorted(unresolved)


def _package_available(name: str, env: dict[str, str]) -> bool:
    try:
        return subprocess.run(['apt-cache', 'show', name], env=env, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=20).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _provision_libraries(missing: list[str]) -> None:
    """Install Chromium's runtime packages when apt and privilege are available."""
    if os.environ.get('SYNTHID_BROWSER_AUTO_APT') == '0':
        raise BrowserError('deps', 'missing shared libraries (' + ', '.join(missing[:8]) + '); automatic apt provisioning is disabled')
    if not shutil.which('apt-get'):
        raise BrowserError('deps', 'missing shared libraries (' + ', '.join(missing[:8]) + '); this Linux image has no apt-get')
    prefix: list[str] = []
    if os.geteuid() != 0:
        if shutil.which('sudo'):
            try:
                allowed = subprocess.run(['sudo', '-n', 'true'], stdout=subprocess.DEVNULL,
                                         stderr=subprocess.DEVNULL, timeout=10).returncode == 0
            except (OSError, subprocess.SubprocessError):
                allowed = False
            if allowed:
                prefix = ['sudo', '-n']
        if not prefix:
            raise BrowserError('deps', 'missing shared libraries (' + ', '.join(missing[:8]) + '); root or passwordless sudo is required for automatic installation')
    env = {**os.environ, 'DEBIAN_FRONTEND': 'noninteractive', 'LC_ALL': 'C.UTF-8'}

    def apt(arguments: list[str], limit: int) -> subprocess.CompletedProcess[str]:
        try:
            return subprocess.run(prefix + ['apt-get', *arguments], env=env, stdout=subprocess.DEVNULL,
                                  stderr=subprocess.PIPE, text=True, timeout=limit)
        except subprocess.TimeoutExpired:
            raise BrowserError('deps', 'package manager timed out') from None
        except OSError as exc:
            raise BrowserError('deps', 'package manager could not start') from exc

    logger.info('[aigc_provenance] SynthID 轻量浏览器缺少系统库 {}，正在自动安装 Chromium 运行库（仅首次或重建容器后执行）', ', '.join(missing[:8]))
    update = apt(['update', '-qq'], 180)
    if update.returncode:
        tail = ' | '.join((update.stderr or '').strip().splitlines()[-2:])[:240]
        raise BrowserError('deps', f'apt-get update failed ({update.returncode}) {tail}'.strip())
    packages: list[str] = []
    for alternatives in CHROMIUM_DEPENDENCIES:
        selected = next((name for name in alternatives if name not in packages and _package_available(name, env)), None)
        if selected:
            packages.append(selected)
    if not packages:
        raise BrowserError('deps', 'apt package index returned no Chromium runtime packages')
    logger.info('[aigc_provenance] SynthID 自动安装运行库：{}', ' '.join(packages))
    install = apt(['install', '-y', '-qq', '--no-install-recommends', *packages], 420)
    if install.returncode:
        tail = ' | '.join((install.stderr or '').strip().splitlines()[-2:])[:240]
        raise BrowserError('deps', f'apt-get install failed ({install.returncode}) {tail}'.strip())
    logger.info('[aigc_provenance] SynthID 轻量浏览器运行库安装完成')


async def _prepare_runtime(executable: Path) -> None:
    """Make a Linux executable loadable, once per resolved path per process."""
    if not sys.platform.startswith('linux'):
        return
    key = str(executable.resolve())
    if key in _dependency_ready:
        return
    lock = _dependency_locks.setdefault(key, asyncio.Lock())
    async with lock:
        if key in _dependency_ready:
            return
        absent = await asyncio.to_thread(_unresolved_libraries, executable)
        if absent:
            await asyncio.to_thread(_provision_libraries, absent)
            absent = await asyncio.to_thread(_unresolved_libraries, executable)
            if absent:
                raise BrowserError('deps', 'shared libraries still missing after installation: ' + ', '.join(absent[:12]))
        _dependency_ready.add(key)


def browser_extra_budget(directory: Path) -> int:
    """Time reserved beyond the detection timeout for first-run installation."""
    executable = find_browser(directory)
    if executable is None:
        return AUTO_DOWNLOAD_BUDGET
    if (sys.platform.startswith('linux') and str(executable.resolve()) not in _dependency_ready
            and _unresolved_libraries(executable)):
        return AUTO_DOWNLOAD_BUDGET
    return 60


# ---------------------------------------------------------------------------
# Download, safe extraction and first-run installation
# ---------------------------------------------------------------------------

_install_locks: dict[str, asyncio.Lock] = {}


def httpx_timeout(seconds: float):
    import httpx
    return httpx.Timeout(seconds, connect=20.0)


async def _stream_download(http, address: str, destination: Path, ceiling: int) -> None:
    transport = http.client
    try:
        async with transport.stream('GET', address, timeout=httpx_timeout(240), follow_redirects=True) as reply:
            if reply.status_code != 200:
                raise BrowserError('download', f'HTTP {reply.status_code}')
            received = 0
            with destination.open('wb') as output:
                async for block in reply.aiter_bytes(256 * 1024):
                    received += len(block)
                    if received > ceiling:
                        raise BrowserError('download', 'archive is oversized')
                    output.write(block)
    except BrowserError:
        raise
    except Exception as exc:
        raise BrowserError('download', 'network error while downloading the browser') from exc
    if received < 100:
        raise BrowserError('download', 'empty archive')


def _member_name(info: zipfile.ZipInfo) -> str:
    name = info.filename.replace('\\', '/')
    parts = name.split('/')
    if (not name or name.startswith('/') or re.match(r'^[A-Za-z]:', name) or '..' in parts
            or '.' in parts[:-1] or '' in parts[:-1]):
        raise BrowserError('download', 'archive contains an unsafe path')
    return name


def _unpack_archive(archive: Path, final_dir: Path, executable_name: str) -> Path:
    """Validate member paths and sizes, extract beside the target, then rename."""
    staging = final_dir.parent / ('.extract-' + uuid.uuid4().hex[:12])
    final_dir.parent.mkdir(parents=True, exist_ok=True)
    try:
        with zipfile.ZipFile(archive) as bundle:
            members = bundle.infolist()
            if len(members) > 10000:
                raise BrowserError('download', 'archive contains too many files')
            declared = 0
            for member in members:
                _member_name(member)
                declared += member.file_size
                if declared > MAX_UNPACKED_BYTES:
                    raise BrowserError('download', 'unpacked archive is oversized')
            bundle.extractall(staging)
        found = sorted((item for item in staging.rglob(executable_name) if item.is_file()),
                       key=lambda item: (len(item.relative_to(staging).parts), item.as_posix()))
        if not found:
            raise BrowserError('download', 'browser executable is missing from the archive')
        source_executable = found[0]
        relative_executable = source_executable.relative_to(staging)
        if final_dir.exists():
            shutil.rmtree(final_dir)
        os.replace(staging, final_dir)
        executable = final_dir / relative_executable
        if not executable.is_file():
            raise BrowserError('download', 'browser executable disappeared after extraction')
        if os.name != 'nt':
            executable.chmod(executable.stat().st_mode | 0o111)
        return executable
    finally:
        shutil.rmtree(staging, ignore_errors=True)
        archive.unlink(missing_ok=True)


def _release_from_index(index: dict[str, Any], tag: str) -> tuple[str, str]:
    try:
        stable = index['channels']['Stable']
        version = str(stable['version'])
        offers = stable['downloads']['chrome-headless-shell']
        address = next(offer['url'] for offer in offers if offer.get('platform') == tag)
    except (KeyError, TypeError, StopIteration):
        raise BrowserError('download', 'version index returned an unexpected entry') from None
    prefix = 'https://storage.googleapis.com/chrome-for-testing-public/'
    if (not re.fullmatch(r'[0-9A-Za-z.]+', version)
            or not isinstance(address, str) or not address.startswith(prefix + version + '/')):
        raise BrowserError('download', 'version index returned an unexpected entry')
    return version, address


async def ensure_browser(http, directory: Path, explicit: str | None = None) -> Path:
    """Return a usable browser, downloading a headless shell at most once."""
    found = find_browser(directory, explicit)
    if found is not None:
        await _prepare_runtime(found)
        return found
    if explicit is not None and str(explicit).strip():
        raise BrowserError('missing', 'configured browser path is not an executable file')
    root = Path(directory) / BROWSER_DIR_NAME
    lock = _install_locks.setdefault(str(root), asyncio.Lock())
    async with lock:
        found = find_browser(directory, '')
        if found is not None:
            await _prepare_runtime(found)
            return found
        tag = _platform_tag()
        if not tag:
            raise BrowserError('missing', 'no system browser on this platform; automatic provisioning is unsupported')
        root.mkdir(parents=True, exist_ok=True)
        try:
            reply = await http.client.get(CFT_INDEX, timeout=httpx_timeout(30))
            if reply.status_code != 200:
                raise BrowserError('download', f'version index HTTP {reply.status_code}')
            version, address = _release_from_index(json.loads(reply.text), tag)
        except BrowserError:
            raise
        except Exception as exc:
            raise BrowserError('download', 'could not resolve chrome-headless-shell version') from exc
        destination = root / f'headless-shell-{version}-{tag}'
        binary = 'chrome-headless-shell.exe' if os.name == 'nt' else 'chrome-headless-shell'
        cached = destination / f'chrome-headless-shell-{tag}' / binary
        if cached.is_file():
            await _prepare_runtime(cached)
            return cached
        archive = root / f'.download-{uuid.uuid4().hex[:12]}.zip'
        try:
            await _stream_download(http, address, archive, MAX_DOWNLOAD_BYTES)
            executable = await asyncio.to_thread(_unpack_archive, archive, destination, binary)
        except BrowserError:
            raise
        except Exception as exc:
            raise BrowserError('download', 'could not unpack chrome-headless-shell') from exc
        finally:
            archive.unlink(missing_ok=True)
        await _prepare_runtime(executable)
        return executable


# ---------------------------------------------------------------------------
# A small RFC 6455 client for the loopback DevTools endpoint
# ---------------------------------------------------------------------------

class _WebSocket:
    GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'

    def __init__(self, host: str, port: int, path: str, timeout: float):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        self.pending = bytearray()
        nonce = base64.b64encode(os.urandom(16))
        try:
            self.sock.sendall((
                f'GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nUpgrade: websocket\r\n'
                f'Connection: keep-alive, Upgrade\r\nSec-WebSocket-Key: {nonce.decode("ascii")}\r\n'
                'Sec-WebSocket-Version: 13\r\n\r\n').encode('ascii'))
            while b'\r\n\r\n' not in self.pending:
                if len(self.pending) > 16384:
                    raise BrowserError('protocol', 'websocket handshake is oversized')
                self._receive(4096)
            head, _, tail = bytes(self.pending).partition(b'\r\n\r\n')
            self.pending = bytearray(tail)
            lines = head.decode('latin1').split('\r\n')
            fields = {}
            for line in lines[1:]:
                name, colon, value = line.partition(':')
                if colon:
                    fields[name.strip().lower()] = value.strip()
            expected = base64.b64encode(hashlib.sha1(nonce + self.GUID.encode()).digest()).decode()
            status_line = lines[0].split()
            if (len(status_line) < 2 or status_line[0] != 'HTTP/1.1' or status_line[1] != '101'
                    or fields.get('upgrade', '').lower() != 'websocket'
                    or 'upgrade' not in {item.strip().lower() for item in fields.get('connection', '').split(',')}
                    or fields.get('sec-websocket-accept') != expected):
                raise BrowserError('protocol', 'websocket handshake was rejected')
        except BaseException:
            self.sock.close()
            raise

    def _receive(self, ceiling: int) -> None:
        block = self.sock.recv(max(1, min(65536, ceiling)))
        if not block:
            raise BrowserError('protocol', 'browser closed the devtools connection')
        self.pending.extend(block)

    def _take(self, size: int) -> bytes:
        if size < 0 or size > MAX_FRAME_BYTES:
            raise BrowserError('protocol', 'devtools frame is oversized')
        while len(self.pending) < size:
            self._receive(size - len(self.pending))
        data = bytes(self.pending[:size])
        del self.pending[:size]
        return data

    def _send(self, opcode: int, payload: bytes) -> None:
        if len(payload) > MAX_FRAME_BYTES:
            raise BrowserError('protocol', 'devtools frame is oversized')
        length = len(payload)
        marker = os.urandom(4)
        header = bytearray((0x80 | opcode,))
        if length < 126:
            header.append(0x80 | length)
        elif length <= 0xffff:
            header.append(0x80 | 126)
            header.extend(struct.pack('!H', length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack('!Q', length))
        masked = bytes(value ^ marker[index % 4] for index, value in enumerate(payload))
        self.sock.sendall(bytes(header) + marker + masked)

    def send_text(self, value: str) -> None:
        self._send(1, value.encode('utf-8'))

    def recv_text(self) -> str:
        buffered = bytearray()
        message_opcode: int | None = None
        while True:
            first, second = self._take(2)
            final, opcode = bool(first & 0x80), first & 0x0f
            if first & 0x70:
                raise BrowserError('protocol', 'devtools frame uses an unsupported extension')
            length = second & 0x7f
            if length == 126:
                length = struct.unpack('!H', self._take(2))[0]
            elif length == 127:
                length = struct.unpack('!Q', self._take(8))[0]
            if length > MAX_FRAME_BYTES:
                raise BrowserError('protocol', 'devtools frame is oversized')
            mask = self._take(4) if second & 0x80 else None
            payload = self._take(length)
            if mask:
                payload = bytes(value ^ mask[index % 4] for index, value in enumerate(payload))
            if opcode >= 8:
                if not final or length > 125:
                    raise BrowserError('protocol', 'invalid devtools control frame')
                if opcode == 9:
                    self._send(10, payload)
                elif opcode == 8:
                    raise BrowserError('protocol', 'browser closed the devtools connection')
                elif opcode != 10:
                    raise BrowserError('protocol', 'unknown devtools control frame')
                continue
            if opcode in (1, 2):
                if message_opcode is not None:
                    raise BrowserError('protocol', 'interleaved devtools message fragments')
                message_opcode = opcode
            elif opcode == 0:
                if message_opcode is None:
                    raise BrowserError('protocol', 'unexpected devtools continuation frame')
            else:
                raise BrowserError('protocol', 'unknown devtools data frame')
            if len(buffered) + len(payload) > MAX_FRAME_BYTES:
                raise BrowserError('protocol', 'devtools message is oversized')
            buffered.extend(payload)
            if not final:
                continue
            if message_opcode != 1:
                raise BrowserError('protocol', 'devtools returned a non-text message')
            try:
                return buffered.decode('utf-8')
            except UnicodeDecodeError:
                raise BrowserError('protocol', 'devtools message is not UTF-8') from None

    def close(self) -> None:
        try:
            self._send(8, b'')
        except (OSError, BrowserError):
            pass
        try:
            self.sock.close()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# A synchronous DevTools session around one throwaway browser process
# ---------------------------------------------------------------------------

class _CDP:
    def __init__(self, executable: Path, profile_root: Path, deadline: float, proxy: str = ''):
        self.deadline = deadline
        self.profile = Path(tempfile.mkdtemp(prefix='session-', dir=str(profile_root)))
        self.connection: _WebSocket | None = None
        self._request_number = 0
        self.log_path = self.profile / 'chromium-stderr.log'
        try:
            self._log_handle = self.log_path.open('wb')
        except OSError as exc:
            shutil.rmtree(self.profile, ignore_errors=True)
            raise BrowserError('launch', 'could not create browser diagnostic log') from exc
        try:
            self.process = subprocess.Popen(self._command(executable, proxy), stdin=subprocess.DEVNULL,
                                            stdout=subprocess.DEVNULL, stderr=self._log_handle,
                                            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0) if os.name == 'nt' else 0)
            self._discover(deadline)
        except BrowserError:
            self._reap()
            raise
        except OSError as exc:
            self._reap()
            raise BrowserError('launch', 'browser executable could not start') from exc
        except BaseException:
            self._reap()
            raise

    def _command(self, executable: Path, proxy: str) -> list[str]:
        command = [str(executable)]
        if 'headless' not in executable.name.casefold().replace('_', '-'):
            command.append('--headless=new')
        command.extend((
            '--no-sandbox', '--remote-debugging-port=0', '--user-data-dir=' + str(self.profile),
            '--no-first-run', '--no-default-browser-check', '--disable-gpu', '--disable-extensions',
            '--disable-component-update', '--disable-sync', '--mute-audio', '--hide-scrollbars',
            '--window-size=1280,900', '--disable-dev-shm-usage', '--disable-background-networking',
            '--disable-features=Translate,OptimizationHints,MediaRouter',
            '--disable-blink-features=AutomationControlled', 'about:blank',
        ))
        if proxy:
            try:
                parts = urlsplit(proxy)
                if (parts.scheme in {'http', 'https', 'socks5'} and parts.hostname
                        and isinstance(parts.port, int) and not parts.username):
                    command.append(f'--proxy-server={parts.scheme}://{parts.hostname}:{parts.port}')
                    command.append('--proxy-bypass-list=localhost;127.0.0.1')
            except ValueError:
                pass
        return command

    def _discover(self, deadline: float) -> None:
        port_file = self.profile / 'DevToolsActivePort'
        port: int | None = None
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise BrowserError('launch', self._launch_error(self.process.returncode))
            try:
                first = port_file.read_text('utf-8').splitlines()[0]
                if first.isdigit() and 0 < int(first) < 65536:
                    port = int(first)
                    break
            except (OSError, ValueError, IndexError):
                pass
            time.sleep(0.04)
        if port is None:
            raise BrowserError('timeout', 'browser did not expose its devtools port')
        import http.client
        endpoint = ''
        while time.monotonic() < deadline and self.process.poll() is None:
            connection = http.client.HTTPConnection('127.0.0.1', port, timeout=1.5)
            try:
                connection.request('GET', '/json/list', headers={'Host': f'127.0.0.1:{port}'})
                reply = connection.getresponse()
                payload = json.loads(reply.read(2 * 1024 * 1024)) if reply.status == 200 else []
                target = next((item for item in payload if isinstance(item, dict)
                               and item.get('type') == 'page' and isinstance(item.get('webSocketDebuggerUrl'), str)), None)
                if target:
                    endpoint = target['webSocketDebuggerUrl']
                    break
            except (OSError, ValueError, http.client.HTTPException, RecursionError):
                pass
            finally:
                connection.close()
            time.sleep(0.06)
        if not endpoint:
            raise BrowserError('protocol', 'browser exposed no page target')
        try:
            parsed = urlsplit(endpoint)
            if (parsed.scheme != 'ws' or parsed.hostname != '127.0.0.1' or parsed.port != port
                    or parsed.username or parsed.fragment):
                raise ValueError
            path = parsed.path + ('?' + parsed.query if parsed.query else '')
        except ValueError:
            raise BrowserError('protocol', 'browser returned an invalid devtools target') from None
        remaining = deadline - time.monotonic()
        if remaining <= 0.2:
            raise BrowserError('timeout', 'browser operation timed out')
        self.connection = _WebSocket('127.0.0.1', port, path, min(30.0, remaining))

    def _launch_error(self, code: int) -> str:
        text = ''
        try:
            self._log_handle.flush()
            text = self.log_path.read_bytes()[-8192:].decode('utf-8', errors='replace')
        except OSError:
            pass
        absent = re.search(r'error while loading shared libraries:\s*([^\s:]+)', text)
        if absent:
            return f'browser exited early ({code}): missing shared library {absent.group(1)}'
        readable = [re.sub(r'[\x00-\x1f\x7f]+', ' ', row).strip() for row in text.splitlines()]
        reasons = [row for row in readable if row and 'error' in row.casefold()]
        return f'browser exited early ({code})' + (': ' + reasons[-1][:180] if reasons else '')

    def call(self, method: str, params: dict[str, Any] | None = None, timeout: float = 30.0) -> dict[str, Any]:
        if self.connection is None:
            raise BrowserError('launch', 'browser is not connected')
        remaining = self.deadline - time.monotonic()
        if remaining <= 0.2:
            raise BrowserError('timeout', 'browser operation timed out')
        self._request_number += 1
        number = self._request_number
        try:
            self.connection.sock.settimeout(max(0.05, min(timeout, remaining)))
            envelope = {'method': method, 'id': number}
            if params is not None:
                envelope['params'] = params
            self.connection.send_text(json.dumps(envelope, separators=(',', ':'), ensure_ascii=False))
            while True:
                answer = json.loads(self.connection.recv_text())
                if not isinstance(answer, dict):
                    raise ValueError
                if answer.get('id') != number:
                    continue
                if 'error' in answer:
                    failure = answer['error']
                    code = failure.get('code') if isinstance(failure, dict) else None
                    raise BrowserError('protocol', f'devtools rejected {method} (code {code})')
                result = answer.get('result', {})
                if not isinstance(result, dict):
                    raise ValueError
                return result
        except BrowserError:
            raise
        except socket.timeout:
            raise BrowserError('timeout', 'browser operation timed out') from None
        except (ValueError, UnicodeError):
            raise BrowserError('protocol', 'devtools returned an invalid message') from None
        except OSError as exc:
            raise BrowserError('protocol', 'devtools connection failed') from exc

    def evaluate(self, script: str, await_promise: bool = False, timeout: float = 20.0) -> Any:
        reply = self.call('Runtime.evaluate', {'expression': script, 'returnByValue': True,
                                               'awaitPromise': await_promise, 'userGesture': True}, timeout)
        if reply.get('exceptionDetails'):
            raise BrowserError('protocol', 'page script raised an exception')
        remote = reply.get('result')
        if not isinstance(remote, dict) or 'value' not in remote:
            return None
        return remote['value']

    def _reap(self) -> None:
        process = getattr(self, 'process', None)
        if process is not None:
            try:
                process.wait(timeout=3)
            except Exception:
                try:
                    process.kill()
                    process.wait(timeout=2)
                except Exception:
                    pass
        try:
            self._log_handle.close()
        except Exception:
            pass
        for attempt in range(4):
            try:
                shutil.rmtree(self.profile)
                break
            except OSError:
                if attempt < 3:
                    time.sleep(0.05)

    def close(self) -> None:
        try:
            if self.connection is not None:
                try:
                    self.call('Browser.close', timeout=1.5)
                except BrowserError:
                    pass
                self.connection.close()
        finally:
            self._reap()


# ---------------------------------------------------------------------------
# Challenge decoding grouped around one small field-access vocabulary
# ---------------------------------------------------------------------------

def _slot(node: Any, number: int, packed: bool = False) -> Any:
    """Read a protobuf field from its JSON-array representation.

    Google's JSON-protobuf arrays number fields from one, with the element at
    index ``number - 1``.  Some envelopes start numbering at zero, hence the
    three call shapes above.  A dictionary at the tail can carry named fields.
    """
    if not isinstance(node, list) or not node:
        return None
    tail = len(node) - 1
    named = node[tail]
    if isinstance(named, dict) and number in named:
        return named[number]
    index = number - 1 + int(packed)
    if index < 0 or index > tail:
        return None
    if packed and isinstance(named, dict) and number >= tail:
        return None
    return node[index]


def _signed32(value: Any) -> int:
    if isinstance(value, str) and value.strip():
        try:
            value = float(value)
        except ValueError:
            return 0
    elif isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0
    try:
        number = float(value)
    except (ValueError, OverflowError):
        return 0
    if not math.isfinite(number):
        return 0
    return int(number) & 0xffffffff


def _experiment_arguments(serialized: Any) -> tuple[str, list[int], list[int]]:
    if not isinstance(serialized, str) or not serialized or len(serialized) > 1024 * 1024:
        return '', [], []
    try:
        state = json.loads(serialized)
    except (ValueError, RecursionError):
        return '', [], []
    if not isinstance(state, list):
        return '', [], []
    extra = _slot(state, 5)
    entries = _slot(state, 6)
    ordinary: list[int] = []
    extended: list[int] = []
    if isinstance(entries, list):
        for entry in entries:
            if not isinstance(entry, list):
                continue
            value, classification = _signed32(_slot(entry, 1)), _signed32(_slot(entry, 2))
            (ordinary if classification <= 53 else extended).append(value)
    return (extra if isinstance(extra, str) else ''), ordinary + extended, [1] * len(ordinary) + [2] * len(extended)


def _interpreter_address(raw: Any) -> str:
    try:
        absolute = ('https:' + raw) if raw.startswith('//') else raw
        parsed = urlsplit(absolute)
        segments = (parsed.path or '').split('/')[1:]
        if (parsed.scheme != 'https' or parsed.hostname not in INTERPRETER_HOSTS or parsed.port is not None
                or parsed.username is not None or parsed.password is not None
                or not (parsed.path or '').startswith('/js/') or '\\' in parsed.path
                or any(segment in {'', '.', '..'} for segment in segments)):
            raise ValueError
        return absolute
    except (ValueError, TypeError, AttributeError):
        raise BrowserError('protocol', 'interpreter location is not an allowed Google script') from None


def parse_challenge(raw: Any) -> dict[str, Any]:
    """Decode the Create reply into the inputs of the in-page guard program."""
    if not isinstance(raw, list):
        raise BrowserError('protocol', 'challenge reply is not an array')
    wire = _slot(raw, 2)
    document = None
    if isinstance(wire, str) and wire:
        try:
            if not wire.isascii():
                raise ValueError
            token = wire.translate(str.maketrans('-_.', '+/='))
            token += '=' * (-len(token) % 4)
            if len(token) > MAX_CHALLENGE_BYTES * 2:
                raise ValueError
            rotated = base64.b64decode(token, altchars=b'+/', validate=True)
            document = json.loads(bytes((octet + 97) & 0xff for octet in rotated).decode('utf-8'))
        except (binascii.Error, ValueError, UnicodeDecodeError, RecursionError):
            document = None
    if document is None:
        document = _slot(raw, 1)
    if not isinstance(document, list) or len(document) < 6 or document[0] != 'bfkj':
        raise BrowserError('protocol', 'challenge reply has an unexpected shape')
    program, namespace, experiment_state = (_slot(document, field, True) for field in (4, 5, 7))
    if (not isinstance(program, str) or not program or len(program) > 4 * 1024 * 1024
            or not isinstance(namespace, str) or not GLOBAL_RE.fullmatch(namespace)):
        raise BrowserError('protocol', 'challenge program is invalid')
    source, address = '', ''
    script = _slot(document, 1, True)
    embedded = _slot(script, 6) if isinstance(script, list) else None
    if isinstance(embedded, str) and embedded:
        source = embedded
    else:
        resource = _slot(document, 2, True)
        location = _slot(resource, 4) if isinstance(resource, list) else None
        if not isinstance(location, str) or not location:
            raise BrowserError('protocol', 'challenge carried no interpreter')
        address = _interpreter_address(location)
    extra, values, kinds = _experiment_arguments(experiment_state)
    return {'program': program, 'global_name': namespace, 'interpreter': source,
            'interpreter_url': address, 'field5': extra, 'values': values, 'kinds': kinds}


# ---------------------------------------------------------------------------
# Obtaining the interpreter and driving the guard in the real page
# ---------------------------------------------------------------------------

def _proxy_opener(proxy: str):
    import urllib.request
    handlers = []
    if proxy:
        parts = urlsplit(proxy)
        if parts.scheme in {'http', 'https'} and parts.hostname:
            credentials = ''
            if parts.username is not None:
                credentials = quote(unquote(parts.username), safe='') + ':' + quote(unquote(parts.password or ''), safe='') + '@'
            server = f'{parts.scheme}://{credentials}{parts.hostname}' + (f':{parts.port}' if parts.port else '')
            handlers.append(urllib.request.ProxyHandler({'http': server, 'https': server}))
    return urllib.request.build_opener(*handlers)


def _download_interpreter(address: str, proxy: str, deadline: float) -> str:
    remaining = deadline - time.monotonic()
    if remaining <= 1:
        raise BrowserError('timeout', 'interpreter download timed out')
    import urllib.request
    request = urllib.request.Request(address, headers={'User-Agent':
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36'})
    try:
        with _proxy_opener(proxy).open(request, timeout=min(30.0, max(2.0, remaining))) as reply:
            if getattr(reply, 'status', 200) != 200:
                raise BrowserError('network', 'interpreter download returned an error')
            data = reply.read(MAX_SCRIPT_BYTES + 1)
    except BrowserError:
        raise
    except Exception as exc:
        raise BrowserError('network', 'could not download the BotGuard interpreter') from exc
    if not data or len(data) > MAX_SCRIPT_BYTES:
        raise BrowserError('protocol', 'BotGuard interpreter has an unexpected size')
    try:
        return data.decode('utf-8')
    except UnicodeDecodeError:
        raise BrowserError('protocol', 'BotGuard interpreter is not UTF-8') from None


def _literal(value: Any) -> str:
    """A safe embeddable JavaScript literal, with line separators escaped."""
    return (json.dumps(value, ensure_ascii=True, separators=(',', ':'))
            .replace('\u2028', '\\u2028').replace('\u2029', '\\u2029'))


def _script(filename: str, **fields: str) -> str:
    """Load a packaged page script and fill its JSON literal fields."""
    try:
        script = (SCRIPT_DIR / filename).read_text('utf-8')
    except OSError as exc:
        raise BrowserError('protocol', 'browser script resource is unavailable') from exc
    for field, value in fields.items():
        marker = f'@@{field}@@'
        if marker not in script:
            raise BrowserError('protocol', 'browser script resource has no matching field')
        script = script.replace(marker, value)
    return script


def _request_challenge(browser: _CDP, deadline: float) -> Any:
    request = _script('challenge.js', ENDPOINT=_literal(CHALLENGE_ENDPOINT),
                      API_KEY=_literal(CHALLENGE_KEY),
                      REQUEST_BODY=_literal(json.dumps(CHALLENGE_CALLER, separators=(',', ':'))))
    answer = browser.evaluate(request, await_promise=True, timeout=min(30.0, max(1.0, deadline - time.monotonic())))
    if not isinstance(answer, dict) or type(answer.get('status')) is not int or not isinstance(answer.get('text'), str):
        raise BrowserError('network', 'could not request a BotGuard challenge from the page')
    if answer['status'] != 200:
        raise BrowserError('network', f"BotGuard challenge request was rejected (HTTP {answer['status']})")
    if len(answer['text']) > MAX_CHALLENGE_BYTES:
        raise BrowserError('protocol', 'BotGuard challenge reply is oversized')
    try:
        return json.loads(answer['text'])
    except ValueError:
        raise BrowserError('protocol', 'challenge reply is not JSON') from None


def _mount_guard(browser: _CDP, challenge: dict[str, Any]) -> None:
    """Install the challenge program without leaving a second global helper."""
    script = _script('mount_guard.js', GLOBAL_NAME=_literal(challenge['global_name']),
                     PROGRAM=_literal(challenge['program']), VALUES=_literal(challenge['values']),
                     KINDS=_literal(challenge['kinds']), EXTRA=_literal(challenge['field5']))
    if browser.evaluate(script) is not True:
        raise BrowserError('protocol', 'BotGuard program could not be started')


def _wait_for_snapshot(browser: _CDP, deadline: float) -> None:
    while time.monotonic() < deadline:
        status = browser.evaluate(_script('wait_snapshot.js'))
        if status is True:
            return
        time.sleep(0.05)
    raise BrowserError('timeout', 'BotGuard interpreter initialization timed out')


def _move_pointer(browser: _CDP, deadline: float) -> None:
    """Give the guard normal user-activity signals using trusted input events."""
    for lane in (((0.11, 0.23), (0.24, 0.28), (0.39, 0.34), (0.52, 0.43)),
                 ((0.65, 0.58), (0.72, 0.47), (0.57, 0.66), (0.31, 0.69))):
        for fraction_x, fraction_y in lane:
            if time.monotonic() >= deadline:
                return
            try:
                browser.call('Input.dispatchMouseEvent', {
                    'type': 'mouseMoved', 'x': int(1280 * fraction_x), 'y': int(900 * fraction_y),
                    'button': 'none', 'buttons': 0, 'pointerType': 'mouse',
                }, timeout=2.0)
            except BrowserError:
                return
            time.sleep(0.055)


def _take_snapshot(browser: _CDP, blob_reference: str, deadline: float) -> str:
    request = _script('take_snapshot.js', BLOB_REFERENCE=_literal(blob_reference))
    if browser.evaluate(request) is not True:
        raise BrowserError('protocol', 'BotGuard snapshot request failed')
    while time.monotonic() < deadline:
        answer = browser.evaluate(_script('poll_answer.js'))
        if isinstance(answer, str) and answer:
            if len(answer) > MAX_TOKEN_BYTES or not TOKEN_RE.fullmatch(answer):
                raise BrowserError('protocol', 'BotGuard did not return a valid verification token')
            return answer
        time.sleep(0.045)
    raise BrowserError('timeout', 'BotGuard snapshot timed out')


def _open_page(browser: _CDP, deadline: float) -> None:
    version = browser.call('Browser.getVersion', timeout=5.0)
    product = str(version.get('product', ''))
    found = re.search(r'(\d+)\.', product)
    version_number = found.group(1) if found else '159'
    browser.call('Network.setUserAgentOverride', {
        'userAgent': f'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{version_number}.0.0.0 Safari/537.36',
        'acceptLanguage': 'en-US,en;q=0.9', 'platform': 'Win32',
    }, timeout=5.0)
    browser.call('Page.navigate', {'url': SITE}, timeout=10.0)
    while time.monotonic() < deadline:
        try:
            state = browser.evaluate(_script('page_state.js'))
            if (isinstance(state, dict) and state.get('state') == 'complete' and state.get('title')
                    and urlsplit(str(state.get('href', ''))).hostname == 'synthid.com'):
                break
        except BrowserError:
            pass
        time.sleep(0.08)
    else:
        raise BrowserError('network', 'synthid.com page did not finish loading')
    browser.evaluate(_script('hide_webdriver.js'))


def mint_token(executable: Path, user_id: str, profile_root: Path, *, proxy: str = '', timeout: float = 40.0) -> tuple[str, str]:
    """Return ``(relative_object_name, guard_token)`` from a new browser profile."""
    if not ACCOUNT_RE.fullmatch(user_id):
        raise BrowserError('protocol', 'account id is invalid')
    profile_root.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + max(5.0, timeout)
    browser: _CDP | None = None
    try:
        browser = _CDP(executable, profile_root, deadline, proxy=proxy)
        _open_page(browser, deadline)
        challenge = parse_challenge(_request_challenge(browser, deadline))
        interpreter = challenge['interpreter'] or _download_interpreter(challenge['interpreter_url'], proxy, deadline)
        if len(interpreter.encode('utf-8', errors='replace')) > MAX_SCRIPT_BYTES:
            raise BrowserError('protocol', 'BotGuard interpreter is oversized')
        browser.evaluate(_script('reset_botguard.js'))
        browser.evaluate(interpreter + '\n//# sourceURL=aigc-provenance/guard-interpreter.js',
                         timeout=min(20.0, max(1.0, deadline - time.monotonic())))
        installed = browser.evaluate(_script('guard_installed.js', GLOBAL_NAME=_literal(challenge['global_name'])))
        if installed is not True:
            raise BrowserError('protocol', 'BotGuard interpreter did not install its entry point')
        _mount_guard(browser, challenge)
        _wait_for_snapshot(browser, deadline)
        _move_pointer(browser, deadline)
        object_name = f'users/{user_id}/files/{uuid.uuid4().hex}'
        token = _take_snapshot(browser, '/synthid-demo-drop-zone/ttl_1d/' + object_name, deadline)
        return object_name, token
    except BrowserError:
        raise
    except socket.timeout as exc:
        raise BrowserError('timeout', 'browser operation timed out') from exc
    except OSError as exc:
        raise BrowserError('protocol', 'browser communication failed') from exc
    finally:
        if browser is not None:
            browser.close()
