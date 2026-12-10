"""Axema Vaka web-admin API client (stdlib only, no browser).

Library:
    from axema_vaka import Vaka
    with Vaka() as v:                              # logs in, logs out on exit
        doors = v.get('database/door')['doors']
        person = v.get('database/person', id=12)

CLI (python3 -m axema_vaka, or the `vaka` command when installed):
    vaka [--profile <name>] whoami                 log in and print the session record
    vaka get '<path?query>'                        GET of a read path (database/..., check_logged_in, ...)
    vaka get '<action path?query>' --write         GET that makes the controller do something (backup, event_ack, ...)
    vaka put|post|delete '<path>' '<json>' --write changing call
    vaka export-events <out_dir> [months]          event log as events-YYYY-MM.csv
--profile may stand anywhere on the line. Every call that changes something needs --write
AND VAKA_WRITES=1 in the settings file, is logged to the audit log before it is sent, and
is sent exactly once.

Settings come from ~/.config/axema-vaka/settings.env (or VAKA_SETTINGS), the operator
login from ~/.config/axema-vaka/secrets.env (or VAKA_SECRETS, must be mode 600). Without a
profile, VAKA_* variables in the process environment win over both files. With
VAKA_PROFILE=<name> (or --profile) both files are read from ~/.config/axema-vaka/<name>/,
which must exist, the write log and downloads go to a folder of that name, and the
variables that say which system and which login (PROFILE_KEYS) may not be set in the
environment at all: one profile per Vaka system, and nothing outside its folder can point
it at another. VAKA_WRITES counts only in the settings file. See settings.env.example and
secrets.env.example.

Protocol (Vaka 5.12, read out of the web app's own code):
    GET session/get_nonce                  -> {"nonce": "<32 hex>"}
    GET session/login?nonce=N&user_hash=<login email>&password_hash=md5(N + md5(password))
        -> sets cookies session_id, access_id, XSRF-TOKEN
    every later call: those cookies + header X-XSRF-TOKEN = the XSRF-TOKEN cookie
        (cookies alone -> HTTP 401; 409 = the operator was logged in somewhere else)
    GET session/logout
Hashes are lowercase hex. Vaka timestamps are seconds since 2000-01-01 00:00 UTC.
"""
import base64
import dataclasses
import datetime
import errno
import hashlib
import http.client
import json
import os
import re
import socket
import ssl
import stat
import struct
import sys
import time
import urllib.parse
import zoneinfo

VAKA_EPOCH = 946684800                 # 2000-01-01T00:00:00Z as unix time
CONFIG_DIR = '~/.config/axema-vaka'       # settings.env and secrets.env live here, or in <profile>/ below it
LOOPBACK = {'127.0.0.1', 'localhost', '::1'}
BAD_FILE_SEGMENT = re.compile(r'[/\\\x00-\x1f]')         # what one path segment under /files/ may not hold
WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
GATEWAY_HINT = (' (the web admin backend on the controller is not answering; the controller itself '
                'may still be running doors. Restarting the controller has brought it back before)')
# with a profile these come from its files only: they say which system and which login
PROFILE_KEYS = ('VAKA_URL', 'VAKA_CONNECT_IP', 'VAKA_CA_FILE', 'VAKA_ALLOW_HTTP', 'VAKA_USER', 'VAKA_PASS',
                'VAKA_AUDIT_DIR', 'VAKA_DOWNLOAD_DIR', 'VAKA_SETTINGS', 'VAKA_SECRETS')
RESERVED_PROFILES = {'audit', 'downloads'}       # the default profile's own folders under ~/.local/state/axema-vaka
MAX_SETTINGS = 1024 * 1024                       # bytes of a settings file that are read
# GET paths under web_client/ that only read. Every other path changes something or makes the
# controller do something, also on GET (backup starts a backup, event_ack acknowledges, command
# triggers the box), so it goes the way of a change.
READ_PATHS = {'check_logged_in', 'export_events'}
READ_PREFIXES = ('database/', 'event_filter_names/', 'person_filter_names/', 'person_filter_names_with_profile/')
UNPLAIN = ('..', '%', '#', '\\', '//')
SECRET_PARAM_PARTS = ('pass', 'secret', 'privkey', 'private_key', 'hash', 'nonce', 'token', 'xsrf', 'code', 'session')
MAX_FRAME = 1024 * 1024                          # largest websocket message read
HIDDEN = '<hidden>'


class VakaError(Exception):
    def __init__(self, message, status=None, body=None):
        super().__init__(message)
        self.status = status
        self.body = body


class VakaNotSent(VakaError):
    """A change that never left this machine: no connection to the controller could be made."""


class VakaRefused(VakaError):
    """A change the controller answered with a refusal (4xx): by its answer nothing was done."""


class VakaUnconfirmed(VakaError):
    """A change that was sent and nothing says whether it was applied. It is never sent again on that ground."""


def _env_file(path):
    """(text, fstat) of one opened plain file, at most MAX_SETTINGS bytes: what was read and what
    is said about who may write it come from the same open file, not from its name twice."""
    fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_CLOEXEC', 0))
    try:
        found = os.fstat(fd)
        if not stat.S_ISREG(found.st_mode):
            raise OSError(errno.EINVAL, 'it is not a plain file', path)
        raw = b''
        while len(raw) <= MAX_SETTINGS:
            piece = os.read(fd, MAX_SETTINGS + 1 - len(raw))
            if not piece:
                break
            raw += piece
    finally:
        os.close(fd)
    if len(raw) > MAX_SETTINGS:
        raise ValueError(f'it is larger than {MAX_SETTINGS // 1024} KiB')
    if b'\x00' in raw:
        raise ValueError('it is no text')
    return raw.decode('utf-8-sig'), found


def _env_pair(line):
    """(key, value) of a KEY=value line, or None for blank lines, # comments and other lines."""
    line = line.strip()
    if not line or line.startswith('#') or '=' not in line:
        return None
    key, value = line.split('=', 1)
    key, value = re.sub(r'^export\s+', '', key.strip()).strip(), value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in '\'"':
        value = value[1:-1]
    return key, value


def read_env_file(path):
    """KEY=value lines; blank lines and # comments skipped, optional `export `, matching quotes stripped."""
    text, _ = _env_file(path)
    return dict(pair for pair in map(_env_pair, re.split(r'\r\n|\r|\n', text)) if pair)


def _says(text):
    """What a settings file says about VAKA_WRITES: None for nothing, True for VAKA_WRITES=1 and
    nothing else, False for anything else. Every line that mentions it and is no comment counts,
    however it is written: a line not read as a yes may well have been meant as a no."""
    lines = [ln for ln in re.split(r'\r\n|\r|\n', text) if 'vaka_writes' in ln.lower() and not ln.lstrip().startswith('#')]
    return all(_env_pair(ln) == ('VAKA_WRITES', '1') for ln in lines) if lines else None


def _unsafe(found):
    """Why the opened file cannot hold the switch for changes, or None."""
    if not found.st_size or not found.st_nlink:
        return 'it has no size or no name, so it is not a plain file on a disk'
    if found.st_mode & 0o022:
        return 'others than its owner can write it (chmod go-w makes it count)'
    if hasattr(os, 'geteuid') and found.st_uid not in (0, os.geteuid()):
        return 'it belongs to another user'
    return None


def writes_off(config):
    """None while changes may be sent, else why not, in words. Read from the settings file
    again every time it is asked: taking the line out stops a program that is already running.
    VAKA_WRITES counts only there; the environment and tool arguments never switch it on."""
    path = config.settings_path
    why = (f'VAKA_WRITES=1 in the settings file {path or "(none)"} switches changes on; only that file counts, '
           'not the environment and not a tool argument')
    if not path:
        return why
    try:
        if not stat.S_ISREG(os.stat(path).st_mode) or os.path.realpath(path).startswith(('/proc/', '/sys/', '/dev/')):
            return why + '. That path is not a plain file'
        text, found = _env_file(path)
    except FileNotFoundError:
        return why
    except (OSError, ValueError, TypeError) as exc:
        return why + f'. The file cannot be read ({getattr(exc, "strerror", None) or exc})'
    said = _says(text)
    if said is None:
        return why
    if not said:
        return why + '. The file mentions VAKA_WRITES in some other way than exactly VAKA_WRITES=1, which counts as off'
    unsafe = _unsafe(found)
    return why + f'. It stands there but does not count: {unsafe}' if unsafe else None


def writes_on(config):
    why = writes_off(config)
    if why:
        raise VakaError('changes are switched off, nothing was sent: ' + why)


def secret_name(key):
    """Whether a query parameter's value must not be shown: passwords, PINs, codes, hashes, tokens."""
    k = str(key).lower()
    return (k == 'pin' or k.endswith('_pin') or k.startswith('pin_') or k.endswith('pin')
            or any(part in k for part in SECRET_PARAM_PARTS))


def safe_path(path):
    """A request path with the values of secret-looking query parameters replaced, for errors and logs."""
    base, sep, query = str(path).partition('?')
    if not sep:
        return base
    pairs = urllib.parse.parse_qsl(query, keep_blank_values=True)
    return base + '?' + urllib.parse.urlencode([(k, HIDDEN if secret_name(k) else v) for k, v in pairs], safe='<>')


def plain_path(path):
    return not any(bad in path for bad in UNPLAIN)


def is_read(method, path):
    """Whether a call only reads: a GET of a known read path. Everything else is a change."""
    if str(method).upper() != 'GET':
        return False
    base = str(path).lstrip('/').split('?', 1)[0]
    return plain_path(base) and (base in READ_PATHS or base.startswith(READ_PREFIXES))


def write_log(config, entry):
    """Append one line to audit.jsonl in the audit directory: a plain file, mode 600, synced to
    the disk before this returns. Raises OSError when the line could not be written whole."""
    folder = config.audit_dir
    path = os.path.join(folder, 'audit.jsonl')
    now = datetime.datetime.now(config.tz).astimezone().isoformat(timespec='seconds')
    line = json.dumps(dict({'at': now, 'profile': config.profile or None, 'controller': config.host}, **entry),
                      ensure_ascii=False, default=str) + '\n'
    data = line.encode('utf-8', 'backslashreplace')
    if os.path.lexists(path) and not os.path.isfile(path):
        raise OSError(errno.EINVAL, 'it is not a plain file', path)
    os.makedirs(folder, mode=0o700, exist_ok=True)
    new = not os.path.lexists(path)
    fd = os.open(path, os.O_RDWR | os.O_APPEND | os.O_CREAT | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0), 0o600)
    try:
        found = os.fstat(fd)
        if not stat.S_ISREG(found.st_mode):
            raise OSError(errno.EINVAL, 'it is not a plain file', path)
        os.fchmod(fd, 0o600)          # also when the file was there already with wider permissions
        if found.st_size and os.pread(fd, 1, found.st_size - 1) != b'\n':
            data = b'\n' + data       # what stands there is half a line: this one starts on its own
        written = os.write(fd, data)
        if written != len(data):
            try:
                if os.fstat(fd).st_size == found.st_size + written:
                    os.ftruncate(fd, found.st_size)
            except OSError:
                pass
            raise OSError(errno.ENOSPC, 'the line did not go in whole', path)
        os.fsync(fd)
    finally:
        os.close(fd)
    if new:
        dfd = os.open(folder, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)


def log_after(config, entry):
    """A line about something already sent or not sent after all. A log that fails now must not
    hide what happened: the problem comes back as text instead of an exception."""
    try:
        write_log(config, entry)
    except Exception as exc:  # noqa: BLE001
        return f'The audit log could not be written for this ({getattr(exc, "strerror", None) or type(exc).__name__}).'
    return None


class Sent:
    """What a change brought back: the controller's answer, parsed, and a problem writing the log, if any."""

    def __init__(self, answer, log_problem=None):
        self.answer = answer
        self.log_problem = log_problem


@dataclasses.dataclass
class Config:
    url: str
    user: str
    password: str
    connect_ip: str = ''
    ca_file: str = ''
    tz_name: str = ''
    lang: str = 'en'
    audit_dir: str = ''
    download_dir: str = ''
    timeout: float = 20.0
    session_idle: float = 300.0
    profile: str = ''
    allow_http: bool = False
    settings_path: str = ''        # VAKA_WRITES=1 counts only in this file, read again before every change

    def __post_init__(self):
        parts = urllib.parse.urlsplit(self.url)
        if parts.scheme not in ('http', 'https') or not parts.hostname:
            raise VakaError(f'VAKA_URL must be the admin URL, e.g. https://vaka.example.com/admin (got {self.url!r})')
        self.scheme = parts.scheme
        self.host = parts.hostname
        self.port = parts.port or (443 if self.scheme == 'https' else 80)
        self.api_path = parts.path.rstrip('/') + '/web_client/'
        if self.scheme == 'http' and not (self.allow_http or (self.connect_ip or self.host) in LOOPBACK):
            raise VakaError('VAKA_URL is plain http: refused, because every call would carry the session '
                            'in the clear. Use https, or set VAKA_ALLOW_HTTP=1 if that really is intended')
        # one Vaka system per profile: its own write log, record copies and downloads
        state = os.path.join(os.environ.get('XDG_STATE_HOME') or os.path.expanduser('~/.local/state'),
                             'axema-vaka', self.profile)
        self.audit_dir = self.audit_dir or os.path.join(state, 'audit')
        self.download_dir = self.download_dir or os.path.join(state, 'downloads')

    @property
    def tz(self):
        """Time zone for local times; None means the zone of the machine this runs on."""
        return zoneinfo.ZoneInfo(self.tz_name) if self.tz_name else None

    @property
    def host_header(self):
        default = 443 if self.scheme == 'https' else 80
        return self.host if self.port == default else f'{self.host}:{self.port}'


def _read_optional(explicit, default):
    path = os.path.expanduser(explicit or default)
    if os.path.exists(path):
        try:
            return path, read_env_file(path)
        except (OSError, ValueError) as exc:
            raise VakaError(f'{path} cannot be read as a settings file ({getattr(exc, "strerror", None) or exc})') from None
    if explicit:
        raise VakaError(f'{path} does not exist')
    return path, {}


def _seconds(values, key, default):
    try:
        number = float(values.get(key, default))
    except ValueError:
        raise VakaError(f'{key} is a number of seconds (got {values.get(key)!r})') from None
    if not 0 <= number < float('inf'):
        raise VakaError(f'{key} is a number of seconds, zero or more')
    return number


def load_config(settings_file=None, secrets_file=None, environ=None, profile=None):
    """Settings and secrets are two files: settings (where the box is, time zone, language)
    can be read by anyone, secrets (the operator login) must be private to the owner.

    Without a profile a VAKA_* variable in the process environment overrides both files.
    With a profile (VAKA_PROFILE, or `profile` from the command line) the files in its
    folder are the only source of PROFILE_KEYS: one of them set in the environment is an
    error, not a guess about which system was meant. VAKA_WRITES never comes from the
    environment; it counts only in the settings file (writes_off)."""
    environ = os.environ if environ is None else environ
    env_profile = environ.get('VAKA_PROFILE', '')
    if profile is not None and env_profile and profile != env_profile:
        raise VakaError(f'--profile {profile!r} and VAKA_PROFILE={env_profile!r} name different systems: use one')
    profile = env_profile if profile is None else profile
    if profile:
        if not re.fullmatch(r'[A-Za-z0-9._-]+', profile) or not profile.strip('.'):
            raise VakaError(f'profile {profile!r} is not a plain name (letters, digits, dot, dash, underscore)')
        if profile.lower() in RESERVED_PROFILES:
            raise VakaError(f'profile {profile!r} would share a folder with the default profile: choose another name')
    folder = os.path.expanduser(os.path.join(CONFIG_DIR, profile))
    if profile:
        if not os.path.isdir(folder):
            raise VakaError(f'profile {profile!r} has no folder {folder}: no such system is set up here')
        clash = sorted(k for k in PROFILE_KEYS if environ.get(k))
        if clash or settings_file or secrets_file:
            raise VakaError(f'profile {profile!r} is selected, so its settings come only from {folder}, but '
                            f'{", ".join(clash) or "a settings or secrets file"} is set from outside it. '
                            'Unset that, or use no profile; nothing is guessed about which system was meant')
    secrets_path, secrets = _read_optional(secrets_file or environ.get('VAKA_SECRETS'), os.path.join(folder, 'secrets.env'))
    if secrets and os.stat(secrets_path).st_mode & 0o077:
        raise VakaError(f'{secrets_path} holds the operator password and is readable by others: chmod 600 it')
    settings_path, settings = _read_optional(settings_file or environ.get('VAKA_SETTINGS'), os.path.join(folder, 'settings.env'))
    if 'VAKA_PASS' in settings:
        raise VakaError(f'VAKA_PASS is in the settings file {settings_path}: move it to the secrets file {secrets_path}')
    if 'VAKA_PROFILE' in settings or 'VAKA_PROFILE' in secrets:
        raise VakaError('VAKA_PROFILE chooses which files are read, so it cannot be set inside them: set it in the environment')
    if any('vaka_writes' in k.lower() for k in secrets):
        raise VakaError(f'VAKA_WRITES is in the secrets file {secrets_path}: it counts only in the settings file {settings_path}')
    values = {**secrets, **settings}
    values.update({k: v for k, v in environ.items() if k.startswith('VAKA_') and v and k not in ('VAKA_WRITES', 'VAKA_PROFILE')})
    missing = [k for k in ('VAKA_URL', 'VAKA_USER', 'VAKA_PASS') if not values.get(k)]
    if missing:
        where = f'{settings_path} and {secrets_path}' if profile else f'the environment, {settings_path} and {secrets_path}'
        raise VakaError(f'{", ".join(missing)} not set (looked in {where})')
    return Config(
        url=values['VAKA_URL'], user=values['VAKA_USER'], password=values['VAKA_PASS'],
        connect_ip=values.get('VAKA_CONNECT_IP', ''), ca_file=os.path.expanduser(values.get('VAKA_CA_FILE', '')),
        tz_name=values.get('VAKA_TZ', ''), lang=values.get('VAKA_LANG', 'en'),
        audit_dir=os.path.expanduser(values.get('VAKA_AUDIT_DIR', '')),
        download_dir=os.path.expanduser(values.get('VAKA_DOWNLOAD_DIR', '')),
        timeout=_seconds(values, 'VAKA_TIMEOUT', 20) or 20.0, allow_http=values.get('VAKA_ALLOW_HTTP') == '1',
        session_idle=_seconds(values, 'VAKA_SESSION_IDLE', 300), profile=profile, settings_path=settings_path)


def _md5(text):
    return hashlib.md5(text.encode('utf-8')).hexdigest()


def password_hash(password):
    """How Vaka stores an operator password in person.password."""
    return _md5(password)


class Vaka:
    def __init__(self, user=None, password=None, timeout=None, config=None):
        self.config = config or load_config()
        self._user = user or self.config.user
        self._password = password or self.config.password
        self._timeout = timeout or self.config.timeout
        self._conn = None
        self._cookies = {}
        self._framed = False
        self.session = None
        self.auto_relogin = False      # set by a caller that keeps the session open between uses
        self.sent = []                 # {'request', 'state'} of every change sent or tried, for the caller to report
        self.log_problems = []         # audit lines that could not be written after a send

    # -- transport -----------------------------------------------------------------
    def _open_socket(self):
        """A connected socket to the controller, TLS-wrapped and verified for an https URL."""
        cfg = self.config
        addr = cfg.connect_ip or cfg.host
        try:
            raw = socket.create_connection((addr, cfg.port), timeout=self._timeout)
            if cfg.scheme == 'http':
                return raw
            # connected to the address; the certificate is verified against the name in VAKA_URL
            ctx = ssl.create_default_context(cafile=cfg.ca_file or None)
            return ctx.wrap_socket(raw, server_hostname=cfg.host)
        except ssl.SSLCertVerificationError as exc:
            raise VakaError(f'certificate check failed for {cfg.host}: {exc.verify_message}. Fix the certificate '
                            'or point VAKA_CA_FILE at the right CA; this client never skips verification') from exc
        except OSError as exc:
            via = f' via {addr}' if addr != cfg.host else ''
            raise VakaError(f'cannot connect to Vaka at {cfg.host}:{cfg.port}{via}: {exc}') from exc

    def _connect(self):
        cfg = self.config
        cls = http.client.HTTPConnection if cfg.scheme == 'http' else http.client.HTTPSConnection
        conn = cls(cfg.host, cfg.port, timeout=self._timeout)
        conn.auto_open = 0                 # never let http.client reconnect on its own: it would skip the rules above
        conn.sock = self._open_socket()
        self._conn = conn

    def socket(self):
        """The controller's websocket, opened with this session: answers to door commands, door
        state and backup progress arrive there."""
        return VakaSocket(self)

    def _request(self, method, path, body=None, raw=False, content_type='application/json', absolute=False, once=False):
        """One HTTP exchange. A read whose kept-alive connection turns out closed is tried once
        more on a new connection; with once=True (every change) nothing is ever sent twice."""
        headers = {'Host': self.config.host_header, 'Accept': 'application/json, text/plain, */*'}
        if self._cookies:
            headers['Cookie'] = '; '.join(f'{k}={v}' for k, v in self._cookies.items())
        if 'XSRF-TOKEN' in self._cookies:
            headers['X-XSRF-TOKEN'] = self._cookies['XSRF-TOKEN']
        data = None
        if body is not None:
            data = body if isinstance(body, (bytes, str)) else json.dumps(body, ensure_ascii=False)
            if isinstance(data, str):
                data = data.encode('utf-8')
            headers['Content-Type'] = content_type
        retry = method == 'GET' and not once
        for attempt in (1, 2):
            if self._conn is None or self._conn.sock is None:      # not yet connected, or the box closed it after its answer
                self._connect()
            try:
                self._conn.request(method, path if absolute else self.config.api_path + path.lstrip('/'),
                                   body=data, headers=headers)
                resp = self._conn.getresponse()
                self._framed = bool(resp.chunked or resp.length is not None)
                payload = resp.read()
                break
            except (http.client.HTTPException, OSError) as exc:
                self._conn = None
                if not retry or attempt == 2:
                    raise VakaError(f'connection lost during {method} {safe_path(path)}: {exc}') from None
        for name, value in resp.getheaders():
            if name.lower() != 'set-cookie':
                continue
            pair, _, attrs = value.partition(';')
            cname, _, cvalue = pair.partition('=')
            if 'max-age=0' in attrs.lower():
                self._cookies.pop(cname.strip(), None)
            else:
                self._cookies[cname.strip()] = cvalue
        return resp.status, payload if raw else payload.decode('utf-8', 'replace')

    @staticmethod
    def _parse(text):
        try:
            return json.loads(text)
        except ValueError:
            return text

    @staticmethod
    def _hint(status):
        if status in (502, 503, 504):
            return GATEWAY_HINT
        return {401: ' (no session)',
                409: ' (parallel session: the operator was logged in elsewhere)'}.get(status, '')

    # -- session -------------------------------------------------------------------
    def login(self):
        try:
            return self._login()
        except Exception:
            self.logout()          # leave no half-open session or socket behind
            raise

    def _login(self):
        status, text = self._request('GET', 'session/get_nonce')
        if status != 200:
            raise VakaError(f'get_nonce failed: HTTP {status}{self._hint(status)}', status, text)
        nonce = json.loads(text)['nonce']
        query = urllib.parse.urlencode({
            'nonce': nonce,
            'user_hash': self._user,
            'password_hash': _md5(nonce + _md5(self._password)),
        })
        status, text = self._request('GET', 'session/login?' + query)
        session = self._parse(text)
        if status != 200 or not isinstance(session, dict) or 'id' not in session:
            raise VakaError(f'login failed: HTTP {status}{self._hint(status)} {text[:200]}', status, text)
        self.session = session
        if session.get('force_pwd_change'):
            raise VakaError('Vaka demands a password change (force_pwd_change=1): do it in the web app first')
        if session.get('two_factor') or session.get('twoFactor'):
            raise VakaError('Vaka asked for a second authentication step; this client does not handle it')
        return session

    def logout(self):
        status = None
        if self._conn is not None and 'session_id' in self._cookies:
            try:
                status, _ = self._request('GET', 'session/logout')
            except Exception:
                status = None
        self._cookies.clear()
        if self._conn is not None:
            try:
                self._conn.close()
            finally:
                self._conn = None
        return status

    def __enter__(self):
        self.login()
        return self

    def __exit__(self, *exc):
        self.logout()
        return False

    # -- data ----------------------------------------------------------------------
    def _send(self, request):
        """Run request() -> (status, payload) for a READ. A kept session can have ended on the
        box's side (timed out, box restarted, or the operator logged in elsewhere): then log in
        again and read once more. Changes never come here: they go through change()."""
        status, payload = request()
        if status in (401, 409) and self.auto_relogin:
            self._cookies.clear()
            self._login()
            status, payload = request()
        return status, payload

    def call(self, method, path, body=None, /, **params):      # positional-only: a query may be named method or path
        """Any call under web_client/. A read path is read; everything else is a change()."""
        method = method.upper()
        if not is_read(method, path):
            return self.change(method, path, body, params=params).answer
        if params:
            path += ('&' if '?' in path else '?') + urllib.parse.urlencode(params)
        status, text = self._send(lambda: self._request(method, path, body))
        if status >= 400:
            raise VakaError(f'{method} {safe_path(path)} -> HTTP {status}{self._hint(status)}', status, text)
        return self._parse(text)

    def change(self, method, path, body=None, *, params=None, about=None, accept=None, content_type='application/json'):
        """Send one request that changes something, exactly once.

        In this order: a read that may log in again (when the session is kept between uses),
        the switch read again from the settings file, an audit line `sending` (no line, no
        send), a new connection (no connection = `not_sent`), the request, and one outcome
        line: `accepted`, `refused` (a 4xx answer other than 408) or `unknown` (the connection
        broke, a redirect, a 5xx, an answer that is not JSON, or one `accept` does not take).
        Nothing is ever sent a second time, whatever the answer. Returns Sent; raises
        VakaNotSent, VakaRefused or VakaUnconfirmed."""
        method = method.upper()
        if params:
            path += ('&' if '?' in path else '?') + urllib.parse.urlencode(params)
        what = f'{method} {safe_path(path)}'
        if not re.fullmatch(r'[!-~]+', path.lstrip('/') or '-'):
            raise VakaError(f'{what}: the path holds characters a request line cannot carry. Nothing was sent')
        entry = dict(about or {'op': 'call'}, request=what)
        if self.auto_relogin:
            self.get('check_logged_in')        # a new login happens here, before the send, never after it
        writes_on(self.config)
        try:
            write_log(self.config, dict(entry, state='sending'))
        except Exception as exc:  # noqa: BLE001
            raise VakaError(f'the audit log in {self.config.audit_dir} cannot be written '
                            f'({getattr(exc, "strerror", None) or type(exc).__name__}): nothing is sent without it') from None
        record = {'request': what, 'state': 'sending'}
        self.sent.append(record)

        def outcome(state, error=None):
            record['state'] = state
            line = dict(entry, state=state)
            if error:
                line['error'] = error
            problem = log_after(self.config, line)
            if problem:
                self.log_problems.append(f'{what}: {problem}')
            return f' {problem}' if problem else ''

        try:
            if self._conn is not None:
                self._conn.close()
            self._conn = None
            self._connect()
        except VakaError as exc:
            self._conn = None
            raise VakaNotSent(f'{what} was not sent: {exc}.{outcome("not_sent", str(exc))}') from None
        unknown = ('{what} was sent to the controller and {why}: it may or may not have been applied. '
                   'Do not send it again; read the state back first.')
        try:
            status, payload = self._request(method, path, body, raw=True, content_type=content_type, once=True)
        except Exception as exc:  # noqa: BLE001
            why = f'no answer came back ({exc})'
            raise VakaUnconfirmed(unknown.format(what=what, why=why) + outcome('unknown', why)) from None
        text = payload.decode('utf-8', 'replace')
        if 200 <= status < 300:
            if not text.strip():
                answer, why = None, None if self._framed else 'its answer was empty and not marked as complete'
            else:
                try:
                    answer, why = json.loads(text), None
                except (ValueError, RecursionError):
                    answer, why = None, f'its answer (HTTP {status}) is not JSON: {text[:120]!r}'
            if why is None and accept is not None and not accept(answer):
                why = f'its answer (HTTP {status}) is not what a done change looks like: {text[:120]!r}'
            if why:
                raise VakaUnconfirmed(unknown.format(what=what, why=why) + outcome('unknown', why), status, text[:300])
            problem = outcome('accepted')
            return Sent(answer, problem.strip() or None)
        if 400 <= status < 500 and status != 408:
            why = f'HTTP {status}{self._hint(status)}'
            raise VakaRefused(f'{what} was refused by the controller ({why}): by its answer nothing was done, and it '
                              f'was not sent again.{outcome("refused", why)}', status, text[:300])
        why = f'it answered HTTP {status}{self._hint(status)}' + (' (a redirect)' if 300 <= status < 400 else '')
        raise VakaUnconfirmed(unknown.format(what=what, why=why) + outcome('unknown', why), status, text[:300])

    def get(self, path, /, **params):
        return self.call('GET', path, **params)

    def put(self, path, body, /, **params):
        return self.call('PUT', path, body, **params)

    def post(self, path, body, /, **params):
        return self.call('POST', path, body, **params)

    def delete(self, path, body=None, /, **params):
        return self.call('DELETE', path, body, **params)

    # -- files ----------------------------------------------------------------------
    def upload_pdf(self, file_id, data, about=None):
        """Store the bytes of a PDF on an existing genericfile record (type 10), the way the
        web app's info centre does: PUT pdf/genericfile?id=<id> with the file as the body."""
        return self.change('PUT', 'pdf/genericfile', data, params={'id': int(file_id)}, about=about,
                           content_type='application/pdf').answer

    def fetch_file(self, source):
        """Bytes of a stored file from <origin>/files/<source>; source is genericfile.source
        for a PDF, or backup/<name> for a backup."""
        parts = str(source).split('/')
        if not all(part.strip('.') and not BAD_FILE_SEGMENT.search(part) for part in parts):
            raise VakaError(f'{source!r} is not a file name the controller would give out')
        path = '/files/' + '/'.join(urllib.parse.quote(part, safe='') for part in parts)
        status, data = self._send(lambda: self._request('GET', path, raw=True, absolute=True))
        if status != 200:
            raise VakaError(f'GET {path} -> HTTP {status}{self._hint(status)}', status, data[:300].decode('utf-8', 'replace'))
        return data

    # -- event log ------------------------------------------------------------------
    def count_events(self, start, stop):
        """Number of events with start <= time < stop (unix seconds)."""
        rng = f'{int(start) - VAKA_EPOCH},{int(stop) - VAKA_EPOCH - 1}'
        return self.get('database/event', count_only=1, any_in_ts_range=rng).get('count', 0)

    def export_events(self, start, stop, lang=None):
        """The web admin's own event export, as bytes (UTF-8 CSV with BOM, ';' separated,
        columns Time;Source;Event;User;Event Id;Operation, Time in the box's local time).
        Covers start <= time < stop, both unix seconds. lang 'sv' gives Swedish event names,
        anything else English."""
        def request():          # the query carries the session's own token, so build it per attempt
            query = urllib.parse.urlencode({
                'xsrf_token': self._cookies.get('XSRF-TOKEN', ''),
                'from': int(start) - VAKA_EPOCH,
                'to': int(stop) - VAKA_EPOCH,
                'lang': lang or self.config.lang,
            })
            return self._request('GET', 'export_events?' + query, raw=True)
        status, data = self._send(request)
        if status != 200:
            raise VakaError(f'export_events -> HTTP {status}{self._hint(status)}', status,
                            data[:300].decode('utf-8', 'replace'))
        return data


class VakaSocket:
    """Just enough of RFC 6455 to talk to <admin>/websocket/: JSON text messages both ways.

        with vaka.socket() as ws:
            ws.send({'subscribe': 'door_state', 'door_id': 3})
            message = ws.recv(5)          # a dict, or None when nothing came within 5 s
    """

    def __init__(self, vaka):
        cfg = vaka.config
        self._sock = vaka._open_socket()
        key = base64.b64encode(os.urandom(16)).decode()
        path = cfg.api_path[:-len('web_client/')] + 'websocket/'
        cookies = '; '.join(f'{k}={v}' for k, v in vaka._cookies.items())
        request = (f'GET {path} HTTP/1.1\r\nHost: {cfg.host_header}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
                   f'Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n'
                   f'Origin: {cfg.scheme}://{cfg.host_header}\r\nCookie: {cookies}\r\n\r\n')
        self._broken = False
        try:
            self._sock.sendall(request.encode())
            head = b''
            deadline = time.monotonic() + vaka._timeout
            while b'\r\n\r\n' not in head and len(head) < 16384:
                left = deadline - time.monotonic()
                if left <= 0:
                    raise socket.timeout('no complete answer to the websocket handshake in time')
                self._sock.settimeout(left)
                chunk = self._sock.recv(1)
                if not chunk:
                    break
                head += chunk
        except OSError as exc:
            self.close()
            raise VakaError(f'websocket handshake failed: {exc}') from exc
        lines = head.decode('latin-1').split('\r\n')
        accept = base64.b64encode(hashlib.sha1((key + WS_GUID).encode()).digest()).decode()
        headers = {k.strip().lower(): v.strip() for k, _, v in (ln.partition(':') for ln in lines[1:])}
        if ' 101 ' not in lines[0] + ' ' or headers.get('sec-websocket-accept') != accept:
            self.close()
            raise VakaError(f'the controller did not open a websocket: {lines[0][:80]}')

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False

    def close(self):
        try:
            self._sock.close()
        except OSError:
            pass

    def _frame(self, opcode, payload):
        mask = os.urandom(4)
        size = len(payload)
        head = bytes([0x80 | opcode])
        if size < 126:
            head += bytes([0x80 | size])
        elif size < 65536:
            head += bytes([0x80 | 126]) + struct.pack('>H', size)
        else:
            head += bytes([0x80 | 127]) + struct.pack('>Q', size)
        self._sock.sendall(head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload)))

    def send(self, message):
        self._frame(0x1, json.dumps(message).encode('utf-8'))

    def _read(self, count, deadline):
        """count bytes, or socket.timeout once the wall deadline has passed, however the bytes drip in."""
        data = b''
        while len(data) < count:
            left = deadline - time.monotonic()
            if left <= 0:
                raise socket.timeout('websocket deadline')
            self._sock.settimeout(left)
            chunk = self._sock.recv(min(count - len(data), 65536))
            if not chunk:
                raise ConnectionError('websocket closed')
            data += chunk
        return data

    def recv(self, timeout):
        """The next JSON message (any JSON value; callers check its shape), or None if none came
        within `timeout` seconds, the controller closed the socket, or it sent more than
        MAX_FRAME. A message cut off by the deadline leaves the socket unusable: every later
        recv returns None."""
        deadline = time.monotonic() + max(0.0, timeout)
        text = b''
        while not self._broken:
            if deadline - time.monotonic() <= 0:
                return None
            try:
                first, second = self._read(2, deadline)
                size = second & 0x7f
                if size == 126:
                    size = struct.unpack('>H', self._read(2, deadline))[0]
                elif size == 127:
                    size = struct.unpack('>Q', self._read(8, deadline))[0]
                if size + len(text) > MAX_FRAME:
                    self._broken = True
                    return None
                mask = self._read(4, deadline) if second & 0x80 else None
                payload = self._read(size, deadline)
            except (OSError, ConnectionError):
                self._broken = True
                return None
            if mask:
                payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
            opcode = first & 0x0f
            if opcode == 0x9:                       # ping: answer it and keep waiting
                try:
                    self._frame(0xA, payload)
                except OSError:
                    self._broken = True
                    return None
            elif opcode == 0x8:                     # close
                self._broken = True
                return None
            elif opcode in (0x0, 0x1):
                text += payload
                if first & 0x80:                    # last fragment
                    try:
                        return json.loads(text.decode('utf-8'))
                    except (ValueError, RecursionError):
                        text = b''
        return None


def vaka_time(seconds):
    """Vaka timestamp -> unix time."""
    return seconds + VAKA_EPOCH


def export_months(out_dir, months, lang=None, config=None):
    """Write events-YYYY-MM.csv into out_dir for the latest `months` calendar months, newest
    last. Existing files for those months are replaced."""
    config = config or load_config()
    today = datetime.datetime.now(config.tz)
    cur = today.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    starts = []
    for _ in range(months):
        starts.append(cur)
        cur = (cur - datetime.timedelta(days=1)).replace(day=1)
    starts.reverse()
    os.makedirs(out_dir, mode=0o700, exist_ok=True)
    total = 0
    with Vaka(config=config) as vaka:
        for start in starts:
            nxt = (start + datetime.timedelta(days=32)).replace(day=1)
            a, b = start.timestamp(), min(nxt.timestamp(), today.timestamp())
            data = vaka.export_events(a, b, lang)
            rows = max(0, len([ln for ln in data.split(b'\n') if ln.strip()]) - 1)
            expected = vaka.count_events(a, b)
            path = os.path.join(out_dir, f'events-{start:%Y-%m}.csv')
            tmp = path + '.tmp'
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, 'wb') as fh:
                fh.write(data)
            os.replace(tmp, path)
            total += rows
            flag = '' if rows == expected else f'  (event table counts {expected})'
            print(f'{start:%Y-%m}  {rows:>7} rows  {len(data):>9} bytes  {path}{flag}')
    print(f'total {total} rows')
    return 0


USAGE = ("usage: vaka [--profile <name>] whoami | get <path> [--write] | put|post|delete <path> ['<json>'] --write "
         '| export-events <out_dir> [months]\n'
         '--write is needed for every call that changes something (a GET of an action path such as backup, '
         'event_ack or command included), and VAKA_WRITES=1 must stand in the settings file')


def _options(args):
    """(profile or None, --write given, the other arguments). --profile may stand anywhere."""
    profile, write, rest, i = None, False, [], 0
    while i < len(args):
        arg = args[i]
        if arg == '--profile' or arg.startswith('--profile='):
            if profile is not None:
                raise ValueError('--profile is given twice')
            if arg == '--profile':
                if i + 1 >= len(args) or args[i + 1].startswith('--'):
                    raise ValueError('--profile needs a name')
                profile, i = args[i + 1], i + 2
                continue
            profile = arg.split('=', 1)[1]
            if not profile:
                raise ValueError('--profile needs a name')
        elif arg == '--write':
            write = True
        elif arg.startswith('--'):
            raise ValueError(f'unknown option {arg}')
        else:
            rest.append(arg)
        i += 1
    return profile, write, rest


def main(argv=None):
    try:
        profile, write, args = _options(list(sys.argv[1:] if argv is None else argv))
    except ValueError as exc:
        print(f'error: {exc}\n{USAGE}', file=sys.stderr)
        return 2
    if args and args[0] == 'export-events':
        if len(args) < 2 or len(args) > 3 or (len(args) == 3 and not re.fullmatch(r'[0-9]{1,3}', args[2])):
            print('usage: vaka [--profile <name>] export-events <out_dir> [months=13]', file=sys.stderr)
            return 2
        try:
            return export_months(args[1], int(args[2]) if len(args) > 2 else 13, config=load_config(profile=profile))
        except VakaError as exc:
            print(f'error: {exc}', file=sys.stderr)
            return 1
    if not args or args[0] not in ('whoami', 'get', 'put', 'post', 'delete') \
            or (args[0] == 'whoami' and len(args) != 1) or (args[0] != 'whoami' and not 2 <= len(args) <= 3) \
            or (args[0] == 'get' and len(args) != 2):
        print(USAGE, file=sys.stderr)
        return 2
    cmd = args[0]
    changing = cmd != 'whoami' and not is_read(cmd, args[1])
    if changing and not write:
        print(f'error: {cmd.upper()} {args[1]} changes the door system or makes the controller act: pass --write, '
              'and only for a change that was approved', file=sys.stderr)
        return 2
    body = None
    if len(args) > 2:
        try:
            body = json.loads(args[2])
        except ValueError as exc:
            print(f'error: body is not valid JSON: {exc}', file=sys.stderr)
            return 2
    try:
        vaka = Vaka(config=load_config(profile=profile))
        if changing:
            writes_on(vaka.config)
    except VakaError as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 1
    system = f"profile {vaka.config.profile or '(default)'}, controller {vaka.config.host}"
    try:
        session = vaka.login()
        print(f"# {system}: logged in as {session.get('user_name')} (id {session.get('id')}), Vaka {session.get('version')}",
              file=sys.stderr)
        result = session if cmd == 'whoami' else vaka.call(cmd, args[1], body)
        print(f'# {cmd.upper()} {safe_path(args[1]) if cmd != "whoami" else "session"} -> ok', file=sys.stderr)
        print(result if isinstance(result, str) else json.dumps(result, ensure_ascii=False, indent=1))
        return 0
    except VakaUnconfirmed as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 3
    except VakaError as exc:
        print(f'error: {exc}', file=sys.stderr)
        if exc.body:
            print(exc.body[:500], file=sys.stderr)
        return 1
    finally:
        status = vaka.logout()
        print(f'# logout -> {status}', file=sys.stderr)


if __name__ == '__main__':
    sys.exit(main())
