"""Axema Vaka web-admin API client (stdlib only, no browser).

Library:
    from axema_vaka import Vaka
    with Vaka() as v:                              # logs in, logs out on exit
        doors = v.get('database/door')['doors']
        person = v.get('database/person', id=12)

CLI (python3 -m axema_vaka, or the `vaka` command when installed):
    vaka whoami                                    log in and print the session record
    vaka get '<path?query>'                        GET <admin>/web_client/<path>, prints JSON
    vaka put|post|delete '<path>' '<json>' --write mutating call, refused without --write
    vaka export-events <out_dir> [months]          event log as events-YYYY-MM.csv

Settings come from ~/.config/axema-vaka/settings.env (or VAKA_SETTINGS), the operator
login from ~/.config/axema-vaka/secrets.env (or VAKA_SECRETS, must be mode 600); VAKA_*
variables in the process environment win over both. With VAKA_PROFILE=<name> both files are
read from ~/.config/axema-vaka/<name>/ and the write log and downloads go to a folder of
that name: one profile per Vaka system. See settings.env.example and secrets.env.example.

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
import hashlib
import http.client
import json
import os
import re
import socket
import ssl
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


class VakaError(Exception):
    def __init__(self, message, status=None, body=None):
        super().__init__(message)
        self.status = status
        self.body = body


def read_env_file(path):
    """KEY=value lines; blank lines and # comments skipped, optional `export `, matching quotes stripped."""
    env = {}
    with open(path, encoding='utf-8') as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith('#') or '=' not in line:
                continue
            key, value = line.split('=', 1)
            key = key.removeprefix('export ').strip()
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in '\'"':
                value = value[1:-1]
            env[key] = value
    return env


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
        return path, read_env_file(path)
    if explicit:
        raise VakaError(f'{path} does not exist')
    return path, {}


def load_config(settings_file=None, secrets_file=None, environ=None):
    """Settings and secrets are two files: settings (where the box is, time zone, language)
    can be read by anyone, secrets (the operator login) must be private to the owner. A
    VAKA_* variable in the process environment overrides both."""
    environ = os.environ if environ is None else environ
    profile = environ.get('VAKA_PROFILE', '')
    if profile and (not re.fullmatch(r'[A-Za-z0-9._-]+', profile) or not profile.strip('.')):
        raise VakaError(f'VAKA_PROFILE {profile!r} is not a plain name (letters, digits, dot, dash, underscore)')
    folder = os.path.join(CONFIG_DIR, profile)
    secrets_path, secrets = _read_optional(secrets_file or environ.get('VAKA_SECRETS'), os.path.join(folder, 'secrets.env'))
    if secrets and os.stat(secrets_path).st_mode & 0o077:
        raise VakaError(f'{secrets_path} holds the operator password and is readable by others: chmod 600 it')
    settings_path, settings = _read_optional(settings_file or environ.get('VAKA_SETTINGS'), os.path.join(folder, 'settings.env'))
    if 'VAKA_PASS' in settings:
        raise VakaError(f'VAKA_PASS is in the settings file {settings_path}: move it to the secrets file {secrets_path}')
    if 'VAKA_PROFILE' in settings or 'VAKA_PROFILE' in secrets:
        raise VakaError('VAKA_PROFILE chooses which files are read, so it cannot be set inside them: set it in the environment')
    values = {**secrets, **settings}
    values.update({k: v for k, v in environ.items() if k.startswith('VAKA_') and v})
    missing = [k for k in ('VAKA_URL', 'VAKA_USER', 'VAKA_PASS') if not values.get(k)]
    if missing:
        raise VakaError(f'{", ".join(missing)} not set (looked in the environment, {settings_path} and {secrets_path})')
    return Config(
        url=values['VAKA_URL'], user=values['VAKA_USER'], password=values['VAKA_PASS'],
        connect_ip=values.get('VAKA_CONNECT_IP', ''), ca_file=os.path.expanduser(values.get('VAKA_CA_FILE', '')),
        tz_name=values.get('VAKA_TZ', ''), lang=values.get('VAKA_LANG', 'en'),
        audit_dir=os.path.expanduser(values.get('VAKA_AUDIT_DIR', '')),
        download_dir=os.path.expanduser(values.get('VAKA_DOWNLOAD_DIR', '')),
        timeout=float(values.get('VAKA_TIMEOUT', 20)), allow_http=values.get('VAKA_ALLOW_HTTP') == '1',
        session_idle=float(values.get('VAKA_SESSION_IDLE', 300)), profile=profile)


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
        self.session = None
        self.auto_relogin = False      # set by a caller that keeps the session open between uses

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

    def _request(self, method, path, body=None, raw=False, content_type='application/json', absolute=False):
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
        for attempt in (1, 2):
            if self._conn is None or self._conn.sock is None:      # not yet connected, or the box closed it after its answer
                self._connect()
            try:
                self._conn.request(method, path if absolute else self.config.api_path + path.lstrip('/'),
                                   body=data, headers=headers)
                resp = self._conn.getresponse()
                payload = resp.read()
                break
            except (http.client.HTTPException, OSError) as exc:
                # the box closed the kept-alive connection: reconnect once, never for writes
                self._conn = None
                if method != 'GET':
                    raise VakaError(f'connection lost during {method} {path}: {exc}. The change may or may not '
                                    'have been applied; read the record back before trying again') from exc
                if attempt == 2:
                    raise VakaError(f'connection lost during GET {path}: {exc}') from exc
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
        """Run request() -> (status, payload). A kept session can have ended on the box's side
        (timed out, box restarted, or the operator logged in elsewhere): then nothing was done,
        so log in again and send it once more."""
        status, payload = request()
        if status in (401, 409) and self.auto_relogin:
            self._cookies.clear()
            self._login()
            status, payload = request()
        return status, payload

    def call(self, method, path, body=None, /, **params):      # positional-only: a query may be named method or path
        if params:
            path += ('&' if '?' in path else '?') + urllib.parse.urlencode(params)
        status, text = self._send(lambda: self._request(method.upper(), path, body))
        if status >= 400:
            raise VakaError(f'{method.upper()} {path} -> HTTP {status}{self._hint(status)}', status, text)
        return self._parse(text)

    def get(self, path, /, **params):
        return self.call('GET', path, **params)

    def put(self, path, body, /, **params):
        return self.call('PUT', path, body, **params)

    def post(self, path, body, /, **params):
        return self.call('POST', path, body, **params)

    def delete(self, path, body=None, /, **params):
        return self.call('DELETE', path, body, **params)

    # -- files ----------------------------------------------------------------------
    def upload_pdf(self, file_id, data):
        """Store the bytes of a PDF on an existing genericfile record (type 10), the way the
        web app's info centre does: PUT pdf/genericfile?id=<id> with the file as the body."""
        query = urllib.parse.urlencode({'id': int(file_id)})
        status, text = self._send(lambda: self._request('PUT', 'pdf/genericfile?' + query, data,
                                                         content_type='application/pdf'))
        if status >= 400:
            raise VakaError(f'PUT pdf/genericfile?id={file_id} -> HTTP {status}{self._hint(status)}', status, text)
        return self._parse(text)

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
        try:
            self._sock.sendall(request.encode())
            head = b''
            while b'\r\n\r\n' not in head:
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

    def _read(self, count):
        data = b''
        while len(data) < count:
            chunk = self._sock.recv(count - len(data))
            if not chunk:
                raise ConnectionError('websocket closed')
            data += chunk
        return data

    def recv(self, timeout):
        """The next JSON message as a dict, or None if none came within `timeout` seconds or the
        controller closed the socket."""
        deadline = time.monotonic() + timeout
        text = b''
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                return None
            self._sock.settimeout(left)
            try:
                first, second = self._read(2)
                size = second & 0x7f
                if size == 126:
                    size = struct.unpack('>H', self._read(2))[0]
                elif size == 127:
                    size = struct.unpack('>Q', self._read(8))[0]
                mask = self._read(4) if second & 0x80 else None
                payload = self._read(size)
            except (socket.timeout, TimeoutError):
                return None
            except (OSError, ConnectionError):
                return None
            if mask:
                payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
            opcode = first & 0x0f
            if opcode == 0x9:                       # ping: answer it and keep waiting
                self._frame(0xA, payload)
            elif opcode == 0x8:                     # close
                return None
            elif opcode in (0x0, 0x1):
                text += payload
                if first & 0x80:                    # last fragment
                    try:
                        return json.loads(text.decode('utf-8'))
                    except ValueError:
                        text = b''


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


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) >= 2 and args[0] == '--profile':
        os.environ['VAKA_PROFILE'] = args[1]
        args = args[2:]
    if args and args[0] == 'export-events':
        if len(args) < 2:
            print('usage: vaka export-events <out_dir> [months=13]', file=sys.stderr)
            return 2
        try:
            return export_months(args[1], int(args[2]) if len(args) > 2 else 13)
        except VakaError as exc:
            print(f'error: {exc}', file=sys.stderr)
            return 1
    write = '--write' in args
    if write:
        args.remove('--write')
    usage = ("usage: vaka [--profile <name>] whoami | get <path> | put|post|delete <path> '<json>' --write "
             '| export-events <out_dir> [months]')
    if not args or args[0] not in ('whoami', 'get', 'put', 'post', 'delete'):
        print(usage, file=sys.stderr)
        return 2
    cmd = args[0]
    if cmd != 'whoami' and len(args) < 2:
        print(usage, file=sys.stderr)
        return 2
    if cmd in ('put', 'post', 'delete') and not write:
        print(f'error: {cmd} changes the door system: pass --write, and only for a change that was approved',
              file=sys.stderr)
        return 2
    body = None
    if cmd in ('put', 'post', 'delete') and len(args) > 2:
        try:
            body = json.loads(args[2])
        except ValueError as exc:
            print(f'error: body is not valid JSON: {exc}', file=sys.stderr)
            return 2
    try:
        vaka = Vaka()
    except VakaError as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 1
    try:
        session = vaka.login()
        print(f"# logged in as {session.get('user_name')} (id {session.get('id')}), Vaka {session.get('version')}",
              file=sys.stderr)
        result = session if cmd == 'whoami' else vaka.call(cmd, args[1], body)
        print(f'# {cmd.upper()} {args[1] if cmd != "whoami" else "session"} -> ok', file=sys.stderr)
        print(result if isinstance(result, str) else json.dumps(result, ensure_ascii=False, indent=1))
        return 0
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
