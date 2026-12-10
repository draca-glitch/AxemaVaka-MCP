"""An in-process stand-in for the Vaka web admin, speaking the parts of the protocol the
client uses: nonce login with md5 hashes, the XSRF header rule, database CRUD with filters
and row-offset paging, PDF upload, the event export, the action paths the tools use, and a
hook (intercept) for answers a real box or the network might give."""
import base64
import hashlib
import http.server
import json
import secrets
import socket
import struct
import threading
import time
import urllib.parse

API = '/admin/web_client/'
USER, PASSWORD = 'operator@example.com', 'correct horse'
WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
EPOCH = 946684800


def md5(text):
    return hashlib.md5(text.encode()).hexdigest()


class StubVaka:
    def __init__(self):
        self.tables = {}          # table -> {id: record}
        self.pdfs = {}            # genericfile id -> bytes
        self.requests = []        # (method, path, query dict) of every authenticated call
        self.actions = []         # side effects triggered through action paths
        self.nonces = set()
        self.sessions = {}        # session_id -> xsrf token
        self.fail_status = None   # answer every call with this status
        self.fail_pdf_upload = False
        self.corrupt_pdf_upload = False
        self.force_pwd_change = 0
        self.sockets = []         # open websockets: {'wfile', 'subs', 'lock'}
        self.door_states = {}     # door id -> state the websocket reports
        self.door_answer = 3      # final status code sent for a door command; None = only "accepted"
        self.clock_skew = 0       # seconds the controller's clock is ahead of this machine's
        self.list_fields = {}     # table -> the fields a list row carries (the real box sends short rows)
        self.slow_store = 0       # a file uploaded from now on answers 404 this many times first
        self._slow = {}           # source -> 404s still to give
        self.files = {}           # source -> bytes, served under /files/
        self.page_cap = None      # unpaged lists are cut to this many rows, more_after=True
        self.logins = 0
        self.intercept = None     # fn(handler, path, query, body) -> True when it answered (or cut) the request itself
        self.server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), self._handler())
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, kwargs={'poll_interval': 0.02}, daemon=True).start()

    @property
    def url(self):
        return f'http://127.0.0.1:{self.port}/admin'

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def store_pdf(self, file_id, data):
        source = secrets.token_hex(16)
        self.files[source] = data
        self.pdfs[file_id] = data
        self.tables['genericfile'][file_id]['source'] = source

    def push(self, conn, message):
        payload = json.dumps(message).encode()
        head = bytes([0x81]) + (bytes([len(payload)]) if len(payload) < 126 else bytes([126]) + struct.pack('>H', len(payload)))
        with conn['lock']:
            try:
                conn['wfile'].write(head + payload)
                conn['wfile'].flush()
            except OSError:
                pass

    def broadcast(self, channel, message):
        for conn in list(self.sockets):
            if channel in conn['subs']:
                self.push(conn, message)

    def door_state(self, door_id):
        return dict({'online': True, 'open': False, 'unlocked': False, 'alert': False}, **self.door_states.get(door_id, {}),
                    door_id=door_id)

    def add(self, table, **record):
        rows = self.tables.setdefault(table, {})
        record.setdefault('id', max(rows, default=-1) + 1)
        rows[record['id']] = record
        return record['id']

    def _handler(stub):
        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def log_message(self, *args):
                pass

            def cut(self):
                """Drop the connection without an answer."""
                try:
                    self.connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                self.close_connection = True
                return True

            def reply(self, status, body=b'', cookies=(), ctype='application/json'):
                if isinstance(body, (dict, list)):
                    body = json.dumps(body).encode()
                self.send_response(status)
                self.send_header('Content-Type', ctype)
                self.send_header('Content-Length', str(len(body)))
                for cookie in cookies:
                    self.send_header('Set-Cookie', cookie)
                self.end_headers()
                self.wfile.write(body)

            def handle_any(self):
                parts = urllib.parse.urlsplit(self.path)
                query = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
                length = int(self.headers.get('Content-Length') or 0)
                body = self.rfile.read(length) if length else b''
                if stub.intercept is not None and stub.intercept(self, parts.path, query, body):
                    return None
                if stub.fail_status:
                    return self.reply(stub.fail_status, b'<html>Bad Gateway</html>', ctype='text/html')
                if parts.path.startswith('/files/'):
                    source = urllib.parse.unquote(parts.path[len('/files/'):])
                    data = stub.files.get(source)
                    if stub._slow.get(source):        # the real box serves a new file a moment after the upload
                        stub._slow[source] -= 1
                        data = None
                    return self.reply(200, data, ctype='application/pdf') if data is not None else self.reply(404)
                if parts.path == '/admin/websocket/':
                    return self.websocket()
                if not parts.path.startswith(API):
                    return self.reply(404)
                path = parts.path[len(API):]
                if path == 'session/get_nonce':
                    nonce = secrets.token_hex(16)
                    stub.nonces.add(nonce)
                    return self.reply(200, {'nonce': nonce})
                if path == 'session/login':
                    nonce = query.get('nonce')
                    good = nonce in stub.nonces and query.get('user_hash') == USER \
                        and query.get('password_hash') == md5(nonce + md5(PASSWORD))
                    stub.nonces.discard(nonce)
                    if not good:
                        return self.reply(401, {'error': 'bad login'})
                    sid, xsrf = secrets.token_hex(8), secrets.token_hex(8)
                    stub.sessions[sid] = xsrf
                    stub.logins += 1
                    return self.reply(200, {'id': 1, 'user_name': USER, 'version': '5.12.0001',
                                             'force_pwd_change': stub.force_pwd_change},
                                      cookies=[f'session_id={sid}; Path=/admin', 'access_id=a; Path=/files',
                                               f'XSRF-TOKEN={xsrf}; Path=/'])
                cookies = dict(c.strip().split('=', 1) for c in self.headers.get('Cookie', '').split(';') if '=' in c)
                xsrf = stub.sessions.get(cookies.get('session_id'))
                if xsrf is None or self.headers.get('X-XSRF-TOKEN') != xsrf:
                    return self.reply(401)
                stub.requests.append((self.command, path, query))
                if path == 'session/logout':
                    del stub.sessions[cookies['session_id']]
                    return self.reply(200, {})
                if path == 'check_logged_in':
                    return self.reply(200, {'vaka_time': int(time.time()) - EPOCH + stub.clock_skew})
                if path == 'command':
                    stub.actions.append(('command', query))
                    return self.reply(200, {})
                if path == 'door_control' and self.command == 'PUT':
                    stub.actions.append(('door_control', query))
                    door = int(query['domain']) * 50 + int(query['door'])
                    answer = {'guid': query['guid'], 'door': query['door'], 'domain': int(query['domain'])}
                    stub.broadcast('door_control_response_events', dict(answer, statuscode=1))
                    if stub.door_answer is not None:
                        if stub.door_answer == 3:
                            stub.door_states.setdefault(door, {})['unlocked'] = query['method'] in ('1', '2')
                        stub.broadcast('door_control_response_events', dict(answer, statuscode=stub.door_answer))
                        stub.broadcast('door_state', {'door_state': stub.door_state(door)})
                    return self.reply(200, {})
                if path == 'backup' and self.command == 'GET':
                    stub.actions.append(('backup', query))
                    stub.files['backup/20260101-120000-' + stub.tables['system'][0]['name'] + '.bak'] = b'PK\x03\x04BACKUP ' + query['notes'].encode()
                    stub.broadcast('backup_events', {'status_msg': 'progress', 'percent': '50'})
                    stub.broadcast('backup_events', {'status_msg': 'start_file_download', 'filename': '20260101-120000-whatever.bak'})
                    return self.reply(200, {})
                if path == 'event_ack' and self.command == 'GET':
                    stub.actions.append(('event_ack', query))
                    for event in stub.tables.get('event', {}).values():
                        if event.get('sequence_number') == int(query['event_id']):
                            event['alarm_acknowledged'] = 1
                    return self.reply(200, {})
                if path == 'set_time' and self.command == 'PUT':
                    stub.actions.append(('set_time', query))
                    stub.clock_skew = int(query['vaka_time']) - (int(time.time()) - EPOCH)
                    return self.reply(200, {})
                if path == 'export_events':
                    if query.get('xsrf_token') != xsrf:
                        return self.reply(401)
                    return self.reply(200, '﻿Time;Source;Event;User;Event Id;Operation\r\n'
                                           '2026-01-01 10:00;Front door;Door opened;Flat 1;7;\r\n'
                                           '2026-01-01 11:00;Laundry;Access denied;Flat 2;9;\r\n'.encode(), ctype='text/csv')
                if path == 'pdf/genericfile' and self.command == 'PUT':
                    if stub.fail_pdf_upload or self.headers.get('Content-Type') != 'application/pdf':
                        return self.reply(500)
                    if stub.corrupt_pdf_upload:
                        body = body[:-1]
                    stub.store_pdf(int(query['id']), body)
                    stub._slow[stub.tables['genericfile'][int(query['id'])]['source']] = stub.slow_store
                    return self.reply(200, {})
                if path.startswith('database/'):
                    return self.database(path[len('database/'):], query, body)
                return self.reply(422)

            def websocket(self):
                cookies = dict(c.strip().split('=', 1) for c in self.headers.get('Cookie', '').split(';') if '=' in c)
                if cookies.get('session_id') not in stub.sessions or self.headers.get('Upgrade', '').lower() != 'websocket':
                    return self.reply(401)
                accept = base64.b64encode(hashlib.sha1((self.headers['Sec-WebSocket-Key'] + WS_GUID).encode()).digest())
                self.wfile.write(b'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
                                 b'Sec-WebSocket-Accept: ' + accept + b'\r\n\r\n')
                self.wfile.flush()
                conn = {'wfile': self.wfile, 'subs': set(), 'lock': threading.Lock()}
                stub.sockets.append(conn)
                self.close_connection = True
                try:
                    while True:
                        head = self.rfile.read(2)
                        if len(head) < 2 or head[0] & 0x0f == 0x8:
                            break
                        size = head[1] & 0x7f
                        if size == 126:
                            size = struct.unpack('>H', self.rfile.read(2))[0]
                        mask = self.rfile.read(4)
                        message = json.loads(bytes(b ^ mask[i % 4] for i, b in enumerate(self.rfile.read(size))))
                        if 'subscribe' in message:
                            conn['subs'].add(message['subscribe'])
                            if message['subscribe'] == 'door_state':
                                stub.push(conn, {'door_state': stub.door_state(message['door_id'])})
                except (OSError, ValueError):
                    pass
                finally:
                    stub.sockets.remove(conn)

            def database(self, table, query, body):
                rows = stub.tables.setdefault(table, {})
                if self.command == 'GET':
                    found = sorted(rows.values(), key=lambda r: r['id'])
                    if 'id' in query:
                        found = [r for r in found if r['id'] == int(query['id'])]
                    for key, value in query.items():
                        if key.startswith('filterexact_'):
                            found = [r for r in found if str(r.get(key[len('filterexact_'):])) == value]
                    if query.get('count_only'):
                        return self.reply(200, {'count': len(found)})
                    more = False
                    if 'start' in query and 'stop' in query:
                        more = int(query['stop']) < len(found)
                        found = found[int(query['start']):int(query['stop'])]
                    elif 'start' in query:
                        found = []            # the real box returns nothing for start without stop
                    elif stub.page_cap is not None and len(found) > stub.page_cap:
                        found, more = found[:stub.page_cap], True
                    if 'id' not in query and table in stub.list_fields:
                        found = [{k: r[k] for k in stub.list_fields[table] if k in r} for r in found]
                    return self.reply(200, {table + 's': found, 'more_before': False, 'more_after': more})
                if self.command == 'PUT':
                    record = json.loads(body)
                    if record.get('id') not in rows:
                        return self.reply(422)
                    rows[record['id']].update(record)
                    return self.reply(200, {})
                if self.command == 'POST':
                    record = json.loads(body)
                    record['id'] = max(rows, default=-1) + 1
                    rows[record['id']] = record
                    return self.reply(200, {'id': record['id']})
                if self.command == 'DELETE':
                    rows.pop(int(query['id']), None)
                    stub.pdfs.pop(int(query['id']), None) if table == 'genericfile' else None
                    return self.reply(200, {})
                return self.reply(405)

            do_GET = do_PUT = do_POST = do_DELETE = handle_any
        return Handler
