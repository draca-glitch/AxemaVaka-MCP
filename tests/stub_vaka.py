"""An in-process stand-in for the Vaka web admin, speaking the parts of the protocol the
client uses: nonce login with md5 hashes, the XSRF header rule, database CRUD with filters
and row-offset paging, PDF upload, the event export and one action path with a side effect."""
import hashlib
import http.server
import json
import secrets
import threading
import urllib.parse

API = '/admin/web_client/'
USER, PASSWORD = 'operator@example.com', 'correct horse'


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
        self.list_fields = {}     # table -> the fields a list row carries (the real box sends short rows)
        self.slow_store = 0       # this many /files/ requests answer 404 first
        self.files = {}           # source -> bytes, served under /files/
        self.page_cap = None      # unpaged lists are cut to this many rows, more_after=True
        self.logins = 0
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
                query = dict(urllib.parse.parse_qsl(parts.query))
                length = int(self.headers.get('Content-Length') or 0)
                body = self.rfile.read(length) if length else b''
                if stub.fail_status:
                    return self.reply(stub.fail_status, b'<html>Bad Gateway</html>', ctype='text/html')
                if parts.path.startswith('/files/'):
                    data = stub.files.get(parts.path[len('/files/'):])
                    if stub.slow_store > 0:           # the real box serves a new file a moment after the upload
                        stub.slow_store -= 1
                        data = None
                    return self.reply(200, data, ctype='application/pdf') if data is not None else self.reply(404)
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
                    return self.reply(200, {'id': 1, 'user_name': USER, 'vaka_time': 0})
                if path == 'command':
                    stub.actions.append(('command', query))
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
                    return self.reply(200, {})
                if path.startswith('database/'):
                    return self.database(path[len('database/'):], query, body)
                return self.reply(422)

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
