"""Axema Vaka MCP server (stdio, stdlib only).

The server logs in when a tool first needs the controller and keeps that session for the
tool calls that follow. It logs out when the session has been idle for VAKA_SESSION_IDLE
seconds (default 300) and when the server stops. Vaka allows an operator one session at a
time, so give the agent an operator of its own.

Write tools are TWO-STEP. Called without confirm_token they return what would change and a
confirm_token, and write nothing. Called again with the same arguments plus that token they
write, read back and append a line to audit.jsonl; update and delete save the record as it
was first. A token is random, works for one write and for TOKEN_TTL seconds, and is tied to
the request and to the values the preview showed: if either differs, or the server was
restarted, the write is refused and a new preview is needed. No write can happen without a
preview first.

Codes (PIN, password hash, door code and anything named like a password or secret) are
redacted in all output unless reveal_codes=true is passed.
"""
import atexit
import contextlib
import datetime as dt
import hashlib
import json
import os
import secrets
import sys
import threading
import time
import traceback
import uuid

from . import __version__
from .client import VAKA_EPOCH, Vaka, VakaError, load_config, password_hash, vaka_time

SECRET_KEYS = {'pin', 'password', 'groupcode'}
# every table of the web app's database API (Vaka 5.12)
TABLES = ['accessgroup', 'calendar', 'clustercontroller', 'domain', 'door', 'entryphone', 'event',
          'extendedtext', 'faultreport', 'genericfile', 'informationterminal', 'location',
          'messagetemplate', 'module', 'organisationgroup', 'person', 'person_state', 'playlist',
          'playlistitem', 'reservation', 'reservation_group', 'reservationnode', 'reservationobject',
          'rights', 'system', 'timeschedule', 'zone']
READ_ONLY_TABLES = {'event', 'person_state'}       # the log and live state: not edited as records
WRITABLE = sorted(set(TABLES) - READ_ONLY_TABLES)
# GET paths under web_client/ known to only read. Other action paths can change things even
# on GET (`command` triggers the box, `backup` creates a backup), so they take the two-step.
RAW_READ_PREFIXES = ('database/', 'check_logged_in', 'event_filter_names/', 'person_filter_names/',
                     'person_filter_names_with_profile/')
MAX_RESERVATION_OBJECTS_PER_DOMAIN = 8
DOORS_PER_DOMAIN = 50
DOOR_ACTIONS = {'unlock_briefly': 1, 'unlock': 2, 'lock': 3}       # method numbers of door_control
DOOR_ANSWERS = {0: 'none', 1: 'accepted', 2: 'refused', 3: 'executed', 4: 'denied', 5: 'denied: security level',
                6: 'denied: time schedule', 7: 'denied: not authorised', 8: 'denied: alarm is armed',
                9: 'client error', 10: 'server error'}
ANSWER_WAIT = 10.0         # seconds to wait for the controller's answer to a door command
BACKUP_WAIT = 300.0        # seconds to wait for a backup to finish
RESERVATION_STATUS = {0: 'unused', 1: 'used', 2: 'blocked', 3: 'cancelled', 4: 'hidden'}
FILE_PDF = 10
FILE_TYPES = {0: 'unknown', 1: 'tenant list', 2: 'web link', 4: 'clock', 10: 'pdf', 11: 'webserver certificate',
              12: 'webserver private key', 13: 'mqtt root certificate', 14: 'lock configuration import'}
FILE_SLOTS = [f'file_id_s{screen}_f{frame}' for screen in (1, 2, 3, 4) for frame in (1, 2)]
STORE_WAIT = 15.0          # seconds to wait for the box to serve an uploaded file back
SERVER_INFO = {'name': 'axema-vaka', 'version': __version__}
PREVIEW = ('PREVIEW ONLY, nothing written. Show this to the user. To apply it, call again with the '
           'same arguments plus confirm_token, and only after they approved this exact change.')

INSTRUCTIONS = (
    "Axema Vaka door and access control system. Reads are free. Every write changes a system that "
    "controls physical doors: call the write tool first WITHOUT confirm_token to get the preview, show "
    "it to the user, and call again with the confirm_token only after they approved that specific "
    "change in the conversation. Do not store PINs or door codes anywhere; pass reveal_codes only "
    "when the user asks to see a code.")

TOKEN_TTL = 1800           # seconds a preview can still be confirmed
_pending = {}              # confirm_token -> (fingerprint of the previewed request and state, issued at)
_config = None


# ---------------------------------------------------------------- helpers
def cfg():
    global _config
    if _config is None:
        _config = load_config()
    return _config


_shared = None                 # the logged-in client kept between tool calls
_shared_lock = threading.RLock()
_idle_timer = None
_last_used = 0.0


@contextlib.contextmanager
def session():
    """A logged-in client. The login is kept and reused by the tool calls that follow, and
    ended once it has been idle for VAKA_SESSION_IDLE seconds, so the controller's event log
    gets one login per burst of work, not one per call. With VAKA_SESSION_IDLE=0 every use
    logs in and out."""
    global _shared, _last_used
    idle = cfg().session_idle
    if idle <= 0:
        with Vaka(config=cfg()) as v:
            yield v
        return
    with _shared_lock:
        if _shared is None:
            v = Vaka(config=cfg())
            v.auto_relogin = True
            v.login()
            _shared = v
        elif time.monotonic() - _last_used > 20:
            # after a pause the box may have closed the connection or ended the session: find out
            # with a read, which reconnects and logs in again by itself, before any write goes out
            _shared.get('check_logged_in')
        try:
            yield _shared
        finally:
            _last_used = time.monotonic()
            _arm_idle_timer(idle)


def _arm_idle_timer(idle):
    global _idle_timer
    if _idle_timer is not None:
        _idle_timer.cancel()
    _idle_timer = threading.Timer(idle, _logout_if_idle, args=(idle,))
    _idle_timer.daemon = True
    _idle_timer.start()


def _logout_if_idle(idle):
    with _shared_lock:
        if time.monotonic() - _last_used >= idle * 0.9:
            close_session()


def close_session():
    """Log out the kept session, if there is one."""
    global _shared, _idle_timer
    with _shared_lock:
        if _idle_timer is not None:
            _idle_timer.cancel()
            _idle_timer = None
        if _shared is not None:
            try:
                _shared.logout()
            finally:
                _shared = None


atexit.register(close_session)


def unwrap(table, res):
    if isinstance(res, list):
        return res
    if not isinstance(res, dict):
        return []
    rows = res.get(table + 's')
    if isinstance(rows, list):
        return rows
    lists = [val for val in res.values() if isinstance(val, list)]
    if len(lists) == 1:
        return lists[0]
    return [res] if 'id' in res else []


def fetch_all(v, table, page=500, **params):
    """All rows of a table. An unpaged GET returns the whole table on the systems seen so far;
    if the box says there is more, page by row offset (start inclusive, stop exclusive)."""
    res = v.get('database/' + table, **params)
    rows = unwrap(table, res)
    if not (isinstance(res, dict) and res.get('more_after')):
        return rows
    rows, start = [], 0
    while True:
        res = v.get('database/' + table, start=start, stop=start + page, **params)
        batch = unwrap(table, res)
        rows += batch
        if not batch or not res.get('more_after'):
            return rows
        start += len(batch)


def get_one(v, table, rid):
    rows = unwrap(table, v.get('database/' + table, id=rid))
    if not rows or rows[0].get('id') != rid:
        raise VakaError(f'{table} id {rid} not found')
    return rows[0]


def redact(obj, reveal=False, compact=True):
    if isinstance(obj, dict):
        out = {}
        for k, val in obj.items():
            if is_secret(k) and not reveal:
                out[k] = '<set>' if val not in (None, '', 0, -1) else '<empty>'
            elif compact and isinstance(val, list) and len(val) > 16:
                out[k] = f'<bitmap/list len {len(val)}, {sum(1 for x in val if x)} non-zero>'
            elif k in ('image', 'review_image') and val:
                out[k] = '<image>'
            else:
                out[k] = redact(val, reveal, compact)
        return out
    if isinstance(obj, list):
        return [redact(x, reveal, compact) for x in obj]
    return obj


def local(vsec):
    if vsec in (None, -1, 0):
        return vsec
    return dt.datetime.fromtimestamp(vaka_time(vsec), cfg().tz).strftime('%Y-%m-%d %H:%M')


def to_unix(iso_local):
    d = dt.datetime.fromisoformat(iso_local)
    if d.tzinfo is None and cfg().tz is not None:
        d = d.replace(tzinfo=cfg().tz)
    return int(d.timestamp())


def bitmap_members(bm):
    return [i * 8 + b for i, byte in enumerate(bm or []) for b in range(8) if byte & (1 << b)]


def set_bit(bm, idx, on):
    bm = list(bm)
    byte, bit = divmod(idx, 8)
    if byte >= len(bm):
        raise VakaError(f'index {idx} is outside the bitmap ({len(bm) * 8} bits)')
    if on:
        bm[byte] |= (1 << bit)
    else:
        bm[byte] &= ~(1 << bit)
    return bm


def is_secret(key):
    k = str(key).lower()
    return (k in SECRET_KEYS or 'password' in k or 'secret' in k or 'privkey' in k or 'private_key' in k
            or k.endswith('_pin') or k.startswith('pin_'))


def fingerprint(*parts):
    blob = json.dumps(parts, sort_keys=True, ensure_ascii=False, default=str).encode('utf-8')
    return hashlib.sha256(blob).hexdigest()


def issue_token(expected):
    now = time.monotonic()
    for token in [t for t, (_, at) in _pending.items() if now - at > TOKEN_TTL]:
        del _pending[token]
    while len(_pending) >= 200:
        del _pending[next(iter(_pending))]
    token = secrets.token_hex(8)
    _pending[token] = (expected, now)
    return token


def redeem_token(given, expected):
    """A token is good for one write and is gone after any attempt to use it."""
    entry = _pending.pop(str(given), None)
    if entry is None or time.monotonic() - entry[1] > TOKEN_TTL or entry[0] != expected:
        raise VakaError('confirm_token is not valid for this: it was used already, it is older than 30 minutes, the '
                        'server was restarted, or the request or the record differs from what the preview showed. '
                        'Nothing written. Run the preview again.')


def _private_file(path, flags):
    fd = os.open(path, flags | os.O_WRONLY | os.O_CREAT, 0o600)
    os.fchmod(fd, 0o600)          # also when the file was there already with wider permissions
    return os.fdopen(fd, 'w', encoding='utf-8')


def audit(entry):
    os.makedirs(cfg().audit_dir, mode=0o700, exist_ok=True)
    entry['at'] = dt.datetime.now(cfg().tz).astimezone().isoformat(timespec='seconds')
    with _private_file(os.path.join(cfg().audit_dir, 'audit.jsonl'), os.O_APPEND) as f:
        f.write(json.dumps(entry, ensure_ascii=False) + '\n')


def snapshot(table, rid, record):
    """The full record as it was before a write, codes included: this is the restore copy."""
    os.makedirs(cfg().audit_dir, mode=0o700, exist_ok=True)
    stamp = dt.datetime.now(cfg().tz).strftime('%Y%m%d-%H%M%S')
    path = os.path.join(cfg().audit_dir, f'{stamp}-{table}-{rid}.json')
    with _private_file(path, os.O_TRUNC) as f:
        json.dump(record, f, ensure_ascii=False, indent=1)
    return path


def diff(cur, fields, reveal):
    out = {}
    for k, new in fields.items():
        old = cur.get(k, '<absent>')
        if old == new:
            continue
        if is_secret(k) and not reveal:
            out[k] = {'from': '<set>' if old not in (None, '', 0, -1) else '<empty>', 'to': '<new value>'}
        elif isinstance(old, list) and len(old) > 16:
            out[k] = {'members_from': bitmap_members(old), 'members_to': bitmap_members(new)}
        else:
            out[k] = {'from': old, 'to': new}
    return out


def guarded_update(table, rid, fields, token, reveal, note=''):
    if table not in WRITABLE:
        raise VakaError(f'table {table} is not writable through this server')
    with session() as v:
        cur = get_one(v, table, rid)
        unknown = [k for k in fields if k not in cur]
        if unknown:
            raise VakaError(f'unknown field(s) for {table}: {unknown}. Known: {sorted(cur)}')
        changes = diff(cur, fields, reveal)
        head = {'table': table, 'id': rid, 'name': cur.get('name'), 'changes': changes}
        if note:
            head['note'] = note
        if not changes:
            return dict(head, result='no change needed')
        expected = fingerprint('update', table, rid, fields, {k: cur.get(k) for k in fields})
        if not token:
            return dict(head, result=PREVIEW, confirm_token=issue_token(expected))
        redeem_token(token, expected)
        snap = snapshot(table, rid, cur)
        v.put('database/' + table, dict(fields, id=rid))
        after = get_one(v, table, rid)
        mismatch = {k: 'not applied' for k in fields if after.get(k) != fields[k]}
        audit({'op': 'update', 'table': table, 'id': rid, 'fields': sorted(fields),
               'changes': diff(cur, fields, False), 'backup': snap, 'mismatch': mismatch})
        return dict(head, result='WRITTEN' if not mismatch else 'WRITTEN BUT READBACK DIFFERS',
                    readback_mismatch=mismatch, backup=snap)


def file_references(items, file_ids):
    """[(playlist item id, slot, file id)] for every playlist slot showing one of the files."""
    return [(it['id'], slot, it[slot]) for it in items for slot in FILE_SLOTS if it.get(slot) in file_ids]


def save_file_copy(v, record):
    """The stored bytes of a file, written next to the record snapshots. Returns the path, or
    None for a file that has no stored content (web link, clock, tenant list)."""
    if not record.get('source') or record.get('type') != FILE_PDF:
        return None
    data = v.fetch_file(record['source'])
    os.makedirs(cfg().audit_dir, mode=0o700, exist_ok=True)
    stamp = dt.datetime.now(cfg().tz).strftime('%Y%m%d-%H%M%S')
    path = os.path.join(cfg().audit_dir, f'{stamp}-genericfile-{record["id"]}.pdf')
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'wb') as f:
        f.write(data)
    return path


def stored_digest(v, file_id, expected):
    """sha256 of what the box serves for a file, or None. The box writes an uploaded file a
    moment after the PUT returns (seen on a B60: 404 at once, there a second later), so ask
    until it matches or STORE_WAIT has passed."""
    deadline = time.monotonic() + STORE_WAIT
    while True:
        try:
            got = hashlib.sha256(v.fetch_file(get_one(v, 'genericfile', file_id).get('source') or '-')).hexdigest()
        except VakaError:
            got = None
        if got == expected or time.monotonic() >= deadline:
            return got
        time.sleep(0.5)


def repoint(v, refs, new_id):
    by_item = {}
    for item_id, slot, _ in refs:
        by_item.setdefault(item_id, {})[slot] = new_id
    for item_id, fields in by_item.items():
        v.put('database/playlistitem', dict(fields, id=item_id))


# ---------------------------------------------------------------- read tools
def t_whoami(a):
    with session() as v:
        return {'profile': cfg().profile or None, 'controller': cfg().host,
                'operator_session': redact(v.session), 'check_logged_in': v.get('check_logged_in')}


def t_find_person(a):
    q = a['query'].lower()
    with session() as v:
        orgs = {g['id']: g['name'] for g in fetch_all(v, 'organisationgroup')}
        rows = fetch_all(v, 'person')
    hits = [p for p in rows if q in str(p.get('name', '')).lower() or q in str(p.get('email', '')).lower()
            or q == str(p.get('id'))]
    return {'matches': len(hits),
            'persons': [{'id': p['id'], 'name': p.get('name'), 'email': p.get('email') or None,
                         'group': orgs.get(p.get('organisationgroup_id')), 'is_main_item': p.get('is_main_item'),
                         'main_item_record': p.get('main_item_record')} for p in hits[:50]]}


def known_table(table):
    """The table name becomes part of the request path, so it has to be one of the real ones."""
    if table not in TABLES:
        raise VakaError(f'unknown table {table!r}. Tables: {", ".join(TABLES)}')
    return table


def t_get(a):
    table, rid = known_table(a['table']), int(a['id'])
    reveal = bool(a.get('reveal_codes'))
    with session() as v:
        rec = get_one(v, table, rid)
        extra = {}
        if table == 'person':
            subs = unwrap('person', v.get('database/person', filterexact_main_item_record=rid, filterexact_is_main_item=0))
            keys = ('id', 'name', 'token_kind', 'token_id', 'pin', 'state_disabled', 'start_time', 'stop_time')
            extra['identities'] = [redact({k: s.get(k) for k in keys}, reveal) for s in subs]
            ags = {g['id']: g['name'] for g in fetch_all(v, 'accessgroup')}
            extra['accessgroups'] = [ags.get(rec.get(f'accessgroup_id_{i}')) for i in range(1, 6)
                                     if rec.get(f'accessgroup_id_{i}', -1) != -1]
        if table == 'accessgroup':
            doors = {d['id']: d['name'] for d in fetch_all(v, 'door')}
            for tg in ('door_bitmap_timegroup_0', 'door_bitmap_timegroup_1', 'door_bitmap_timegroup_othertime'):
                extra[tg + '_doors'] = [doors.get(i, i) for i in bitmap_members(rec.get(tg))]
    out = redact(rec, reveal)
    for k in ('start_time', 'stop_time', 'booking_time'):
        if isinstance(rec.get(k), int) and rec[k] > 0:
            out[k + '_local'] = local(rec[k])
    out.update(extra)
    return out


def t_list(a):
    table = known_table(a['table'])
    limit = int(a.get('limit', 200))
    with session() as v:
        rows = fetch_all(v, table, **(a.get('filters') or {}))
    return {'total': len(rows), 'returned': min(len(rows), limit),
            'rows': [redact(r, bool(a.get('reveal_codes'))) for r in rows[:limit]]}


def t_doors(a):
    with session() as v:
        doors = fetch_all(v, 'door')
        ts = {t['id']: t.get('name') for t in fetch_all(v, 'timeschedule')}
    return [{'id': d['id'], 'name': d.get('name'),
             'timeschedule': ts.get(d.get('timeschedule_id'), d.get('timeschedule_id'))} for d in doors]


def t_accessgroups(a):
    reveal = bool(a.get('reveal_codes'))
    with session() as v:
        doors = {d['id']: d['name'] for d in fetch_all(v, 'door')}
        ts = {t['id']: t.get('name') for t in fetch_all(v, 'timeschedule')}
        out = []
        for g in fetch_all(v, 'accessgroup'):
            r = get_one(v, 'accessgroup', g['id'])       # the list rows carry no code and no doors
            out.append({'id': r['id'], 'name': r.get('name'),
                        'door_code': r.get('groupcode') if reveal else ('<set>' if r.get('groupcode') else '<empty>'),
                        'timeschedule': ts.get(r.get('timeschedule_id'), r.get('timeschedule_id')),
                        'doors_tg0': [doors.get(i, i) for i in bitmap_members(r.get('door_bitmap_timegroup_0'))]})
    return out


def t_events(a):
    stop = int(time.time()) + 60
    start = stop - int(float(a.get('hours', 24)) * 3600) - 60
    if a.get('from'):
        start = to_unix(a['from'])
    if a.get('to'):
        stop = to_unix(a['to'])
    with session() as v:
        csv = v.export_events(start, stop, a.get('lang'))
    lines = csv.decode('utf-8-sig').splitlines()
    body = [ln for ln in lines[1:] if ln.strip()]
    if body and body[0].split(';')[0] < body[-1].split(';')[0]:
        body.reverse()                # the export comes oldest first; show newest first
    if a.get('contains'):
        needles = [s.lower() for s in a['contains'].split('|')]
        body = [ln for ln in body if any(n in ln.lower() for n in needles)]
    rows = body[:max(0, int(a.get('limit', 300)))]
    stamp = lambda unix: dt.datetime.fromtimestamp(unix, cfg().tz).strftime('%Y-%m-%d %H:%M')  # noqa: E731
    return {'columns': lines[0] if lines else '', 'window': {'from': stamp(start), 'to': stamp(stop)},
            'count': len(body), 'showing': f'the {len(rows)} newest of {len(body)}, newest first', 'rows': rows}


def t_bookings(a):
    now_v = int(time.time()) - VAKA_EPOCH
    with session() as v:
        rows = sorted(fetch_all(v, 'reservation'), key=lambda r: r.get('start_time', 0))
        if not a.get('include_past'):
            rows = [r for r in rows if r.get('stop_time', 0) >= now_v]
        rows = [get_one(v, 'reservation', r['id']) for r in rows]      # the list rows do not say which object
        objects = {o['id']: o.get('name') for o in fetch_all(v, 'reservationobject')}
        names = {}
        for pid in {r.get('person') for r in rows}:
            try:
                names[pid] = get_one(v, 'person', pid).get('name')
            except VakaError:
                names[pid] = None
    return [{'id': r['id'], 'start': local(r.get('start_time')), 'stop': local(r.get('stop_time')),
             'object_id': r.get('reservation_object'), 'object': objects.get(r.get('reservation_object')),
             'person_id': r.get('person'), 'person': names.get(r.get('person')),
             'status': r.get('reservation_status'),
             'status_name': RESERVATION_STATUS.get(r.get('reservation_status'))} for r in rows]


def t_files(a):
    with session() as v:
        files = fetch_all(v, 'genericfile')
        refs = file_references(fetch_all(v, 'playlistitem'), {f['id'] for f in files})
    shown = {}
    for item_id, slot, file_id in refs:
        shown.setdefault(file_id, []).append({'playlistitem': item_id, 'slot': slot})
    return [dict(f, type_name=FILE_TYPES.get(f.get('type'), f'type {f.get("type")}'),
                 shown_in=shown.get(f['id'], [])) for f in files]


def t_download_file(a):
    """Saves into the download directory only, under a plain file name, and never over an
    existing file: a read tool must not be a way to write anywhere else on this machine."""
    rid = int(a['id'])
    with session() as v:
        rec = get_one(v, 'genericfile', rid)
        if rec.get('type') != FILE_PDF or not rec.get('source'):
            raise VakaError(f'file {rid} is a {FILE_TYPES.get(rec.get("type"), rec.get("type"))}: this tool only saves PDFs')
        data = v.fetch_file(rec['source'])
    path = save_download(a.get('name') or rec.get('displayname') or f'file-{rid}.pdf', data, '.pdf')
    return {'id': rid, 'display_name': rec.get('displayname'), 'saved_to': path, 'bytes': len(data),
            'sha256': hashlib.sha256(data).hexdigest()}


def door_states(v, door_ids, wait=5.0):
    """{door id: state} as the controller reports it on its websocket, for the doors that
    answered within `wait` seconds."""
    states = {}
    with v.socket() as ws:
        for did in door_ids:
            ws.send({'subscribe': 'door_state', 'door_id': did})
        deadline = time.monotonic() + wait
        while len(states) < len(door_ids) and time.monotonic() < deadline:
            message = ws.recv(deadline - time.monotonic())
            if message is None:
                break
            state = message.get('door_state')
            if isinstance(state, dict) and state.get('door_id') in door_ids:
                states[state['door_id']] = {k: val for k, val in state.items() if k != 'door_id'}
    return states


def t_door_status(a):
    with session() as v:
        doors = fetch_all(v, 'door')
        if a.get('door_id') is not None:
            doors = [d for d in doors if d['id'] == int(a['door_id'])]
            if not doors:
                raise VakaError(f'door id {a["door_id"]} not found')
        states = door_states(v, [d['id'] for d in doors])
    return [dict({'id': d['id'], 'name': d.get('name')}, **states.get(d['id'], {'state': 'no answer from the controller'}))
            for d in doors]


def alarm_row(event):
    return {'sequence_number': event.get('sequence_number'), 'time': local(event.get('ts')),
            'evt_type': event.get('evt_type'), 'name': event.get('name'), 'source': event.get('source'),
            'origin': event.get('origin'), 'acknowledged': bool(event.get('alarm_acknowledged'))}


def t_alarms(a):
    now_v = int(time.time()) - VAKA_EPOCH
    since = now_v - int(float(a.get('weeks', 3)) * 7 * 86400)
    with session() as v:
        res = v.get('database/event', filterexact_evt_defined_alarm=1, filterexact_alarm_acknowledged=0,
                    any_in_ts_range=f'{since},{now_v}', limit=int(a.get('limit', 100)))
    rows = unwrap('event', res)
    return {'unacknowledged': len(rows), 'alarms': [alarm_row(e) for e in rows],
            'note': 'the event text for a sequence number is in vaka_events, column Event Id'}


# ---------------------------------------------------------------- write tools
def t_update(a):
    return guarded_update(a['table'], int(a['id']), a['fields'], a.get('confirm_token'), bool(a.get('reveal_codes')))


def t_set_door_code(a):
    code = str(a['code'])
    if not code.isdigit():
        raise VakaError('door code must be digits only')
    if code.startswith('0'):
        raise VakaError('Vaka stores the code as an integer; a leading zero would be lost. Choose a code not starting with 0.')
    return guarded_update('accessgroup', int(a['accessgroup_id']), {'groupcode': int(code)},
                          a.get('confirm_token'), bool(a.get('reveal_codes')), note='door code = access group groupcode')


def t_set_person_pin(a):
    pin = str(a['pin'])
    if not pin.isdigit():
        raise VakaError('PIN must be digits only')
    return guarded_update('person', int(a['person_id']), {'pin': pin}, a.get('confirm_token'), bool(a.get('reveal_codes')))


def t_set_operator_password(a):
    fields = {'password': password_hash(a['password']), 'force_pwd_change': 0 if a.get('no_forced_change') else 1}
    return guarded_update('person', int(a['person_id']), fields, a.get('confirm_token'), False,
                          note='stored as md5(password); force_pwd_change=1 makes the user pick a new one at next login')


def t_door_in_accessgroup(a):
    gid, did, on = int(a['accessgroup_id']), int(a['door_id']), bool(a['member'])
    tgs = a.get('timegroups') or ['door_bitmap_timegroup_0']
    with session() as v:
        cur = get_one(v, 'accessgroup', gid)
    missing = [tg for tg in tgs if not isinstance(cur.get(tg), list)]
    if missing:
        raise VakaError(f'accessgroup has no door bitmap named {missing}')
    fields = {tg: set_bit(cur[tg], did, on) for tg in tgs}
    return guarded_update('accessgroup', gid, fields, a.get('confirm_token'), False)


def t_create(a):
    table, fields = a['table'], dict(a['fields'])
    if table not in WRITABLE:
        raise VakaError(f'table {table} is not writable through this server')
    if table == 'person' and 'password_plain' in fields:
        fields['password'] = password_hash(fields.pop('password_plain'))
        fields.setdefault('force_pwd_change', 1)
    params = {}
    if table == 'reservation':
        domain = a.get('domain_id')
        if domain is None:
            domain = int(fields.get('reservation_object', 0)) // MAX_RESERVATION_OBJECTS_PER_DOMAIN
        params['domain_id'] = int(domain)       # domainId in the app's code, which sends query keys in snake_case
    expected = fingerprint('create', table, fields, params)
    if not a.get('confirm_token'):
        return {'table': table, 'would_create': redact(fields, bool(a.get('reveal_codes'))), 'query': params,
                'result': PREVIEW, 'confirm_token': issue_token(expected)}
    redeem_token(a['confirm_token'], expected)
    with session() as v:
        res = v.post('database/' + table, fields, **params)
        new_id = res.get('id') if isinstance(res, dict) else None
        after = get_one(v, table, new_id) if new_id is not None else None
    audit({'op': 'create', 'table': table, 'id': new_id, 'fields': sorted(fields)})
    return {'table': table, 'id': new_id, 'result': 'CREATED', 'readback': redact(after) if after else redact(res)}


def t_delete(a):
    table, rid = a['table'], int(a['id'])
    if table not in WRITABLE:
        raise VakaError(f'table {table} is not writable through this server')
    if table == 'genericfile':
        raise VakaError('use vaka_delete_file: it also takes the file out of the playlists that show it')
    with session() as v:
        cur = get_one(v, table, rid)
        expected = fingerprint('delete', table, rid, cur)
        if not a.get('confirm_token'):
            return {'table': table, 'id': rid, 'would_delete': redact(cur), 'result': PREVIEW, 'confirm_token': issue_token(expected)}
        redeem_token(a['confirm_token'], expected)
        snap = snapshot(table, rid, cur)
        v.delete('database/' + table, id=rid)        # the app sends id as a query parameter
        try:
            get_one(v, table, rid)
            gone = False
        except VakaError:
            gone = True
    audit({'op': 'delete', 'table': table, 'id': rid, 'backup': snap, 'gone': gone})
    return {'table': table, 'id': rid, 'result': 'DELETED' if gone else 'DELETE SENT BUT RECORD STILL THERE', 'backup': snap}


def t_upload_pdf(a):
    path = os.path.expanduser(a['path'])
    try:
        with open(path, 'rb') as fh:
            data = fh.read()
    except OSError as exc:
        raise VakaError(f'cannot read {path}: {exc}') from exc
    if not data.startswith(b'%PDF-'):
        raise VakaError(f'{path} is not a PDF (no %PDF- header)')
    name = a.get('display_name') or os.path.basename(path)
    digest = hashlib.sha256(data).hexdigest()
    with session() as v:
        old = [f for f in fetch_all(v, 'genericfile') if f.get('type') == FILE_PDF and f.get('displayname') == name]
        old_ids = sorted(f['id'] for f in old)
        refs = file_references(fetch_all(v, 'playlistitem'), set(old_ids))
        plan = {'file': path, 'bytes': len(data), 'sha256': digest, 'display_name': name,
                'replaces_file_ids': old_ids,
                'playlist_slots_moved_to_new_file': [{'playlistitem': i, 'slot': s} for i, s, _ in refs]}
        expected = fingerprint('upload_pdf', name, digest, old_ids, refs)
        if not a.get('confirm_token'):
            return dict(plan, result=PREVIEW, confirm_token=issue_token(expected))
        redeem_token(a['confirm_token'], expected)
        # new file first, old one removed only once the new one is stored and shown where the old was
        created = v.post('database/genericfile', {'displayname': name, 'type': FILE_PDF, 'is_main_item': 1, 'web_access': 1})
        new_id = created.get('id') if isinstance(created, dict) else None
        if new_id is None:
            raise VakaError(f'the box did not return an id for the new file record: {created!r}')
        try:
            v.upload_pdf(new_id, data)
        except VakaError as exc:
            v.delete('database/genericfile', id=new_id)
            audit({'op': 'upload_pdf_failed', 'id': new_id, 'display_name': name, 'why': str(exc)})
            raise VakaError(f'upload failed, the empty record {new_id} was removed again, nothing else changed: {exc}') from exc
        # the box reuses ids: a slot still pointing at a long-deleted file with this id shows the new one
        stale = [{'playlistitem': i, 'slot': s} for i, s, _ in file_references(fetch_all(v, 'playlistitem'), {new_id})]
        stored = stored_digest(v, new_id, digest)
        if stored != digest:
            v.delete('database/genericfile', id=new_id)
            what = 'stored something else than what was sent' if stored else 'never served the uploaded file back'
            audit({'op': 'upload_pdf_failed', 'id': new_id, 'display_name': name, 'why': what})
            raise VakaError(f'the box {what}; the new record {new_id} was removed again and the old file left in place')
        repoint(v, refs, new_id)
        removed, copies = [], []
        for f in old:
            full = get_one(v, 'genericfile', f['id'])
            snapshot('genericfile', f['id'], full)
            copies.append(save_file_copy(v, full))        # raises before the delete if the copy fails
            v.delete('database/genericfile', id=f['id'])
            removed.append(f['id'])
        after = get_one(v, 'genericfile', new_id)
    audit({'op': 'upload_pdf', 'id': new_id, 'display_name': name, 'sha256': digest, 'bytes': len(data),
           'replaced': removed, 'copies': copies, 'repointed': [list(r) for r in refs]})
    out = dict(plan, result='UPLOADED', id=new_id, readback=after, stored_sha256=stored,
               removed_file_ids=removed, copies_of_removed_files=copies)
    if stale:
        out['warning'] = ('these playlist slots already pointed at the id the box gave the new file (left over from '
                          'a deleted file) and now show it: ' + json.dumps(stale))
    return out


def t_delete_file(a):
    rid = int(a['id'])
    with session() as v:
        cur = get_one(v, 'genericfile', rid)
        refs = file_references(fetch_all(v, 'playlistitem'), {rid})
        plan = {'id': rid, 'would_delete': cur, 'type_name': FILE_TYPES.get(cur.get('type')),
                'playlist_slots_emptied': [{'playlistitem': i, 'slot': s} for i, s, _ in refs]}
        expected = fingerprint('delete_file', rid, cur, refs)
        if not a.get('confirm_token'):
            return dict(plan, result=PREVIEW, confirm_token=issue_token(expected))
        redeem_token(a['confirm_token'], expected)
        snap = snapshot('genericfile', rid, cur)
        copy = save_file_copy(v, cur)                     # raises before anything is removed if the copy fails
        repoint(v, refs, -1)
        v.delete('database/genericfile', id=rid)
        try:
            get_one(v, 'genericfile', rid)
            gone = False
        except VakaError:
            gone = True
    audit({'op': 'delete_file', 'id': rid, 'backup': snap, 'copy': copy, 'emptied': [list(r) for r in refs], 'gone': gone})
    return dict(plan, result='DELETED' if gone else 'DELETE SENT BUT RECORD STILL THERE', backup=snap, copy_of_file=copy)


def save_download(name, data, suffix=''):
    """Write into the download directory under a plain file name, mode 600, never over an
    existing file. Returns the path."""
    name = os.path.basename(str(name))
    if name in ('', '.', '..') or name.startswith('.'):
        raise VakaError(f'{name!r} is not a usable file name')
    if suffix and not name.lower().endswith(suffix):
        name += suffix
    folder = cfg().download_dir
    os.makedirs(folder, mode=0o700, exist_ok=True)
    path = os.path.join(folder, name)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    except FileExistsError:
        raise VakaError(f'{path} exists already; give another name') from None
    with os.fdopen(fd, 'wb') as fh:
        fh.write(data)
    return path


def t_door_control(a):
    did, action = int(a['door_id']), a['action']
    if action not in DOOR_ACTIONS:
        raise VakaError(f'action must be one of {", ".join(DOOR_ACTIONS)}')
    with session() as v:
        door = get_one(v, 'door', did)
        if not door.get('allow_pc_remote_control'):
            raise VakaError(f'remote control is switched off for door {did} ({door.get("name")}) in Vaka '
                            '(allow_pc_remote_control = 0); the web app does not offer it there either. '
                            'It is a setting of the door record.')
        plan = {'door_id': did, 'door': door.get('name'), 'action': action,
                'meaning': {'unlock_briefly': f'unlock for the door\'s open time ({door.get("open_time")} s), then lock again',
                            'unlock': 'unlock and STAY unlocked until someone locks it again',
                            'lock': 'lock again after an unlock'}[action]}
        expected = fingerprint('door_control', did, action)
        if not a.get('confirm_token'):
            try:
                plan['state_now'] = door_states(v, [did], wait=3.0).get(did)
            except VakaError as exc:
                plan['state_now'] = f'unknown ({exc})'
            return dict(plan, result=PREVIEW, confirm_token=issue_token(expected))
        redeem_token(a['confirm_token'], expected)
        guid = str(uuid.uuid4())
        codes, state, ws = [], None, None
        try:
            ws = v.socket()
            ws.send({'subscribe': 'door_control_response_events'})
            ws.send({'subscribe': 'door_state', 'door_id': did})
        except VakaError:
            ws = None                  # the command still goes out; its answer just cannot be read
        try:
            v.put('door_control', {}, domain=did // DOORS_PER_DOMAIN, door=did % DOORS_PER_DOMAIN,
                  method=DOOR_ACTIONS[action], guid=guid)
            deadline = time.monotonic() + ANSWER_WAIT
            while ws is not None and time.monotonic() < deadline:
                message = ws.recv(deadline - time.monotonic())
                if message is None:
                    break
                if isinstance(message.get('door_state'), dict) and message['door_state'].get('door_id') == did:
                    state = {k: val for k, val in message['door_state'].items() if k != 'door_id'}
                if message.get('guid') == guid and 'statuscode' in message:
                    codes.append(int(message['statuscode']))
                    if codes[-1] not in (0, 1):                 # anything after "accepted" is the outcome
                        extra = ws.recv(1.5)                    # the door's new state usually follows at once
                        if extra and isinstance(extra.get('door_state'), dict) and extra['door_state'].get('door_id') == did:
                            state = {k: val for k, val in extra['door_state'].items() if k != 'door_id'}
                        break
        finally:
            if ws is not None:
                ws.close()
    answers = [DOOR_ANSWERS.get(c, f'code {c}') for c in codes]
    if codes and codes[-1] == 3:
        result = 'EXECUTED'
    elif codes and codes[-1] not in (0, 1):
        result = 'NOT DONE, the controller answered: ' + answers[-1]
    else:
        result = (f'SENT, but the controller gave no final answer within {ANSWER_WAIT:.0f} s. '
                  'Look at vaka_door_status and vaka_events before sending it again.')
    audit({'op': 'door_control', 'door': did, 'action': action, 'guid': guid, 'answers': codes})
    return dict(plan, result=result, controller_answers=answers, state_after=state)


def t_ack_alarm(a):
    seq = int(a['sequence_number'])

    def find(v):
        rows = unwrap('event', v.get('database/event', filterexact_sequence_number=seq, limit=1))
        if not rows or rows[0].get('sequence_number') != seq:
            raise VakaError(f'no event with sequence number {seq}')
        return rows[0]
    with session() as v:
        event = find(v)
        plan = {'alarm': alarm_row(event)}
        if event.get('alarm_acknowledged'):
            return dict(plan, result='no change needed, it is acknowledged already')
        expected = fingerprint('ack_alarm', seq)
        if not a.get('confirm_token'):
            return dict(plan, result=PREVIEW, confirm_token=issue_token(expected))
        redeem_token(a['confirm_token'], expected)
        v.get('event_ack', event_id=seq)
        done = bool(find(v).get('alarm_acknowledged'))
    audit({'op': 'ack_alarm', 'sequence_number': seq, 'acknowledged': done})
    return dict(plan, result='ACKNOWLEDGED' if done else 'SENT BUT THE EVENT STILL SHOWS AS NOT ACKNOWLEDGED')


def t_set_clock(a):
    def difference(v):
        return v.get('check_logged_in')['vaka_time'] - (int(time.time()) - VAKA_EPOCH)
    with session() as v:
        before = difference(v)
        ntp = get_one(v, 'system', 0).get('ntp_activated')
        plan = {'controller_clock_minus_this_machine_seconds': before, 'ntp_activated_in_vaka': ntp,
                'would': "set the controller's clock to this machine's clock"}
        expected = fingerprint('set_clock')
        if not a.get('confirm_token'):
            return dict(plan, result=PREVIEW, confirm_token=issue_token(expected))
        redeem_token(a['confirm_token'], expected)
        v.put('set_time', {}, vaka_time=int(time.time()) - VAKA_EPOCH)
        after = difference(v)
    audit({'op': 'set_clock', 'difference_before': before, 'difference_after': after})
    return dict(plan, result='SET', difference_after_seconds=after)


def t_backup(a):
    notes = str(a.get('notes') or '')
    with session() as v:
        system = get_one(v, 'system', 0)
        plan = {'system': system.get('name'), 'notes': notes,
                'would': f'make the controller write a backup and save the file into {cfg().download_dir}'}
        expected = fingerprint('backup', notes)
        if not a.get('confirm_token'):
            return dict(plan, result=PREVIEW, confirm_token=issue_token(expected))
        redeem_token(a['confirm_token'], expected)
        percent, filename = None, None
        with v.socket() as ws:               # without it there is no way to learn the file's name: fail before starting
            ws.send({'subscribe': 'backup_events'})
            v.get('backup', notes=notes, flags=0)
            deadline = time.monotonic() + BACKUP_WAIT
            while time.monotonic() < deadline:
                message = ws.recv(deadline - time.monotonic())
                if message is None:
                    break
                if message.get('status_msg') == 'progress':
                    percent = message.get('percent')
                elif message.get('status_msg') == 'start_file_download':
                    filename = str(message.get('filename') or '')
                    break
        if not filename:
            audit({'op': 'backup', 'finished': False, 'last_progress': percent})
            raise VakaError(f'the backup was started, but the controller did not report it finished within '
                            f'{BACKUP_WAIT:.0f} s (last progress: {percent}). It may still complete on the controller; '
                            'nothing was downloaded.')
        # the web app builds the download name the same way: date and time of the file, then the system's name
        name = '-'.join(filename.split('-')[:2]) + f'-{system.get("name")}.bak'
        data = v.fetch_file('backup/' + name)
    path = save_download(name, data)
    audit({'op': 'backup', 'finished': True, 'file': name, 'bytes': len(data)})
    return dict(plan, result='BACKUP SAVED', saved_to=path, bytes=len(data), sha256=hashlib.sha256(data).hexdigest(),
                note='the file holds the whole system including PINs and door codes: keep it private')


def t_raw(a):
    method = a['method'].upper()
    path = a['path'].lstrip('/')
    if any(bad in path for bad in ('..', '%', '?', '#', '\\', '//')):
        raise VakaError('path must be a plain path under web_client/; query parameters go in params')
    if path.startswith('session/'):
        raise VakaError('session/ calls are handled by the server itself')
    params, body = a.get('params') or {}, a.get('body')
    if method == 'GET' and path.startswith(RAW_READ_PREFIXES):
        with session() as v:
            return redact(v.get(path, **params), bool(a.get('reveal_codes')))
    expected = fingerprint('raw', method, path, params, body)
    if not a.get('confirm_token'):
        return {'would_send': {'method': method, 'path': path, 'params': params, 'body': redact(body)},
                'result': PREVIEW + ' Raw calls bypass every field check.', 'confirm_token': issue_token(expected)}
    redeem_token(a['confirm_token'], expected)
    with session() as v:
        res = v.call(method, path, body, **params)
    audit({'op': 'raw', 'method': method, 'path': path, 'params': params,
           'body_keys': sorted(body) if isinstance(body, dict) else None})
    return {'result': 'SENT', 'response': redact(res)}


# ---------------------------------------------------------------- tool table
TOKEN = {'type': 'string', 'description': 'Omit for the preview. To write, pass the confirm_token the preview returned, '
                                          'with the same arguments, after the user approved that exact change. '
                                          'A token works once and for 30 minutes.'}
REVEAL = {'type': 'boolean', 'description': 'Show PINs / door codes / password hashes instead of <set>. Only when the user asks to see them.'}
INT, STR, OBJ, BOOL = {'type': 'integer'}, {'type': 'string'}, {'type': 'object'}, {'type': 'boolean'}

TOOLS = [
    ('vaka_whoami', 'Check the connection: log in as the configured operator and return the session record.', {}, [], t_whoami),
    ('vaka_find_person', 'Find persons (residents, apartments, contractors, operators) by name, email or id. No codes returned.',
     {'query': STR}, ['query'], t_find_person),
    ('vaka_get', 'Get one record by id from a table. Persons include their identities (tags) and access group names; access groups include door names. Codes redacted.',
     {'table': {'type': 'string', 'enum': TABLES}, 'id': INT, 'reveal_codes': REVEAL}, ['table', 'id'], t_get),
    ('vaka_list', 'List the rows of a table, optionally with Vaka filters such as {"filterexact_organisationgroup_id": 10} (also filteroutexact_, filtergreaterthan_, filterlessthan_). List rows are often shorter than the full record; use vaka_get for one record. Codes redacted.',
     {'table': {'type': 'string', 'enum': TABLES}, 'filters': OBJ, 'limit': INT, 'reveal_codes': REVEAL}, ['table'], t_list),
    ('vaka_doors', 'All doors with id, name and time schedule.', {}, [], t_doors),
    ('vaka_accessgroups', 'All access groups with door code status, time schedule and doors.', {'reveal_codes': REVEAL}, [], t_accessgroups),
    ('vaka_events', 'Access/event log as CSV rows (Time;Source;Event;User;Event Id;Operation), newest first. Default window: the last 24 h. limit keeps the newest rows of the window (default 300); count is how many the window holds. contains = "text|other" filter. lang "sv" gives Swedish event names, anything else English.',
     {'hours': {'type': 'number'}, 'from': {'type': 'string', 'description': 'local ISO time, e.g. 2026-01-31T06:00'},
      'to': STR, 'contains': STR, 'limit': INT, 'lang': STR}, [], t_events),
    ('vaka_bookings', 'Bookings (reservations of bookable objects such as a laundry room) with local times, the object booked and the booking person. Future only unless include_past.',
     {'include_past': BOOL}, [], t_bookings),
    ('vaka_files', 'Files of the info centre (PDFs, web links, clock, tenant list) with the playlist slots that show each.', {}, [], t_files),
    ('vaka_door_status', 'Live state of one door or of all doors, as the controller reports it: online, open, unlocked, alert, alarm.',
     {'door_id': INT}, [], t_door_status),
    ('vaka_alarms', 'Alarms nobody has acknowledged yet (default: the last 3 weeks).',
     {'weeks': {'type': 'number'}, 'limit': INT}, [], t_alarms),
    ('vaka_download_file', 'Save a PDF of the info centre into the download directory of this machine. name is a plain file name (default: the name shown in Vaka); an existing file is never overwritten. Returns where it was saved.',
     {'id': INT, 'name': STR}, ['id'], t_download_file),
    ('vaka_update', 'WRITE. Change fields on one record of any table (partial record, snake_case field names as vaka_get returns them). Two-step.',
     {'table': {'type': 'string', 'enum': WRITABLE}, 'id': INT, 'fields': OBJ, 'confirm_token': TOKEN, 'reveal_codes': REVEAL},
     ['table', 'id', 'fields'], t_update),
    ('vaka_set_door_code', 'WRITE. Set the door code of an access group. Two-step.',
     {'accessgroup_id': INT, 'code': STR, 'confirm_token': TOKEN, 'reveal_codes': REVEAL}, ['accessgroup_id', 'code'], t_set_door_code),
    ('vaka_set_person_pin', "WRITE. Set a person's PIN. Two-step.",
     {'person_id': INT, 'pin': STR, 'confirm_token': TOKEN, 'reveal_codes': REVEAL}, ['person_id', 'pin'], t_set_person_pin),
    ('vaka_set_operator_password', "WRITE. Set a web-admin operator's password (forces a change at next login unless no_forced_change). Two-step.",
     {'person_id': INT, 'password': STR, 'no_forced_change': BOOL, 'confirm_token': TOKEN}, ['person_id', 'password'], t_set_operator_password),
    ('vaka_door_in_accessgroup', 'WRITE. Add (member=true) or remove a door from an access group. timegroups defaults to ["door_bitmap_timegroup_0"]. Two-step.',
     {'accessgroup_id': INT, 'door_id': INT, 'member': BOOL, 'timegroups': {'type': 'array', 'items': STR}, 'confirm_token': TOKEN},
     ['accessgroup_id', 'door_id', 'member'], t_door_in_accessgroup),
    ('vaka_create', 'WRITE. Create a record in any table. Person: password_plain gives an operator login. Reservation fields: booking_time, start_minute, stop_minute, start_time, stop_time (Vaka seconds), identity_type (0 group, 1 person, 2 service), identity, person, reservation_object, reservation_node, reservation_status; the domain is worked out from reservation_object. Two-step.',
     {'table': {'type': 'string', 'enum': WRITABLE}, 'fields': OBJ, 'domain_id': INT, 'confirm_token': TOKEN, 'reveal_codes': REVEAL},
     ['table', 'fields'], t_create),
    ('vaka_delete', 'WRITE. Delete one record (the record is saved first). Deletes that row only: references to it from other records are not cleaned up. Info centre files go through vaka_delete_file. Two-step.',
     {'table': {'type': 'string', 'enum': [t for t in WRITABLE if t != 'genericfile']}, 'id': INT, 'confirm_token': TOKEN}, ['table', 'id'], t_delete),
    ('vaka_upload_pdf', 'WRITE. Upload a PDF from a local path to the info centre. A PDF with the same display name is replaced: the playlist slots that showed the old one show the new one, then the old one is removed. Two-step.',
     {'path': STR, 'display_name': {'type': 'string', 'description': 'name shown in Vaka; default the file name'}, 'confirm_token': TOKEN},
     ['path'], t_upload_pdf),
    ('vaka_delete_file', 'WRITE. Remove a file (PDF, web link) from the info centre and empty the playlist slots that show it. Two-step.',
     {'id': INT, 'confirm_token': TOKEN}, ['id'], t_delete_file),
    ('vaka_door_control', 'WRITE, MOVES A REAL LOCK. Remote control of one door: unlock_briefly (unlocks for the door\'s open time, then locks again), unlock (stays unlocked until locked again), lock (locks again after an unlock). Only for doors that have remote control allowed in Vaka. Reports the controller\'s answer. Two-step.',
     {'door_id': INT, 'action': {'type': 'string', 'enum': list(DOOR_ACTIONS)}, 'confirm_token': TOKEN}, ['door_id', 'action'], t_door_control),
    ('vaka_ack_alarm', 'WRITE. Acknowledge one alarm by its sequence number (from vaka_alarms). Two-step.',
     {'sequence_number': INT, 'confirm_token': TOKEN}, ['sequence_number'], t_ack_alarm),
    ('vaka_set_clock', "WRITE. Set the controller's clock to the clock of the machine this server runs on. The preview shows the difference. Two-step.",
     {'confirm_token': TOKEN}, [], t_set_clock),
    ('vaka_backup', 'WRITE. Make the controller write a backup of the whole system and save the file into the download directory of this machine. Can take minutes. Two-step.',
     {'notes': STR, 'confirm_token': TOKEN}, [], t_backup),
    ('vaka_raw', 'Escape hatch: any call under <admin>/web_client/. GET on database/ and the name lookups runs directly; everything else is two-step, GET included, because action paths (door_control, command, backup, set_time ...) change things or open doors.',
     {'method': {'type': 'string', 'enum': ['GET', 'PUT', 'POST', 'DELETE']}, 'path': STR, 'params': OBJ, 'body': {},
      'confirm_token': TOKEN, 'reveal_codes': REVEAL}, ['method', 'path'], t_raw),
]
TOOL_MAP = {t[0]: t for t in TOOLS}


# ---------------------------------------------------------------- JSON-RPC over stdio
def send(msg):
    sys.stdout.write(json.dumps(msg, ensure_ascii=False) + '\n')
    sys.stdout.flush()


def handle(req):
    method, rid = req.get('method'), req.get('id')
    if method == 'initialize':
        ver = (req.get('params') or {}).get('protocolVersion') or '2025-06-18'
        profile = os.environ.get('VAKA_PROFILE', '')
        which = (f"This server is the Vaka system of profile '{profile}'; other systems have servers of their own. "
                 if profile else '')
        return {'protocolVersion': ver, 'capabilities': {'tools': {}}, 'instructions': which + INSTRUCTIONS,
                'serverInfo': dict(SERVER_INFO, name=f'axema-vaka-{profile}' if profile else SERVER_INFO['name'])}
    if method == 'ping':
        return {}
    if method == 'tools/list':
        return {'tools': [{'name': n, 'description': d, 'inputSchema': {'type': 'object', 'properties': p, 'required': r}}
                          for n, d, p, r, _ in TOOLS]}
    if method == 'tools/call':
        p = req.get('params') or {}
        name, args = p.get('name'), p.get('arguments') or {}
        if name not in TOOL_MAP:
            return {'content': [{'type': 'text', 'text': f'unknown tool {name}'}], 'isError': True}
        try:
            out = TOOL_MAP[name][4](args)
            return {'content': [{'type': 'text', 'text': json.dumps(out, ensure_ascii=False, indent=1)}]}
        except VakaError as e:
            return {'content': [{'type': 'text', 'text': f'Vaka error: {e}'}], 'isError': True}
        except Exception as e:  # noqa: BLE001
            print(traceback.format_exc(), file=sys.stderr)
            return {'content': [{'type': 'text', 'text': f'{type(e).__name__}: {e}'}], 'isError': True}
    if rid is not None:
        raise LookupError(method)
    return None


def main():
    try:
        serve()
    finally:
        close_session()


def serve():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue
        rid = req.get('id')
        try:
            res = handle(req)
            if rid is not None:
                send({'jsonrpc': '2.0', 'id': rid, 'result': res})
        except LookupError as e:
            send({'jsonrpc': '2.0', 'id': rid, 'error': {'code': -32601, 'message': f'method not found: {e}'}})
        except Exception as e:  # noqa: BLE001
            if rid is not None:
                send({'jsonrpc': '2.0', 'id': rid, 'error': {'code': -32603, 'message': str(e)}})


if __name__ == '__main__':
    main()
