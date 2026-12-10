"""The guards around changes: the switch, one send, the audit log, tokens, read-back, the
right system, secrets, the stdio loop."""
import contextlib
import io
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from axema_vaka import client, server  # noqa: E402
from axema_vaka.client import Vaka, VakaError, load_config  # noqa: E402
from stub_vaka import PASSWORD, USER, StubVaka  # noqa: E402
from test_vaka import Base  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def tool(name, args, rid=1):
    res = server.handle({'jsonrpc': '2.0', 'id': rid, 'method': 'tools/call', 'params': {'name': name, 'arguments': args}})
    return res['content'][0]['text'], res.get('isError', False)


class Guarded(Base):
    def setUp(self):
        super().setUp()
        s = self.stub
        s.add('system', id=0, name='Test House', ntp_activated=0)
        s.add('door', id=3, name='Laundry', allow_pc_remote_control=1, open_time=7)
        s.add('door', id=57, name='Garage', allow_pc_remote_control=1, open_time=5)
        s.add('person', id=12, name='Flat 1', email='', pin='4711', password='', is_main_item=1, main_item_record=-1)
        s.add('accessgroup', id=5, name='Entrance', groupcode=1234, timeschedule_id=0, door_bitmap_timegroup_0=[0b1000] + [0] * 31)
        s.add('zone', id=4, name='Yard')

    def changes(self):
        return [r for r in self.stub.requests if r[0] != 'GET' or not (client.is_read('GET', r[1]) or r[1].startswith('session/'))]

    def states(self):
        return [line.get('state') for line in self.audit_lines() if 'state' in line]

    def cut(self, match, act=None):
        """Cut the connection on requests whose path ends with `match`, after `act` ran."""
        def fn(h, path, query, body):
            if path.endswith(match):
                if act:
                    act(query)
                return h.cut()
            return False
        self.stub.intercept = fn


class SwitchTest(Guarded):
    def test_off_previews_work_and_nothing_is_sent(self):
        self.switch(False)
        previews = [server.t_door_control({'door_id': 3, 'action': 'unlock'}),
                    server.t_update({'table': 'zone', 'id': 4, 'fields': {'name': 'Q'}}),
                    server.t_create({'table': 'zone', 'fields': {'name': 'New'}}),
                    server.t_delete({'table': 'zone', 'id': 4}),
                    server.t_raw({'method': 'GET', 'path': 'command', 'params': {'type': 1}}),
                    server.t_set_clock({}), server.t_backup({})]
        for p in previews:
            self.assertNotIn('confirm_token', p)
            self.assertTrue(p['writes'].startswith('OFF: VAKA_WRITES=1 in the settings file'), p['writes'])
            self.assertIn('Changes are switched off', p['result'])
        with self.assertRaisesRegex(VakaError, 'switched off, nothing was sent'):
            server.t_door_control({'door_id': 3, 'action': 'unlock', 'confirm_token': 'f' * 32})
        self.assertEqual((self.stub.actions, self.changes()), ([], []))

    def test_only_a_clean_line_in_a_private_settings_file_counts(self):
        for text, mode, on in (('VAKA_WRITES=1\n', 0o600, True), ('export VAKA_WRITES=1\n', 0o644, True),
                               ('VAKA_WRITES="1"\n', 0o600, True), ('VAKA_WRITES=1\n', 0o664, False),
                               ('VAKA_WRITES=1\n', 0o602, False), ('# VAKA_WRITES=1\n', 0o600, False),
                               ('VAKA_WRITES=yes\n', 0o600, False), ('VAKA_WRITES=1\nVAKA_WRITES=0\n', 0o600, False),
                               ('vaka_writes=1\n', 0o600, False), ('', 0o600, False)):
            self.switch(None, text, mode)
            self.assertEqual(client.writes_off(server.cfg()) is None, on, (text, oct(mode)))
        os.remove(self.settings)
        self.assertIsNotNone(client.writes_off(server.cfg()))

    def test_the_environment_and_the_secrets_file_do_not_switch_it_on(self):
        self.switch(False)
        with mock.patch.dict(os.environ, {'VAKA_WRITES': '1'}):
            server._config = None
            self.assertIn('OFF', server.t_backup({})['writes'])
        secret = os.path.join(self.tmp.name, 'secrets.env')
        with open(secret, 'w') as fh:
            fh.write('VAKA_WRITES=1\n')
        os.chmod(secret, 0o600)
        with mock.patch.dict(os.environ, {'VAKA_WRITES': '1'}):
            os.remove(self.settings)
            self.assertIsNotNone(client.writes_off(server.cfg()))
            with mock.patch.object(server.cfg(), 'settings_path', ''):
                self.assertIsNotNone(client.writes_off(server.cfg()))
        self.switch(False)
        with self.assertRaisesRegex(VakaError, 'VAKA_WRITES is in the secrets file'):
            load_config(self.settings, secret, environ={'VAKA_URL': self.stub.url, 'VAKA_USER': 'u', 'VAKA_PASS': 'p'})

    def test_switch_is_read_again_right_before_the_send(self):
        preview = server.t_door_control({'door_id': 3, 'action': 'unlock'})
        self.switch(False)
        with self.assertRaisesRegex(VakaError, 'switched off'):
            server.t_door_control({'door_id': 3, 'action': 'unlock', 'confirm_token': preview['confirm_token']})
        self.assertEqual(self.stub.actions, [])
        self.switch(True)
        with Vaka() as v:
            self.switch(False)
            with self.assertRaisesRegex(VakaError, 'switched off'):
                v.put('database/zone', {'id': 4, 'name': 'Q'})
            with self.assertRaisesRegex(VakaError, 'switched off'):
                v.get('backup', notes='x', flags=0)
        self.assertEqual((self.stub.actions, self.changes()), ([], []))

    def test_cli_needs_write_and_the_switch_also_for_get_actions(self):
        self.stub.add('event', sequence_number=900, ts=1, evt_defined_alarm=1, alarm_acknowledged=0)
        quiet = contextlib.ExitStack()
        quiet.enter_context(contextlib.redirect_stderr(io.StringIO()))
        quiet.enter_context(contextlib.redirect_stdout(io.StringIO()))
        with quiet:
            for path in ('event_ack?event_id=900', 'backup?notes=x&flags=0', 'command?type=1', 'database/%2e%2e/backup',
                         'database/../backup', 'check_logged_in_x'):
                self.assertEqual(client.main(['get', path]), 2, path)
            self.switch(False)
            self.assertEqual(client.main(['get', 'event_ack?event_id=900', '--write']), 1)
            self.assertEqual(client.main(['put', 'database/zone', '{"id": 4, "name": "Q"}', '--write']), 1)
            self.assertEqual(self.stub.logins, 0)
            self.assertEqual(client.main(['get', 'database/zone']), 0)
            self.switch(True)
            self.assertEqual(client.main(['get', 'event_ack?event_id=900', '--write']), 0)
        self.assertEqual(self.stub.actions, [('event_ack', {'event_id': '900'})])
        self.assertEqual(self.states(), ['sending', 'accepted'])


class OneSendTest(Guarded):
    def test_a_refusal_is_never_followed_by_a_login_and_a_second_send(self):
        def fn(h, path, query, body):
            if path.endswith('door_control'):
                self.stub.actions.append(('door_control', query))
                h.reply(409)
                return True
            return False
        preview = server.t_door_control({'door_id': 3, 'action': 'unlock_briefly'})
        logins = self.stub.logins
        self.stub.intercept = fn
        with self.assertRaisesRegex(client.VakaRefused, r'refused by the controller \(HTTP 409'):
            server.t_door_control({'door_id': 3, 'action': 'unlock_briefly', 'confirm_token': preview['confirm_token']})
        self.assertEqual((len(self.stub.actions), self.stub.logins), (1, logins))
        self.assertEqual(self.states(), ['sending', 'refused'])

    def test_a_cut_connection_after_the_send_is_unknown_and_not_resent(self):
        preview = server.t_door_control({'door_id': 3, 'action': 'unlock'})
        self.cut('door_control', lambda q: self.stub.actions.append(('door_control', q)))
        with self.assertRaisesRegex(client.VakaUnconfirmed, 'may or may not have been applied'):
            server.t_door_control({'door_id': 3, 'action': 'unlock', 'confirm_token': preview['confirm_token']})
        self.assertEqual(len(self.stub.actions), 1)
        self.assertEqual(self.states(), ['sending', 'unknown'])

    def test_get_actions_are_sent_once(self):
        self.stub.add('event', sequence_number=900, ts=1, evt_type=5, evt_defined_alarm=1, alarm_acknowledged=0, name='Cellar')
        for path in ('backup', 'event_ack'):
            self.cut(path, lambda q, path=path: self.stub.actions.append((path, q)))
            if path == 'backup':
                preview = server.t_backup({'notes': 'n'})
                call = lambda: server.t_backup({'notes': 'n', 'confirm_token': preview['confirm_token']})  # noqa: E731
            else:
                preview = server.t_ack_alarm({'sequence_number': 900})
                call = lambda: server.t_ack_alarm({'sequence_number': 900, 'confirm_token': preview['confirm_token']})  # noqa: E731
            with self.assertRaisesRegex(client.VakaUnconfirmed, 'may or may not'):
                call()
            self.assertEqual([a[0] for a in self.stub.actions].count(path), 1, path)

    def test_redirects_errors_and_garbage_are_unknown_never_done(self):
        answers = {'302': lambda h: (h.send_response(302), h.send_header('Location', 'https://elsewhere.example/'),
                                     h.send_header('Content-Length', '0'), h.end_headers()),
                   '500': lambda h: h.reply(500, b'oops', ctype='text/plain'),
                   'html': lambda h: h.reply(200, b'<html>log in</html>', ctype='text/html')}
        for label, answer in answers.items():
            self.stub.intercept = None
            preview = server.t_update({'table': 'zone', 'id': 4, 'fields': {'name': 'Q' + label}})
            self.stub.intercept = lambda h, path, q, body, answer=answer: (answer(h) or True) if h.command == 'PUT' else False
            with self.assertRaisesRegex(client.VakaUnconfirmed, 'may or may not have been applied'):
                server.t_update({'table': 'zone', 'id': 4, 'fields': {'name': 'Q' + label}, 'confirm_token': preview['confirm_token']})
            self.assertEqual(self.states()[-2:], ['sending', 'unknown'], label)

    def test_a_create_without_the_new_id_is_not_created(self):
        preview = server.t_create({'table': 'zone', 'fields': {'name': 'New'}})
        self.stub.intercept = lambda h, path, q, body: (h.reply(200, {}) or True) if h.command == 'POST' else False
        with self.assertRaisesRegex(client.VakaUnconfirmed, 'not what a done change looks like'):
            server.t_create({'table': 'zone', 'fields': {'name': 'New'}, 'confirm_token': preview['confirm_token']})
        self.assertEqual(self.states(), ['sending', 'unknown'])

    def test_no_connection_is_not_sent(self):
        preview = server.t_update({'table': 'zone', 'id': 4, 'fields': {'name': 'Q'}})
        with mock.patch.object(Vaka, '_open_socket', side_effect=VakaError('cannot connect')):
            with self.assertRaisesRegex(client.VakaNotSent, 'was not sent'):
                server.t_update({'table': 'zone', 'id': 4, 'fields': {'name': 'Q'}, 'confirm_token': preview['confirm_token']})
        self.assertEqual(self.states(), ['sending', 'not_sent'])


class LogTest(Guarded):
    def test_the_sending_line_is_on_disk_before_the_request_arrives(self):
        seen = []

        def fn(h, path, query, body):
            if h.command == 'PUT':
                seen.append(self.audit_lines()[-1]['state'])
            return False
        self.stub.intercept = fn
        preview = server.t_update({'table': 'zone', 'id': 4, 'fields': {'name': 'Q'}})
        server.t_update({'table': 'zone', 'id': 4, 'fields': {'name': 'Q'}, 'confirm_token': preview['confirm_token']})
        self.assertEqual(seen, ['sending'])
        line = self.audit_lines()[0]
        self.assertEqual((line['op'], line['state'], line['controller'], line['request']), ('update', 'sending', '127.0.0.1', 'PUT database/zone'))
        self.assertEqual(os.stat(os.path.join(self.tmp.name, 'audit', 'audit.jsonl')).st_mode & 0o777, 0o600)

    def test_no_log_no_send(self):
        blocker = os.path.join(self.tmp.name, 'blocker')
        with open(blocker, 'w'):
            pass
        preview = server.t_door_control({'door_id': 3, 'action': 'lock'})
        with mock.patch.object(server.cfg(), 'audit_dir', os.path.join(blocker, 'audit')):
            with self.assertRaisesRegex(VakaError, 'audit log .* cannot be written.*nothing is sent'):
                server.t_door_control({'door_id': 3, 'action': 'lock', 'confirm_token': preview['confirm_token']})
        self.assertEqual(self.stub.actions, [])

    def test_every_tool_logs_sending_then_one_outcome(self):
        self.stub.add('event', sequence_number=900, ts=1, evt_type=5, evt_defined_alarm=1, alarm_acknowledged=0, name='Cellar')
        runs = [('vaka_door_control', {'door_id': 3, 'action': 'unlock'}, 'door_control'),
                ('vaka_ack_alarm', {'sequence_number': 900}, 'ack_alarm'),
                ('vaka_set_clock', {}, 'set_clock'),
                ('vaka_backup', {'notes': 'x'}, 'backup'),
                ('vaka_update', {'table': 'zone', 'id': 4, 'fields': {'name': 'Q'}}, 'update'),
                ('vaka_delete', {'table': 'zone', 'id': 4}, 'delete'),
                ('vaka_raw', {'method': 'GET', 'path': 'command', 'params': {'type': 1}}, 'raw')]
        for name, args, op in runs:
            before = len(self.audit_lines())
            preview = json.loads(tool(name, args)[0])
            text, error = tool(name, dict(args, confirm_token=preview['confirm_token']))
            self.assertFalse(error, text)
            lines = self.audit_lines()[before:]
            self.assertEqual([(ln['op'], ln.get('state')) for ln in lines if 'state' in ln], [(op, 'sending'), (op, 'accepted')], name)

    def test_an_error_after_the_send_still_says_it_was_sent(self):
        preview = server.t_door_control({'door_id': 3, 'action': 'unlock'})
        with mock.patch.object(server, 'listen_door', side_effect=RuntimeError('boom')), \
                contextlib.redirect_stderr(io.StringIO()):
            text, error = tool('vaka_door_control', {'door_id': 3, 'action': 'unlock', 'confirm_token': preview['confirm_token']})
        self.assertTrue(error)
        self.assertRegex(text, r'Sent to the controller during this call: PUT door_control\?domain=0&door=3&method=2.*\(accepted\)')

    def test_a_malformed_websocket_answer_does_not_hide_the_send(self):
        original = self.stub.broadcast
        for bad in (lambda m: dict(m, statuscode='done'), lambda m: [1, 2], lambda m: 'x'):
            self.stub.broadcast = lambda ch, m, bad=bad: original(ch, bad(m) if ch == 'door_control_response_events' else m)
            preview = server.t_door_control({'door_id': 3, 'action': 'unlock'})
            with mock.patch.object(server, 'ANSWER_WAIT', 0.5):
                text, error = tool('vaka_door_control', {'door_id': 3, 'action': 'unlock', 'confirm_token': preview['confirm_token']})
            self.assertFalse(error, text)
            self.assertIn('SENT AND ACCEPTED BY THE WEB ADMIN, but the controller gave no final answer', json.loads(text)['result'])

    def test_a_failed_read_back_is_reported_with_the_send(self):
        preview = server.t_set_door_code({'accessgroup_id': 5, 'code': '9999'})
        with mock.patch.object(server, 'find_one', side_effect=[server.find_one.__wrapped__ if False else self.stub.tables['accessgroup'][5],
                                                                VakaError('HTTP 502')]):
            done = server.t_set_door_code({'accessgroup_id': 5, 'code': '9999', 'confirm_token': preview['confirm_token']})
        self.assertIn('SENT AND ACCEPTED BY THE CONTROLLER, BUT READING IT BACK FAILED', done['result'])
        self.assertEqual(self.stub.tables['accessgroup'][5]['groupcode'], 9999)
        self.assertNotIn('9999', json.dumps(self.audit_lines()))


class TokenTest(Guarded):
    def confirm_fails(self, fn, args, token):
        with self.assertRaisesRegex(VakaError, 'confirm_token is not valid'):
            fn(dict(args, confirm_token=token))

    def test_a_newer_preview_retires_the_older(self):
        p1 = server.t_door_control({'door_id': 3, 'action': 'unlock'})
        p2 = server.t_door_control({'door_id': 3, 'action': 'unlock'})
        p3 = server.t_door_control({'door_id': 3, 'action': 'lock'})
        self.confirm_fails(server.t_door_control, {'door_id': 3, 'action': 'unlock'}, p1['confirm_token'])
        self.confirm_fails(server.t_door_control, {'door_id': 3, 'action': 'unlock'}, p2['confirm_token'])
        server.t_door_control({'door_id': 3, 'action': 'lock', 'confirm_token': p3['confirm_token']})
        self.assertEqual(len(self.stub.actions), 1)

    def test_door_token_is_bound_to_everything_shown(self):
        args = {'door_id': 3, 'action': 'unlock_briefly'}
        for change in ({'name': 'Main entrance'}, {'open_time': 3600}):
            preview = server.t_door_control(args)
            saved = dict(self.stub.tables['door'][3])
            self.stub.tables['door'][3].update(change)
            self.confirm_fails(server.t_door_control, args, preview['confirm_token'])
            self.stub.tables['door'][3] = saved
        preview = server.t_door_control(args)
        self.confirm_fails(server.t_door_control, {'door_id': 3, 'action': 'unlock'}, preview['confirm_token'])
        preview = server.t_door_control(args)
        self.confirm_fails(server.t_door_control, {'door_id': 57, 'action': 'unlock_briefly'}, preview['confirm_token'])
        self.stub.add('door', id=4, name='Laundry', allow_pc_remote_control=1, open_time=7)      # a twin: only the id differs
        preview = server.t_door_control(args)
        self.confirm_fails(server.t_door_control, {'door_id': 4, 'action': 'unlock_briefly'}, preview['confirm_token'])
        self.assertEqual(self.stub.actions, [])

    def test_door_methods_and_addresses(self):
        for did, action, want in ((3, 'unlock_briefly', ('0', '3', '1')), (57, 'unlock', ('1', '7', '2')), (57, 'lock', ('1', '7', '3'))):
            preview = server.t_door_control({'door_id': did, 'action': action})
            server.t_door_control({'door_id': did, 'action': action, 'confirm_token': preview['confirm_token']})
            query = self.stub.actions[-1][1]
            self.assertEqual((query['domain'], query['door'], query['method']), want, action)

    def test_update_and_delete_are_bound_to_the_identity_of_the_record(self):
        preview = server.t_set_person_pin({'person_id': 12, 'pin': '9001'})
        self.stub.tables['person'][12]['name'] = 'Flat 2'           # id given to another flat in between
        self.confirm_fails(server.t_set_person_pin, {'person_id': 12, 'pin': '9001'}, preview['confirm_token'])
        preview = server.t_delete({'table': 'zone', 'id': 4})
        self.stub.tables['zone'][4]['name'] = 'Garden'
        self.confirm_fails(server.t_delete, {'table': 'zone', 'id': 4}, preview['confirm_token'])
        self.assertEqual(self.changes(), [])

    def test_ack_backup_and_raw_tokens_are_bound(self):
        self.stub.add('event', id=50, sequence_number=900, ts=1, evt_type=5, evt_defined_alarm=1, alarm_acknowledged=0, name='Cellar')
        self.stub.add('event', id=51, sequence_number=901, ts=2, evt_type=5, evt_defined_alarm=1, alarm_acknowledged=0, name='Attic')
        preview = server.t_ack_alarm({'sequence_number': 900})
        self.confirm_fails(server.t_ack_alarm, {'sequence_number': 901}, preview['confirm_token'])
        preview = server.t_ack_alarm({'sequence_number': 900})
        self.stub.tables['event'][50]['name'] = 'Roof'
        self.confirm_fails(server.t_ack_alarm, {'sequence_number': 900}, preview['confirm_token'])
        preview = server.t_backup({'notes': 'a'})
        self.confirm_fails(server.t_backup, {'notes': 'b'}, preview['confirm_token'])
        base = {'method': 'PUT', 'path': 'set_time_zone', 'params': {'tz': 'x'}, 'body': {'a': 1}}
        for other in ({'params': {'tz': 'y'}}, {'body': {'a': 2}}, {'path': 'set_time'}, {'method': 'POST'}):
            preview = server.t_raw(base)
            self.confirm_fails(server.t_raw, dict(base, **other), preview['confirm_token'])
        self.assertEqual((self.stub.actions, self.changes()), ([], []))

    def test_clock_is_bound_to_the_difference_and_refuses_a_jumped_clock(self):
        self.stub.clock_skew = 95
        preview = server.t_set_clock({})
        self.assertRegex(preview['would_set_controller_clock_to'], r'^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d[+-]\d\d:\d\d$')
        self.stub.clock_skew = 150
        with self.assertRaisesRegex(VakaError, 'the difference is now'):
            server.t_set_clock({'confirm_token': preview['confirm_token']})
        self.stub.clock_skew = 95
        preview = server.t_set_clock({})
        real = time.time
        with mock.patch.object(server.time, 'time', lambda: real() + 60):
            with self.assertRaisesRegex(VakaError, "this machine's clock moved"):
                server.t_set_clock({'confirm_token': preview['confirm_token']})
        self.assertEqual(self.stub.actions, [])
        preview = server.t_set_clock({})
        done = server.t_set_clock({'confirm_token': preview['confirm_token']})
        sent = int(self.stub.actions[-1][1]['vaka_time']) + 946684800
        self.assertLessEqual(abs(sent - time.time()), 2)
        self.assertEqual(done['result'], 'SET')

    def test_numbers_and_booleans_must_be_real(self):
        for bad in (True, 3.0, '3', '\u0663', None):
            with self.assertRaisesRegex(VakaError, 'door_id'):
                server.t_door_control({'door_id': bad, 'action': 'lock'})
        for key, args, fn in (('reveal_codes', {'table': 'person', 'id': 12}, server.t_get),
                              ('member', {'accessgroup_id': 5, 'door_id': 3}, server.t_door_in_accessgroup),
                              ('include_past', {}, server.t_bookings)):
            for bad in ('false', 0, 1, 'true'):
                with self.assertRaisesRegex(VakaError, f'{key} must be true or false'):
                    fn(dict(args, **{key: bad}))
        for pin in ('\u0661\u0662\u0663\u0664', '12 4', '-1'):
            with self.assertRaisesRegex(VakaError, 'digits only'):
                server.t_set_person_pin({'person_id': 12, 'pin': pin})
        with self.assertRaisesRegex(VakaError, 'not a door'):
            server.t_door_in_accessgroup({'accessgroup_id': 5, 'door_id': -1, 'member': True})
        self.assertEqual(self.changes(), [])


class ReadBackTest(Guarded):
    def test_delete_is_deleted_only_when_the_read_back_proves_it(self):
        after = {'on': False}

        def fn(h, path, query, body):
            if h.command == 'DELETE':
                after['on'] = True
                h.reply(200, {})              # says yes, removes nothing
                return True
            if after['on'] and path.endswith('database/zone'):
                h.reply(502, b'<html>')
                return True
            return False
        preview = server.t_delete({'table': 'zone', 'id': 4})
        self.stub.intercept = fn
        done = server.t_delete({'table': 'zone', 'id': 4, 'confirm_token': preview['confirm_token']})
        self.assertIn('WHETHER THE RECORD IS GONE IS NOT KNOWN', done['result'])
        after['on'] = False
        self.stub.intercept = lambda h, path, q, body: (h.reply(200, {}) or True) if h.command == 'DELETE' else False
        preview = server.t_delete({'table': 'zone', 'id': 4})
        done = server.t_delete({'table': 'zone', 'id': 4, 'confirm_token': preview['confirm_token']})
        self.assertEqual(done['result'], 'DELETE SENT AND ACCEPTED, BUT THE RECORD IS STILL THERE')

    def test_door_answer_for_another_door_or_a_contradicting_state(self):
        original = self.stub.broadcast
        self.stub.broadcast = lambda ch, m: original(ch, dict(m, door='9') if ch == 'door_control_response_events' else m)
        preview = server.t_door_control({'door_id': 3, 'action': 'unlock'})
        done = server.t_door_control({'door_id': 3, 'action': 'unlock', 'confirm_token': preview['confirm_token']})
        self.assertIn('NAMES ANOTHER DOOR', done['result'])
        self.stub.broadcast = lambda ch, m: original(ch, {'door_state': dict(m['door_state'], unlocked=False)} if ch == 'door_state' else m)
        preview = server.t_door_control({'door_id': 3, 'action': 'unlock'})
        done = server.t_door_control({'door_id': 3, 'action': 'unlock', 'confirm_token': preview['confirm_token']})
        self.assertIn('THE CONTROLLER SAID EXECUTED, BUT THE DOOR STATE', done['result'])
        self.assertEqual((done['state_after']['unlocked'], done['profile'], done['controller']), (False, None, '127.0.0.1'))

    def test_answers_to_another_command_are_not_this_one(self):
        original = self.stub.broadcast
        self.stub.broadcast = lambda ch, m: original(ch, dict(m, guid='someone-else') if 'guid' in m else m)
        preview = server.t_door_control({'door_id': 3, 'action': 'unlock'})
        with mock.patch.object(server, 'ANSWER_WAIT', 0.5):
            done = server.t_door_control({'door_id': 3, 'action': 'unlock', 'confirm_token': preview['confirm_token']})
        self.assertEqual(done['controller_answers'], [])
        self.assertIn('no final answer', done['result'])

    def test_clock_and_ack_are_not_reported_done_when_nothing_changed(self):
        self.stub.clock_skew = 500
        self.stub.add('event', sequence_number=900, ts=1, evt_type=5, evt_defined_alarm=1, alarm_acknowledged=0, name='Cellar')
        self.stub.intercept = lambda h, path, q, body: (h.reply(200, {}) or True) if path.endswith(('set_time', 'event_ack')) else False
        preview = server.t_set_clock({})
        done = server.t_set_clock({'confirm_token': preview['confirm_token']})
        self.assertRegex(done['result'], r'STILL (499|500|501) s OFF')
        preview = server.t_ack_alarm({'sequence_number': 900})
        done = server.t_ack_alarm({'sequence_number': 900, 'confirm_token': preview['confirm_token']})
        self.assertIn('STILL SHOWS AS NOT ACKNOWLEDGED', done['result'])


class SystemTest(Base):
    def make_profile(self, name, stub, writes=True):
        folder = os.path.join(self.tmp.name, '.config', 'axema-vaka', name)
        os.makedirs(folder)
        with open(os.path.join(folder, 'settings.env'), 'w') as fh:
            fh.write(f'VAKA_URL={stub.url}\n' + ('VAKA_WRITES=1\n' if writes else ''))
        os.chmod(os.path.join(folder, 'settings.env'), 0o600)
        fd = os.open(os.path.join(folder, 'secrets.env'), os.O_WRONLY | os.O_CREAT, 0o600)
        os.write(fd, f'VAKA_USER={USER}\nVAKA_PASS={PASSWORD}\n'.encode())
        os.close(fd)

    def test_profile_anywhere_on_the_command_line(self):
        south = StubVaka()
        self.addCleanup(south.close)
        self.stub.add('door', id=3, name='North door')
        south.add('door', id=3, name='South door')
        self.make_profile('south', south)
        with mock.patch.dict(os.environ, {'HOME': self.tmp.name}, clear=True), \
                contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(client.main(['put', 'database/door', '{"id": 3, "name": "Renamed"}', '--write', '--profile', 'south']), 0)
            self.assertEqual(client.main(['--profile=south', 'get', 'database/door']), 0)
            self.assertEqual(client.main(['get', 'database/door', '--profile']), 2)
            self.assertEqual(client.main(['--profile', 'south', 'get', 'database/door', '--profile', 'south']), 2)
            self.assertEqual(client.main(['get', 'database/door', '--prfile', 'south']), 2)
        self.assertEqual((self.stub.tables['door'][3]['name'], south.tables['door'][3]['name']), ('North door', 'Renamed'))

    def test_a_profile_takes_nothing_from_the_environment_that_names_a_system(self):
        south = StubVaka()
        self.addCleanup(south.close)
        self.make_profile('south', south)
        for key in ('VAKA_URL', 'VAKA_AUDIT_DIR', 'VAKA_USER', 'VAKA_SETTINGS'):
            env = {'HOME': self.tmp.name, 'VAKA_PROFILE': 'south', key: 'x'}
            with mock.patch.dict(os.environ, env, clear=True):
                with self.assertRaisesRegex(VakaError, f"profile 'south' is selected.*{key}"):
                    load_config()
        with mock.patch.dict(os.environ, {'HOME': self.tmp.name}, clear=True):
            for name in ('audit', 'downloads', 'Audit'):
                with self.assertRaisesRegex(VakaError, 'share a folder'):
                    load_config(profile=name)
        with mock.patch.dict(os.environ, {'HOME': self.tmp.name, 'VAKA_PROFILE': 'south'}, clear=True):
            with self.assertRaisesRegex(VakaError, 'name different systems'):
                load_config(profile='north')
            server._config = None
            south.add('zone', id=4, name='Yard')
            preview = server.t_update({'table': 'zone', 'id': 4, 'fields': {'name': 'Q'}})
            self.assertEqual((preview['profile'], preview['controller']), ('south', '127.0.0.1'))
            done = server.t_update({'table': 'zone', 'id': 4, 'fields': {'name': 'Q'}, 'confirm_token': preview['confirm_token']})
            self.assertEqual((done['profile'], south.tables['zone'][4]['name']), ('south', 'Q'))

    def test_secrets_readable_by_group_or_others_are_refused(self):
        secret = os.path.join(self.tmp.name, 's.env')
        for mode in (0o640, 0o604, 0o620, 0o600):
            with open(secret, 'w') as fh:
                fh.write('VAKA_PASS=x\n')
            os.chmod(secret, mode)
            if mode == 0o600:
                load_config(secrets_file=secret)
            else:
                with self.assertRaisesRegex(VakaError, 'readable by others'):
                    load_config(secrets_file=secret)


class SecretTest(Guarded):
    def test_login_and_export_queries_stay_out_of_errors(self):
        self.cut('session/login')
        text, error = tool('vaka_whoami', {})
        self.assertTrue(error)
        self.assertNotRegex(text, r'[0-9a-f]{32}')
        self.assertNotIn(USER.split('@')[0], text)
        self.assertIn('password_hash=<hidden>', text)
        server.close_session()
        self.stub.intercept = None
        server.t_doors({})
        self.cut('export_events')
        text, error = tool('vaka_events', {})
        self.assertTrue(error)
        self.assertFalse(any(x in text for x in self.stub.sessions.values()), text)

    def test_raw_params_are_hidden_in_preview_error_and_log(self):
        args = {'method': 'PUT', 'path': 'whatever', 'params': {'password': 'hunter2', 'pin': '1234', 'door_code': '8642'},
                'body': {'pin': '1'}}
        preview = server.t_raw(args)
        text, error = tool('vaka_raw', dict(args, confirm_token=preview['confirm_token']))
        self.assertTrue(error)
        self.assertIn('refused', text)
        everything = json.dumps([preview, text, self.audit_lines()])
        for secret in ('hunter2', '1234', '8642'):
            self.assertNotIn(secret, everything)


class LoopTest(Guarded):
    def test_annotations_and_closed_schemas(self):
        tools = server.handle({'jsonrpc': '2.0', 'id': 1, 'method': 'tools/list'})['tools']
        self.assertEqual(len(tools), 26)
        for t in tools:
            self.assertIs(t['inputSchema']['additionalProperties'], False, t['name'])
            self.assertEqual(set(t['annotations']), {'readOnlyHint', 'destructiveHint', 'idempotentHint', 'openWorldHint'})
        hints = {t['name']: t['annotations'] for t in tools}
        self.assertFalse(hints['vaka_download_file']['readOnlyHint'])
        self.assertTrue(hints['vaka_doors']['readOnlyHint'])
        self.assertTrue(hints['vaka_door_control']['destructiveHint'])
        self.assertFalse(hints['vaka_raw']['readOnlyHint'])
        self.assertEqual({n for n, h in hints.items() if h['readOnlyHint']},
                         {'vaka_whoami', 'vaka_find_person', 'vaka_get', 'vaka_list', 'vaka_doors', 'vaka_accessgroups',
                          'vaka_events', 'vaka_bookings', 'vaka_files', 'vaka_door_status', 'vaka_alarms'})

    def test_a_call_without_id_or_with_unknown_arguments_runs_nothing(self):
        preview = server.t_door_control({'door_id': 3, 'action': 'unlock'})
        call = {'jsonrpc': '2.0', 'method': 'tools/call',
                'params': {'name': 'vaka_door_control', 'arguments': {'door_id': 3, 'action': 'unlock', 'confirm_token': preview['confirm_token']}}}
        self.assertIsNone(server.handle(call))
        text, error = tool('vaka_door_control', {'door_id': 3, 'action': 'unlock', 'confirm': True})
        self.assertTrue(error)
        self.assertIn('has no argument confirm', text)
        res = server.handle({'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call', 'params': {'name': 'vaka_doors', 'arguments': [1]}})
        self.assertTrue(res['isError'])
        self.assertEqual(self.stub.actions, [])

    def test_paging_has_a_bound(self):
        self.stub.intercept = lambda h, path, q, body: (h.reply(200, {'doors': [{'id': 1}], 'more_after': True}) or True) \
            if path.endswith('database/door') and 'id' not in q else False
        with mock.patch.object(server, 'MAX_PAGES', 5):
            with self.assertRaisesRegex(VakaError, 'after 5 pages'):
                server.t_doors({})

    def test_a_dripping_websocket_frame_cannot_outlast_the_wait(self):
        original = self.stub.push

        def drip(conn):                # holds no lock: the stub's own answer to the request must not wait for it
            try:
                conn['wfile'].write(bytes([0x81, 126]) + (60000).to_bytes(2, 'big'))
                for _ in range(600):                 # a few bytes at a time, never a whole frame
                    conn['wfile'].write(b'x' * 10)
                    conn['wfile'].flush()
                    time.sleep(0.005)
            except (OSError, ValueError):
                pass

        def slow(conn, message):
            if 'guid' in message or 'door_state' in message:
                if message.get('statuscode') == 1:
                    threading.Thread(target=drip, args=(conn,), daemon=True).start()
                return
            original(conn, message)
        self.stub.push = slow
        preview = server.t_door_control({'door_id': 3, 'action': 'lock'})
        started = time.monotonic()
        with mock.patch.object(server, 'ANSWER_WAIT', 0.5):
            done = server.t_door_control({'door_id': 3, 'action': 'lock', 'confirm_token': preview['confirm_token']})
        self.assertLess(time.monotonic() - started, 2.0)
        self.assertIn('no final answer', done['result'])

    def test_stdio_loop_survives_hostile_lines_and_logs_out_on_sigterm(self):
        env = {'HOME': self.tmp.name, 'PATH': os.environ.get('PATH', ''), 'PYTHONPATH': ROOT, 'VAKA_URL': self.stub.url,
               'VAKA_USER': USER, 'VAKA_PASS': PASSWORD, 'VAKA_SETTINGS': self.settings}
        proc = subprocess.Popen([sys.executable, '-m', 'axema_vaka.server'], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, env=env, cwd=self.tmp.name)
        self.addCleanup(lambda: [f.close() for f in (proc.stdin, proc.stdout, proc.stderr)])
        self.addCleanup(lambda: proc.poll() is None and (proc.kill(), proc.wait()))
        lines = [b'[1,2]', b'5', b'null', b'[' * 100000 + b']' * 100000, b'{"id":1,"method":"ping","x":"\xff\xfe"}',
                 b'{"jsonrpc":"2.0","id":"\\ud800","method":"ping"}',
                 json.dumps({'jsonrpc': '2.0', 'id': 7, 'method': 'tools/call', 'params': {'name': 'vaka_whoami', 'arguments': {}}}).encode(),
                 b'{"jsonrpc":"2.0","id":99,"method":"ping"}']
        proc.stdin.write(b'\n'.join(lines) + b'\n')
        proc.stdin.flush()
        answers = []
        while len(answers) < 4:
            line = proc.stdout.readline()
            if not line:
                break
            answers.append(json.loads(line))
        self.assertEqual([a['id'] for a in answers], [1, '\ud800', 7, 99])
        self.assertEqual(len(self.stub.sessions), 1)
        proc.send_signal(signal.SIGTERM)
        proc.wait(10)
        self.assertEqual(self.stub.sessions, {})


class RestoreTest(Guarded):
    def test_two_copies_in_the_same_second_keep_both(self):
        paths = []
        for pin in ('2222', '3333'):
            preview = server.t_set_person_pin({'person_id': 12, 'pin': pin})
            paths.append(server.t_set_person_pin({'person_id': 12, 'pin': pin, 'confirm_token': preview['confirm_token']})['backup'])
        self.assertNotEqual(paths[0], paths[1])
        with open(paths[0], encoding='utf-8') as fh:
            self.assertEqual(json.load(fh)['pin'], '4711')

    def test_a_backup_that_is_not_one_is_not_kept(self):
        for content in (b'<html>please log in</html>', b''):
            self.stub.intercept = lambda h, path, q, body, content=content: (h.reply(200, content, ctype='text/html') or True) \
                if path.startswith('/files/backup/') else False
            preview = server.t_backup({})
            with self.assertRaisesRegex(VakaError, 'backup was started .* is not a backup.*Nothing was saved'):
                server.t_backup({'confirm_token': preview['confirm_token']})
        folder = os.path.join(self.tmp.name, '.local', 'state', 'axema-vaka', 'downloads')
        self.assertEqual(os.listdir(folder) if os.path.isdir(folder) else [], [])
        self.assertEqual(self.audit_lines()[-1]['saved'], False)

    def test_upload_that_stops_half_way_says_what_exists(self):
        pdf = os.path.join(self.tmp.name, 'rules.pdf')
        with open(pdf, 'wb') as fh:
            fh.write(b'%PDF-1.7 new')
        slots = {slot: -1 for slot in server.FILE_SLOTS}
        self.stub.add('genericfile', id=7, displayname='rules.pdf', type=10)
        self.stub.store_pdf(7, b'%PDF-1.4 old')
        self.stub.add('playlistitem', **dict(slots, id=0, file_id_s1_f1=7))
        preview = server.t_upload_pdf({'path': pdf})
        self.stub.intercept = lambda h, path, q, body: (h.reply(500) or True) if h.command == 'DELETE' and q.get('id') == '7' else False
        with self.assertRaisesRegex(VakaError, r'upload_pdf stopped: .*"slots_moved_to_new_file": \[\{"playlistitem": 0'):
            server.t_upload_pdf({'path': pdf, 'confirm_token': preview['confirm_token']})
        last = self.audit_lines()[-1]
        self.assertEqual((last['op'], last['now']['old_files_still_there'], last['now']['new_file']),
                         ('upload_pdf_incomplete', [7], 'stored and checked'))

    def test_upload_whose_old_file_cannot_be_copied_changes_nothing(self):
        pdf = os.path.join(self.tmp.name, 'rules.pdf')
        with open(pdf, 'wb') as fh:
            fh.write(b'%PDF-1.7 new')
        self.stub.add('genericfile', id=7, displayname='rules.pdf', type=10, source='gone')
        preview = server.t_upload_pdf({'path': pdf})
        with self.assertRaisesRegex(VakaError, 'HTTP 404'):
            server.t_upload_pdf({'path': pdf, 'confirm_token': preview['confirm_token']})
        self.assertEqual(self.changes(), [])


if __name__ == '__main__':
    unittest.main()
