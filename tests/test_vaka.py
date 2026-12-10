import json
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from axema_vaka import client, server  # noqa: E402
from axema_vaka.client import Vaka, VakaError, load_config  # noqa: E402
from stub_vaka import PASSWORD, USER, StubVaka  # noqa: E402


class Base(unittest.TestCase):
    def setUp(self):
        self.stub = StubVaka()
        self.addCleanup(self.stub.close)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.settings = os.path.join(self.tmp.name, 'settings.env')
        self.switch(True)
        env = {'HOME': self.tmp.name, 'VAKA_URL': self.stub.url, 'VAKA_USER': USER, 'VAKA_PASS': PASSWORD,
               'VAKA_AUDIT_DIR': os.path.join(self.tmp.name, 'audit'), 'VAKA_TZ': 'Europe/Stockholm',
               'VAKA_SETTINGS': self.settings}
        patcher = mock.patch.dict(os.environ, env, clear=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        server._config = None
        server._pending.clear()
        self.addCleanup(server.close_session)

    def switch(self, on, text=None, mode=0o600):
        """The settings file with or without VAKA_WRITES=1."""
        with open(self.settings, 'w') as fh:
            fh.write(text if text is not None else ('VAKA_LANG=en\n' + ('VAKA_WRITES=1\n' if on else '')))
        os.chmod(self.settings, mode)

    def writes(self):
        return [r for r in self.stub.requests if r[0] != 'GET']

    def audit_lines(self):
        path = os.path.join(self.tmp.name, 'audit', 'audit.jsonl')
        if not os.path.exists(path):
            return []
        with open(path, encoding='utf-8') as fh:
            return [json.loads(line) for line in fh]


class ClientTest(Base):
    def test_login_get_logout(self):
        self.stub.add('door', name='Front door')
        with Vaka() as v:
            self.assertEqual(v.session['version'], '5.12.0001')
            self.assertEqual(v.get('database/door')['doors'][0]['name'], 'Front door')
        self.assertEqual(self.stub.sessions, {})

    def test_wrong_password(self):
        with self.assertRaisesRegex(VakaError, 'login failed: HTTP 401'):
            Vaka(password='wrong').login()

    def test_failed_login_leaves_no_session_or_socket(self):
        self.stub.force_pwd_change = 1
        v = Vaka()
        with self.assertRaisesRegex(VakaError, 'demands a password change'):
            v.login()
        self.assertEqual((self.stub.logins, self.stub.sessions, v._conn), (1, {}, None))

    def test_gateway_error_names_the_backend(self):
        self.stub.fail_status = 502
        with self.assertRaisesRegex(VakaError, 'HTTP 502.*backend on the controller is not answering'):
            Vaka().login()

    def test_unreachable_box(self):
        self.stub.close()
        with self.assertRaisesRegex(VakaError, 'cannot connect to Vaka at 127.0.0.1'):
            Vaka().login()

    def test_plain_http_refused_off_loopback(self):
        with self.assertRaisesRegex(VakaError, 'plain http'):
            client.Config(url='http://vaka.example.com/admin', user='u', password='p')
        client.Config(url='http://vaka.example.com/admin', user='u', password='p', allow_http=True)
        with self.assertRaisesRegex(VakaError, 'plain http'):       # the name is local, the address is not
            client.Config(url='http://localhost/admin', user='u', password='p', connect_ip='192.0.2.5')

    def test_settings_and_secrets_files(self):
        settings = os.path.join(self.tmp.name, 'settings.env')
        secret = os.path.join(self.tmp.name, 'secrets.env')
        with open(settings, 'w') as fh:
            fh.write('# where the box is\nVAKA_URL=https://vaka.example.com/admin\nVAKA_CONNECT_IP=192.0.2.3\nVAKA_LANG="sv"\n')
        with open(secret, 'w') as fh:
            fh.write("VAKA_USER=someone@example.com\nexport VAKA_PASS='s3cret'\n")
        os.chmod(secret, 0o644)
        with self.assertRaisesRegex(VakaError, 'readable by others'):
            load_config(settings, secret, environ={})
        os.chmod(secret, 0o600)
        cfg = load_config(settings, secret, environ={})
        self.assertEqual((cfg.host, cfg.port, cfg.api_path, cfg.connect_ip, cfg.lang, cfg.password),
                         ('vaka.example.com', 443, '/admin/web_client/', '192.0.2.3', 'sv', 's3cret'))
        self.assertEqual(load_config(settings, secret, environ={'VAKA_LANG': 'en'}).lang, 'en')
        with open(settings, 'a') as fh:
            fh.write('VAKA_PASS=oops\n')
        with self.assertRaisesRegex(VakaError, 'move it to the secrets file'):
            load_config(settings, secret, environ={})

    def test_export_events_writes_one_private_file_per_month(self):
        out = os.path.join(self.tmp.name, 'events')
        with mock.patch('builtins.print'):
            self.assertEqual(client.export_months(out, 2), 0)
        names = sorted(os.listdir(out))
        self.assertEqual(len(names), 2)
        self.assertRegex(names[0], r'^events-\d{4}-\d{2}\.csv$')
        self.assertEqual(os.stat(os.path.join(out, names[0])).st_mode & 0o777, 0o600)
        with open(os.path.join(out, names[0]), 'rb') as fh:
            self.assertTrue(fh.read().startswith(b'\xef\xbb\xbfTime;Source;Event'))

    def test_cli_refuses_a_write_without_the_flag(self):
        with mock.patch('sys.stderr'):
            self.assertEqual(client.main(['put', 'database/door', '{"id": 0}']), 2)
        self.assertEqual(self.stub.logins, 0)

    def test_fetch_file_stays_under_files(self):
        with Vaka() as v:
            for sneaky in ('../admin/web_client/command', 'a/../../x', '/etc/passwd', 'a\\b', '..', 'x/./y', '', 'a\nb'):
                with self.assertRaisesRegex(VakaError, 'not a file name'):
                    v.fetch_file(sneaky)
        self.assertEqual([r for r in self.stub.requests if 'command' in r[1]], [])

    def test_profiles_keep_systems_apart(self):
        for name, url in (('north', 'https://north.example.com/admin'), ('south', 'https://south.example.com/admin')):
            folder = os.path.join(self.tmp.name, '.config', 'axema-vaka', name)
            os.makedirs(folder)
            with open(os.path.join(folder, 'settings.env'), 'w') as fh:
                fh.write(f'VAKA_URL={url}\n')
            with open(os.path.join(folder, 'secrets.env'), 'w') as fh:
                fh.write(f'VAKA_USER=agent@{name}.example.com\nVAKA_PASS=pw-{name}\n')
            os.chmod(os.path.join(folder, 'secrets.env'), 0o600)
        home = {'HOME': self.tmp.name}
        with mock.patch.dict(os.environ, home, clear=True):
            north = load_config(environ=dict(home, VAKA_PROFILE='north'))
            south = load_config(environ=dict(home, VAKA_PROFILE='south'))
        self.assertEqual((north.host, north.password, south.host, south.password),
                         ('north.example.com', 'pw-north', 'south.example.com', 'pw-south'))
        state = os.path.join(self.tmp.name, '.local', 'state', 'axema-vaka')
        self.assertEqual((north.audit_dir, north.download_dir, south.audit_dir),
                         (os.path.join(state, 'north', 'audit'), os.path.join(state, 'north', 'downloads'),
                          os.path.join(state, 'south', 'audit')))
        for bad in ('../north', 'a/b', '..', 'a b'):
            with self.assertRaisesRegex(VakaError, 'not a plain name'):
                load_config(environ=dict(home, VAKA_PROFILE=bad))
        with self.assertRaisesRegex(VakaError, "profile 'west' has no folder"):
            load_config(environ=dict(home, VAKA_PROFILE='west'))
        os.makedirs(os.path.join(self.tmp.name, '.config', 'axema-vaka', 'west'))
        with self.assertRaisesRegex(VakaError, 'VAKA_URL, VAKA_USER, VAKA_PASS not set .*axema-vaka/west/settings.env'):
            load_config(environ=dict(home, VAKA_PROFILE='west'))

    def test_missing_settings_named(self):
        with self.assertRaisesRegex(VakaError, 'VAKA_URL, VAKA_USER, VAKA_PASS not set'):
            load_config(environ={'HOME': self.tmp.name})


class ServerTest(Base):
    def setUp(self):
        super().setUp()
        self.person = self.stub.add('person', id=12, name='Flat 1', email='', pin='4711', password='', organisationgroup_id=3,
                                    is_main_item=1, main_item_record=-1, force_pwd_change=0)
        self.stub.add('organisationgroup', id=3, name='Residents')
        self.group = self.stub.add('accessgroup', id=5, name='Entrance', groupcode=1234, timeschedule_id=0,
                                   door_bitmap_timegroup_0=[0b101] + [0] * 31)
        for i, name in enumerate(['Front door', 'Cellar', 'Laundry']):
            self.stub.add('door', id=i, name=name, timeschedule_id=0)

    def test_codes_are_redacted_until_asked(self):
        rec = server.t_get({'table': 'person', 'id': 12})
        self.assertEqual(rec['pin'], '<set>')
        self.assertEqual(server.t_get({'table': 'person', 'id': 12, 'reveal_codes': True})['pin'], '4711')
        group = server.t_get({'table': 'accessgroup', 'id': 5})
        self.assertEqual(group['groupcode'], '<set>')
        self.assertEqual(group['door_bitmap_timegroup_0_doors'], ['Front door', 'Laundry'])

    def test_update_needs_a_preview_token(self):
        preview = server.t_update({'table': 'person', 'id': 12, 'fields': {'name': 'Flat 1A'}})
        self.assertIn('PREVIEW ONLY', preview['result'])
        self.assertEqual(preview['changes'], {'name': {'from': 'Flat 1', 'to': 'Flat 1A'}})
        self.assertEqual(self.writes(), [])
        with self.assertRaisesRegex(VakaError, 'confirm_token is not valid'):
            server.t_update({'table': 'person', 'id': 12, 'fields': {'name': 'Flat 1A'}, 'confirm_token': 'true'})
        with self.assertRaisesRegex(VakaError, 'confirm_token is not valid'):
            server.t_update({'table': 'person', 'id': 12, 'fields': {'name': 'Other'}, 'confirm_token': preview['confirm_token']})
        with self.assertRaisesRegex(VakaError, 'confirm_token is not valid'):      # that attempt used the token up
            server.t_update({'table': 'person', 'id': 12, 'fields': {'name': 'Flat 1A'}, 'confirm_token': preview['confirm_token']})
        self.assertEqual(self.writes(), [])
        preview = server.t_update({'table': 'person', 'id': 12, 'fields': {'name': 'Flat 1A'}})
        done = server.t_update({'table': 'person', 'id': 12, 'fields': {'name': 'Flat 1A'}, 'confirm_token': preview['confirm_token']})
        self.assertEqual(done['result'], 'WRITTEN')
        self.assertEqual(self.stub.tables['person'][12]['name'], 'Flat 1A')
        with open(done['backup'], encoding='utf-8') as fh:
            self.assertEqual(json.load(fh)['name'], 'Flat 1')
        self.assertEqual(os.stat(done['backup']).st_mode & 0o777, 0o600)
        self.assertEqual(self.audit_lines()[0]['op'], 'update')

    def test_token_dies_when_the_record_changed_after_the_preview(self):
        preview = server.t_set_door_code({'accessgroup_id': 5, 'code': '9876'})
        self.assertEqual(preview['changes']['groupcode'], {'from': '<set>', 'to': '<new value>'})
        self.stub.tables['accessgroup'][5]['groupcode'] = 5555
        with self.assertRaisesRegex(VakaError, 'confirm_token is not valid'):
            server.t_set_door_code({'accessgroup_id': 5, 'code': '9876', 'confirm_token': preview['confirm_token']})
        self.assertEqual(self.stub.tables['accessgroup'][5]['groupcode'], 5555)

    def test_doors_and_accessgroups(self):
        self.stub.add('timeschedule', id=0, name='Always')
        self.assertEqual(server.t_doors({})[2], {'id': 2, 'name': 'Laundry', 'timeschedule': 'Always'})
        group = server.t_accessgroups({})[0]
        self.assertEqual((group['door_code'], group['doors_tg0']), ('<set>', ['Front door', 'Laundry']))
        self.assertEqual(server.t_accessgroups({'reveal_codes': True})[0]['door_code'], 1234)

    def test_pin_and_operator_password(self):
        with self.assertRaisesRegex(VakaError, 'digits only'):
            server.t_set_person_pin({'person_id': 12, 'pin': 'abcd'})
        preview = server.t_set_person_pin({'person_id': 12, 'pin': '9001'})
        self.assertNotIn('9001', json.dumps(preview))
        server.t_set_person_pin({'person_id': 12, 'pin': '9001', 'confirm_token': preview['confirm_token']})
        self.assertEqual(self.stub.tables['person'][12]['pin'], '9001')
        self.assertNotIn('9001', json.dumps(self.audit_lines()))
        preview = server.t_set_operator_password({'person_id': 12, 'password': 'new pass'})
        self.assertNotIn(client.password_hash('new pass'), json.dumps(preview))
        server.t_set_operator_password({'person_id': 12, 'password': 'new pass', 'confirm_token': preview['confirm_token']})
        self.assertEqual(self.stub.tables['person'][12]['password'], client.password_hash('new pass'))
        self.assertEqual(self.stub.tables['person'][12]['force_pwd_change'], 1)

    def test_token_works_once_and_expires(self):
        fields = {'view_time': 10}
        preview = server.t_create({'table': 'playlistitem', 'fields': fields})
        again = server.t_create({'table': 'playlistitem', 'fields': fields})
        self.assertNotEqual(preview['confirm_token'], again['confirm_token'])
        with self.assertRaisesRegex(VakaError, 'confirm_token is not valid'):       # the newer preview retired it
            server.t_create({'table': 'playlistitem', 'fields': fields, 'confirm_token': preview['confirm_token']})
        server.t_create({'table': 'playlistitem', 'fields': fields, 'confirm_token': again['confirm_token']})
        with self.assertRaisesRegex(VakaError, 'confirm_token is not valid'):
            server.t_create({'table': 'playlistitem', 'fields': fields, 'confirm_token': again['confirm_token']})
        self.assertEqual(len(self.stub.tables['playlistitem']), 1)
        last = server.t_create({'table': 'playlistitem', 'fields': fields})
        with mock.patch.object(server, 'TOKEN_TTL', -1):
            with self.assertRaisesRegex(VakaError, 'confirm_token is not valid'):
                server.t_create({'table': 'playlistitem', 'fields': fields, 'confirm_token': last['confirm_token']})
        self.assertEqual(len(self.stub.tables['playlistitem']), 1)

    def test_door_code_is_written_and_stays_out_of_the_log(self):
        preview = server.t_set_door_code({'accessgroup_id': 5, 'code': '9876'})
        done = server.t_set_door_code({'accessgroup_id': 5, 'code': '9876', 'confirm_token': preview['confirm_token']})
        self.assertEqual((done['result'], self.stub.tables['accessgroup'][5]['groupcode']), ('WRITTEN', 9876))
        self.assertNotIn('9876', json.dumps([preview, done, self.audit_lines()]))
        self.assertNotIn('1234', json.dumps([preview, done, self.audit_lines()]))

    def test_other_secret_looking_fields_are_redacted_too(self):
        shown = server.redact({'smtp_password': 'x', 'entry_pin': '1', 'api_secret': 'y', 'name': 'ok', 'pin': '', 'spinner': 3})
        self.assertEqual(shown, {'smtp_password': '<set>', 'entry_pin': '<set>', 'api_secret': '<set>', 'name': 'ok',
                                 'pin': '<empty>', 'spinner': 3})

    def test_audit_files_are_made_private_even_if_they_were_not(self):
        os.makedirs(os.path.join(self.tmp.name, 'audit'))
        log = os.path.join(self.tmp.name, 'audit', 'audit.jsonl')
        with open(log, 'w'):
            pass
        os.chmod(log, 0o644)
        preview = server.t_update({'table': 'person', 'id': 12, 'fields': {'name': 'X'}})
        server.t_update({'table': 'person', 'id': 12, 'fields': {'name': 'X'}, 'confirm_token': preview['confirm_token']})
        self.assertEqual(os.stat(log).st_mode & 0o777, 0o600)

    def test_door_code_rules(self):
        with self.assertRaisesRegex(VakaError, 'leading zero'):
            server.t_set_door_code({'accessgroup_id': 5, 'code': '0123'})
        with self.assertRaisesRegex(VakaError, 'digits only'):
            server.t_set_door_code({'accessgroup_id': 5, 'code': '12a4'})

    def test_door_in_accessgroup(self):
        args = {'accessgroup_id': 5, 'door_id': 1, 'member': True}
        preview = server.t_door_in_accessgroup(args)
        self.assertEqual(preview['changes']['door_bitmap_timegroup_0'], {'members_from': [0, 2], 'members_to': [0, 1, 2]})
        server.t_door_in_accessgroup(dict(args, confirm_token=preview['confirm_token']))
        self.assertEqual(self.stub.tables['accessgroup'][5]['door_bitmap_timegroup_0'][0], 0b111)
        args = {'accessgroup_id': 5, 'door_id': 0, 'member': False}
        preview = server.t_door_in_accessgroup(args)
        server.t_door_in_accessgroup(dict(args, confirm_token=preview['confirm_token']))
        self.assertEqual(self.stub.tables['accessgroup'][5]['door_bitmap_timegroup_0'][0], 0b110)

    def test_table_name_cannot_carry_a_path(self):
        for sneaky in ('door/../../command', '../command', 'door?x=1', 'Door', ''):
            for tool in (server.t_get, server.t_list):
                with self.assertRaisesRegex(VakaError, 'unknown table'):
                    tool({'table': sneaky, 'id': 0})
            for tool in (server.t_update, server.t_create, server.t_delete):
                with self.assertRaisesRegex(VakaError, 'not writable'):
                    tool({'table': sneaky, 'id': 0, 'fields': {}})
        self.assertEqual(self.stub.requests, [])
        self.assertEqual(self.stub.logins, 0)

    def test_unknown_field_and_read_only_table(self):
        with self.assertRaisesRegex(VakaError, 'unknown field'):
            server.t_update({'table': 'person', 'id': 12, 'fields': {'nmae': 'x'}})
        with self.assertRaisesRegex(VakaError, 'not writable'):
            server.t_update({'table': 'event', 'id': 1, 'fields': {'x': 1}})

    def test_create_and_delete(self):
        fields = {'name': 'New operator', 'email': 'new@example.com', 'password_plain': 'pw'}
        preview = server.t_create({'table': 'person', 'fields': fields})
        self.assertEqual(preview['would_create']['password'], '<set>')
        self.assertEqual(len(self.stub.tables['person']), 1)
        made = server.t_create({'table': 'person', 'fields': fields, 'confirm_token': preview['confirm_token']})
        self.assertEqual(self.stub.tables['person'][made['id']]['password'], client.password_hash('pw'))
        self.assertEqual(self.stub.tables['person'][made['id']]['force_pwd_change'], 1)
        preview = server.t_delete({'table': 'person', 'id': made['id']})
        self.assertIn(made['id'], self.stub.tables['person'])
        gone = server.t_delete({'table': 'person', 'id': made['id'], 'confirm_token': preview['confirm_token']})
        self.assertEqual(gone['result'], 'DELETED')
        self.assertNotIn(made['id'], self.stub.tables['person'])

    def test_reservation_domain_is_worked_out(self):
        fields = {'reservation_object': 17, 'person': 12, 'start_time': 1, 'stop_time': 2}
        preview = server.t_create({'table': 'reservation', 'fields': fields})
        self.assertEqual(preview['query'], {'domain_id': 2})
        server.t_create({'table': 'reservation', 'fields': fields, 'confirm_token': preview['confirm_token']})
        self.assertEqual(self.writes()[-1], ('POST', 'database/reservation', {'domain_id': '2'}))

    def test_list_pages_when_the_box_cuts_the_list(self):
        for i in range(20, 31):
            self.stub.add('person', id=i, name=f'Flat {i}', email='')
        self.stub.page_cap = 4
        self.assertEqual(server.t_list({'table': 'person'})['total'], 12)
        self.assertEqual(server.t_find_person({'query': 'flat 3'})['persons'][0]['id'], 30)
        self.assertEqual(server.t_list({'table': 'person', 'limit': 5})['returned'], 5)

    def test_raw_get_reads_run_but_actions_wait_for_a_token(self):
        self.assertEqual(len(server.t_raw({'method': 'GET', 'path': 'database/door'})['doors']), 3)
        preview = server.t_raw({'method': 'GET', 'path': 'command', 'params': {'type': 1}})
        self.assertIn('PREVIEW ONLY', preview['result'])
        self.assertEqual(self.stub.actions, [])
        server.t_raw({'method': 'GET', 'path': 'command', 'params': {'type': 1}, 'confirm_token': preview['confirm_token']})
        self.assertEqual(self.stub.actions, [('command', {'type': '1'})])
        self.assertEqual(self.audit_lines()[-1]['op'], 'raw')
        with self.assertRaisesRegex(VakaError, 'confirm_token is not valid'):       # one token, one call
            server.t_raw({'method': 'GET', 'path': 'command', 'params': {'type': 1}, 'confirm_token': preview['confirm_token']})
        self.assertEqual(len(self.stub.actions), 1)
        # a query parameter may carry the same name as one of the client's own arguments
        preview = server.t_raw({'method': 'PUT', 'path': 'door_control', 'params': {'method': 1, 'path': 'x', 'body': 'y', 'guid': 'g', 'domain': 0, 'door': 2}})
        server.t_raw({'method': 'PUT', 'path': 'door_control', 'params': {'method': 1, 'path': 'x', 'body': 'y', 'guid': 'g', 'domain': 0, 'door': 2},
                      'confirm_token': preview['confirm_token']})
        self.assertEqual(self.stub.actions[-1][1]['method'], '1')
        self.stub.actions.pop()
        with self.assertRaisesRegex(VakaError, 'session/'):
            server.t_raw({'method': 'GET', 'path': 'session/logout'})
        for sneaky in ('database/../../files/backup/x', 'database/%2e%2e/command', 'database/..%2fcommand',
                       'database/door?x=1', 'database//command'):
            with self.assertRaisesRegex(VakaError, 'plain path'):
                server.t_raw({'method': 'GET', 'path': sneaky})
        self.assertEqual(len(self.stub.actions), 1)

    def test_events_and_bookings(self):
        events = server.t_events({'contains': 'denied'})
        self.assertEqual((events['count'], events['columns']), (1, 'Time;Source;Event;User;Event Id;Operation'))
        latest = server.t_events({'limit': 1})
        self.assertEqual((latest['count'], latest['showing']), (2, 'the 1 newest of 2, newest first'))
        self.assertTrue(latest['rows'][0].startswith('2026-01-01 11:00'))
        self.assertTrue(server.t_events({})['rows'][1].startswith('2026-01-01 10:00'))
        far = 10 ** 9
        self.stub.add('reservationobject', id=3, name='Laundry room')
        self.stub.list_fields['reservation'] = ['id', 'person', 'start_time', 'stop_time', 'reservation_status']
        self.stub.add('reservation', person=12, reservation_object=3, start_time=far, stop_time=far + 3600, reservation_status=0)
        self.stub.add('reservation', person=12, reservation_object=3, start_time=10, stop_time=20, reservation_status=1)
        booking = server.t_bookings({})
        self.assertEqual([(b['person'], b['object'], b['object_id']) for b in booking], [('Flat 1', 'Laundry room', 3)])
        self.assertEqual([b['status_name'] for b in server.t_bookings({'include_past': True})], ['used', 'unused'])

    def test_one_login_serves_the_calls_that_follow(self):
        server.t_doors({})
        server.t_whoami({})
        preview = server.t_door_in_accessgroup({'accessgroup_id': 5, 'door_id': 1, 'member': True})
        server.t_door_in_accessgroup({'accessgroup_id': 5, 'door_id': 1, 'member': True, 'confirm_token': preview['confirm_token']})
        self.assertEqual((self.stub.logins, len(self.stub.sessions)), (1, 1))
        server.close_session()
        self.assertEqual(self.stub.sessions, {})

    def test_a_session_the_box_ended_is_replaced_without_losing_the_call(self):
        server.t_doors({})
        self.stub.sessions.clear()                    # timed out, box restarted, or someone logged in as the operator
        preview = server.t_update({'table': 'person', 'id': 12, 'fields': {'name': 'Flat 1B'}})
        self.stub.sessions.clear()
        done = server.t_update({'table': 'person', 'id': 12, 'fields': {'name': 'Flat 1B'}, 'confirm_token': preview['confirm_token']})
        self.assertEqual((done['result'], self.stub.tables['person'][12]['name']), ('WRITTEN', 'Flat 1B'))
        self.stub.sessions.clear()
        self.assertEqual(server.t_events({})['count'], 2)       # the export carries the session token in its query
        self.assertEqual(self.stub.logins, 4)

    def test_idle_session_is_logged_out(self):
        with mock.patch.dict(os.environ, {'VAKA_SESSION_IDLE': '0.2'}):
            server._config = None
            server.t_doors({})
            self.assertEqual(len(self.stub.sessions), 1)
            deadline = time.monotonic() + 3
            while self.stub.sessions and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertEqual(self.stub.sessions, {})
            server.t_doors({})
            self.assertEqual(self.stub.logins, 2)

    def test_session_idle_zero_logs_in_and_out_every_time(self):
        with mock.patch.dict(os.environ, {'VAKA_SESSION_IDLE': '0'}):
            server._config = None
            server.t_doors({})
            server.t_doors({})
            self.assertEqual((self.stub.logins, self.stub.sessions), (2, {}))


class ActionTest(Base):
    def setUp(self):
        super().setUp()
        self.stub.add('system', id=0, name='Test House', ntp_activated=0)
        self.stub.add('door', id=3, name='Front door', allow_pc_remote_control=1, open_time=7)
        self.stub.add('door', id=57, name='Garage', allow_pc_remote_control=1, open_time=5)
        self.stub.add('door', id=4, name='Vault', allow_pc_remote_control=0, open_time=5)

    def test_websocket_reports_door_state(self):
        self.stub.door_states[57] = {'open': True}
        one = server.t_door_status({'door_id': 57})
        self.assertEqual(one, [{'id': 57, 'name': 'Garage', 'online': True, 'open': True, 'unlocked': False, 'alert': False}])
        self.assertEqual([d['id'] for d in server.t_door_status({})], [3, 4, 57])
        with self.assertRaisesRegex(VakaError, 'door id 99 not found'):
            server.t_door_status({'door_id': 99})
        self.assertEqual(self.stub.logins, 1)

    def test_door_control_sends_what_the_app_sends_and_reports_the_answer(self):
        preview = server.t_door_control({'door_id': 57, 'action': 'unlock_briefly'})
        self.assertIn('PREVIEW ONLY', preview['result'])
        self.assertEqual((preview['door'], preview['state_now']['unlocked']), ('Garage', False))
        self.assertEqual(self.stub.actions, [])
        done = server.t_door_control({'door_id': 57, 'action': 'unlock_briefly', 'confirm_token': preview['confirm_token']})
        (name, query), = self.stub.actions
        self.assertEqual((name, query['domain'], query['door'], query['method']), ('door_control', '1', '7', '1'))
        self.assertRegex(query['guid'], r'^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$')
        self.assertEqual((done['result'], done['controller_answers'], done['state_after']['unlocked']),
                         ('EXECUTED', ['accepted', 'executed'], True))
        self.assertEqual(self.audit_lines()[-1]['answers'], [1, 3])
        with self.assertRaisesRegex(VakaError, 'confirm_token is not valid'):       # one approval, one unlock
            server.t_door_control({'door_id': 57, 'action': 'unlock_briefly', 'confirm_token': preview['confirm_token']})
        self.assertEqual(len(self.stub.actions), 1)

    def test_door_control_says_when_the_controller_refuses_or_stays_silent(self):
        self.stub.door_answer = 8
        preview = server.t_door_control({'door_id': 3, 'action': 'unlock'})
        done = server.t_door_control({'door_id': 3, 'action': 'unlock', 'confirm_token': preview['confirm_token']})
        self.assertEqual(done['result'], 'NOT DONE, the controller answered: denied: alarm is armed')
        self.stub.door_answer = None
        preview = server.t_door_control({'door_id': 3, 'action': 'lock'})
        with mock.patch.object(server, 'ANSWER_WAIT', 0.4):
            done = server.t_door_control({'door_id': 3, 'action': 'lock', 'confirm_token': preview['confirm_token']})
        self.assertIn('no final answer', done['result'])
        self.assertEqual(done['controller_answers'], ['accepted'])

    def test_door_control_refuses_what_vaka_does_not_allow(self):
        with self.assertRaisesRegex(VakaError, 'remote control is switched off for door 4'):
            server.t_door_control({'door_id': 4, 'action': 'unlock_briefly'})
        with self.assertRaisesRegex(VakaError, 'action must be one of'):
            server.t_door_control({'door_id': 3, 'action': 'open_forever'})
        self.assertEqual(self.stub.actions, [])

    def test_alarms_and_acknowledging_one(self):
        now = int(time.time()) - 946684800
        self.stub.add('event', sequence_number=900, ts=now - 60, evt_type=5, evt_defined_alarm=1, alarm_acknowledged=0, name='Cellar')
        self.stub.add('event', sequence_number=901, ts=now - 30, evt_type=5, evt_defined_alarm=1, alarm_acknowledged=1, name='Attic')
        self.stub.add('event', sequence_number=902, ts=now - 10, evt_type=1, evt_defined_alarm=0, alarm_acknowledged=0, name='Flat 1')
        alarms = server.t_alarms({})
        self.assertEqual((alarms['unacknowledged'], alarms['alarms'][0]['sequence_number']), (1, 900))
        preview = server.t_ack_alarm({'sequence_number': 900})
        self.assertEqual(self.stub.actions, [])
        done = server.t_ack_alarm({'sequence_number': 900, 'confirm_token': preview['confirm_token']})
        self.assertEqual((done['result'], self.stub.actions), ('ACKNOWLEDGED', [('event_ack', {'event_id': '900'})]))
        self.assertEqual(server.t_alarms({})['unacknowledged'], 0)
        self.assertIn('no change needed', server.t_ack_alarm({'sequence_number': 901})['result'])
        with self.assertRaisesRegex(VakaError, 'no event with sequence number 5'):
            server.t_ack_alarm({'sequence_number': 5})

    def test_set_clock(self):
        self.stub.clock_skew = 95
        preview = server.t_set_clock({})
        self.assertAlmostEqual(preview['controller_clock_minus_this_machine_seconds'], 95, delta=2)
        self.assertEqual(self.stub.actions, [])
        done = server.t_set_clock({'confirm_token': preview['confirm_token']})
        self.assertEqual(done['result'], 'SET')
        self.assertAlmostEqual(done['difference_after_seconds'], 0, delta=2)
        self.assertEqual(self.stub.actions[0][0], 'set_time')

    def test_backup_is_made_and_saved(self):
        preview = server.t_backup({'notes': 'before the change'})
        self.assertEqual((preview['system_name'], self.stub.actions), ('Test House', []))
        done = server.t_backup({'notes': 'before the change', 'confirm_token': preview['confirm_token']})
        self.assertEqual(self.stub.actions, [('backup', {'notes': 'before the change', 'flags': '0'})])
        self.assertEqual(os.path.basename(done['saved_to']), '20260101-120000-Test House.bak')
        with open(done['saved_to'], 'rb') as fh:
            self.assertEqual(fh.read(), b'PK\x03\x04BACKUP before the change')
        self.assertEqual(os.stat(done['saved_to']).st_mode & 0o777, 0o600)
        self.assertEqual(self.audit_lines()[-1]['finished'], True)

    def test_backup_that_never_finishes_is_reported(self):
        preview = server.t_backup({})
        with mock.patch.object(server, 'BACKUP_WAIT', 0.4), mock.patch.object(self.stub, 'broadcast', lambda *a: None):
            with self.assertRaisesRegex(VakaError, 'did not report it finished'):
                server.t_backup({'confirm_token': preview['confirm_token']})
        self.assertEqual(self.audit_lines()[-1], dict(self.audit_lines()[-1], op='backup', finished=False))


class FileTest(Base):
    def setUp(self):
        super().setUp()
        self.pdf = os.path.join(self.tmp.name, 'rules.pdf')
        with open(self.pdf, 'wb') as fh:
            fh.write(b'%PDF-1.7 new rules')
        slots = {slot: -1 for slot in server.FILE_SLOTS}
        self.old = self.stub.add('genericfile', id=7, displayname='rules.pdf', type=10)
        self.stub.store_pdf(7, b'%PDF-1.4 old rules')
        self.stub.add('playlistitem', **dict(slots, id=0, file_id_s1_f1=7, view_time=10))
        self.stub.add('playlistitem', **dict(slots, id=1, file_id_s2_f2=7, view_time=10))

    def test_upload_replaces_the_old_file_after_the_new_one_is_in_place(self):
        preview = server.t_upload_pdf({'path': self.pdf})
        self.assertEqual(preview['replaces_file_ids'], [7])
        self.assertEqual(len(preview['playlist_slots_moved_to_new_file']), 2)
        self.assertEqual(self.writes(), [])
        done = server.t_upload_pdf({'path': self.pdf, 'confirm_token': preview['confirm_token']})
        new = done['id']
        self.assertEqual(self.stub.pdfs, {new: b'%PDF-1.7 new rules'})
        record = dict(self.stub.tables['genericfile'][new])
        record.pop('source')
        self.assertEqual(record, {'displayname': 'rules.pdf', 'type': 10, 'is_main_item': 1, 'web_access': 1, 'id': new})
        with open(done['copies_of_removed_files'][0], 'rb') as fh:
            self.assertEqual(fh.read(), b'%PDF-1.4 old rules')
        self.assertNotIn(7, self.stub.tables['genericfile'])
        self.assertEqual(self.stub.tables['playlistitem'][0]['file_id_s1_f1'], new)
        self.assertEqual(self.stub.tables['playlistitem'][1]['file_id_s2_f2'], new)
        order = [r[:2] for r in self.writes()]
        self.assertLess(order.index(('PUT', 'pdf/genericfile')), order.index(('DELETE', 'database/genericfile')))

    def test_failed_upload_leaves_the_old_file_alone(self):
        preview = server.t_upload_pdf({'path': self.pdf})
        self.stub.fail_pdf_upload = True
        with self.assertRaisesRegex(VakaError, 'may or may not have been applied.*"new_file": "removed again"'):
            server.t_upload_pdf({'path': self.pdf, 'confirm_token': preview['confirm_token']})
        states = [(line['op'], line.get('step'), line.get('state')) for line in self.audit_lines()]
        self.assertEqual(states, [('upload_pdf', 'create the file record', 'sending'), ('upload_pdf', 'create the file record', 'accepted'),
                                  ('upload_pdf', 'store the PDF', 'sending'), ('upload_pdf', 'store the PDF', 'unknown'),
                                  ('upload_pdf', 'remove the new record again', 'sending'),
                                  ('upload_pdf', 'remove the new record again', 'accepted'), ('upload_pdf_incomplete', None, None)])
        self.assertEqual(list(self.stub.tables['genericfile']), [7])
        self.assertEqual(self.stub.pdfs, {7: b'%PDF-1.4 old rules'})
        self.assertEqual(self.stub.tables['playlistitem'][0]['file_id_s1_f1'], 7)

    def test_upload_the_box_garbled_keeps_the_old_file(self):
        preview = server.t_upload_pdf({'path': self.pdf})
        self.stub.corrupt_pdf_upload = True
        with mock.patch.object(server, 'STORE_WAIT', 0.6):
            with self.assertRaisesRegex(VakaError, 'stored something else.*removed again'):
                server.t_upload_pdf({'path': self.pdf, 'confirm_token': preview['confirm_token']})
        self.assertEqual(list(self.stub.tables['genericfile']), [7])
        self.assertEqual(self.stub.tables['playlistitem'][0]['file_id_s1_f1'], 7)

    def test_upload_waits_for_the_box_to_store_the_file(self):
        preview = server.t_upload_pdf({'path': self.pdf})
        self.stub.slow_store = 2
        done = server.t_upload_pdf({'path': self.pdf, 'confirm_token': preview['confirm_token']})
        self.assertEqual((done['result'], done['removed_file_ids']), ('UPLOADED', [7]))

    def test_upload_reports_slots_left_pointing_at_a_reused_id(self):
        self.stub.tables['playlistitem'][1]['file_id_s3_f1'] = 8        # 8 is the id the next file gets
        preview = server.t_upload_pdf({'path': self.pdf, 'display_name': 'other.pdf'})
        done = server.t_upload_pdf({'path': self.pdf, 'display_name': 'other.pdf', 'confirm_token': preview['confirm_token']})
        self.assertEqual(done['id'], 8)
        self.assertIn('"playlistitem": 1, "slot": "file_id_s3_f1"', done['warning'])

    def test_download(self):
        folder = os.path.join(self.tmp.name, '.local', 'state', 'axema-vaka', 'downloads')
        got = server.t_download_file({'id': 7})
        self.assertEqual((got['bytes'], got['saved_to']), (18, os.path.join(folder, 'rules.pdf')))
        with open(got['saved_to'], 'rb') as fh:
            self.assertEqual(fh.read(), b'%PDF-1.4 old rules')
        self.assertEqual(os.stat(got['saved_to']).st_mode & 0o777, 0o600)
        with self.assertRaisesRegex(VakaError, 'exists already'):
            server.t_download_file({'id': 7})
        # a name cannot point anywhere else: only its last part is used, inside the download directory
        target = os.path.join(self.tmp.name, 'authorized_keys')
        got = server.t_download_file({'id': 7, 'name': '../../../../authorized_keys'})
        self.assertEqual(got['saved_to'], os.path.join(folder, 'authorized_keys.pdf'))
        self.assertFalse(os.path.exists(target))
        os.symlink(target, os.path.join(folder, 'link.pdf'))
        with self.assertRaises((VakaError, OSError)):
            server.t_download_file({'id': 7, 'name': 'link.pdf'})
        self.assertFalse(os.path.exists(target))
        with self.assertRaisesRegex(VakaError, 'not a usable file name'):
            server.t_download_file({'id': 7, 'name': '.bashrc'})
        key = self.stub.add('genericfile', displayname='', type=12, source='k')
        self.stub.files['k'] = b'-----BEGIN PRIVATE KEY-----'
        with self.assertRaisesRegex(VakaError, 'only saves PDFs'):
            server.t_download_file({'id': key, 'name': 'key.pem'})
        self.assertEqual(server.t_get({'table': 'genericfile', 'id': 7})['displayname'], 'rules.pdf')

    def test_changed_file_needs_a_new_preview(self):
        preview = server.t_upload_pdf({'path': self.pdf})
        with open(self.pdf, 'ab') as fh:
            fh.write(b' and one more')
        with self.assertRaisesRegex(VakaError, 'confirm_token is not valid'):
            server.t_upload_pdf({'path': self.pdf, 'confirm_token': preview['confirm_token']})

    def test_not_a_pdf(self):
        other = os.path.join(self.tmp.name, 'notes.txt')
        with open(other, 'w') as fh:
            fh.write('hello')
        with self.assertRaisesRegex(VakaError, 'not a PDF'):
            server.t_upload_pdf({'path': other})

    def test_delete_file_empties_the_slots(self):
        with self.assertRaisesRegex(VakaError, 'use vaka_delete_file'):
            server.t_delete({'table': 'genericfile', 'id': 7})
        preview = server.t_delete_file({'id': 7})
        self.assertEqual(len(preview['playlist_slots_emptied']), 2)
        self.assertIn(7, self.stub.tables['genericfile'])
        done = server.t_delete_file({'id': 7, 'confirm_token': preview['confirm_token']})
        self.assertEqual(done['result'], 'DELETED')
        with open(done['copy_of_file'], 'rb') as fh:
            self.assertEqual(fh.read(), b'%PDF-1.4 old rules')
        self.assertEqual(self.stub.tables['genericfile'], {})
        self.assertEqual(self.stub.tables['playlistitem'][0]['file_id_s1_f1'], -1)
        self.assertEqual(self.stub.tables['playlistitem'][1]['file_id_s2_f2'], -1)

    def test_files_listing(self):
        files = server.t_files({})
        self.assertEqual(files[0]['type_name'], 'pdf')
        self.assertEqual(files[0]['displayname'], 'rules.pdf')
        self.assertEqual(files[0]['shown_in'], [{'playlistitem': 0, 'slot': 'file_id_s1_f1'},
                                                {'playlistitem': 1, 'slot': 'file_id_s2_f2'}])


class ProtocolTest(Base):
    def test_handshake_and_tool_list(self):
        init = server.handle({'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {'protocolVersion': '2025-06-18'}})
        self.assertEqual(init['serverInfo']['name'], 'axema-vaka')
        with mock.patch.dict(os.environ, {'VAKA_PROFILE': 'north'}):
            named = server.handle({'jsonrpc': '2.0', 'id': 1, 'method': 'initialize'})
        self.assertEqual(named['serverInfo']['name'], 'axema-vaka-north')
        self.assertIn("profile 'north'", named['instructions'])
        self.assertIsNone(server.handle({'jsonrpc': '2.0', 'method': 'notifications/initialized'}))
        tools = server.handle({'jsonrpc': '2.0', 'id': 2, 'method': 'tools/list'})['tools']
        self.assertEqual(len(tools), len(server.TOOLS))
        for tool in tools:
            self.assertEqual(set(tool['inputSchema']['required']) - set(tool['inputSchema']['properties']), set())
        with self.assertRaises(LookupError):
            server.handle({'jsonrpc': '2.0', 'id': 3, 'method': 'resources/list'})

    def test_tool_errors_are_results_not_crashes(self):
        res = server.handle({'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',
                             'params': {'name': 'vaka_get', 'arguments': {'table': 'door', 'id': 99}}})
        self.assertTrue(res['isError'])
        self.assertIn('door id 99 not found', res['content'][0]['text'])
        res = server.handle({'jsonrpc': '2.0', 'id': 2, 'method': 'tools/call', 'params': {'name': 'vaka_whoami'}})
        self.assertIn('operator_session', res['content'][0]['text'])


if __name__ == '__main__':
    unittest.main()
