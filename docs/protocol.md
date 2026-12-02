# The Vaka web admin API, as far as we know it

Read out of the web app of Vaka 5.12.0001 and checked against an Axema B60 controller. None
of this is documented by Axema and any of it can change with a software update. "Measured"
means we saw the controller do it; "from the app" means the web app's code does it that way
and we have not run it ourselves.

Everything below sits under `<admin URL>/web_client/`, for example
`https://vaka.example.com/admin/web_client/`.

## Session

    GET session/get_nonce      -> {"nonce": "<32 hex>"}
    GET session/login?nonce=N&user_hash=<login email>&password_hash=md5(N + md5(password))
    GET session/logout

Hashes are lowercase hex. Login sets the cookies `session_id`, `access_id` and
`XSRF-TOKEN`. Every later call needs the cookies and the header `X-XSRF-TOKEN` with the
value of that cookie (measured: cookies alone give 401).

| Status | Meaning |
|---|---|
| 401 | no session |
| 409 | the operator was logged in somewhere else; one session per operator |
| 422 | unknown table or bad request |
| 502 | the web backend on the controller is down. The controller can still run doors and serve the Java client; a restart of the controller brought it back (measured once) |

Every login and logout is written to the event log. A session left idle for 75 seconds was
still valid (measured; how long the controller keeps one is not known).

The session record carries `force_pwd_change`; while it is 1 the operator has to set a new
password in the web app before anything else works.

## Tables

`database/<table>`, with these tables: accessgroup, calendar, clustercontroller, domain,
door, entryphone, event, extendedtext, faultreport, genericfile, informationterminal,
location, messagetemplate, module, organisationgroup, person, person_state, playlist,
playlistitem, reservation, reservation_group, reservationnode, reservationobject, rights,
system, timeschedule, zone.

| Call | What |
|---|---|
| `GET database/<table>` | all rows, wrapped as `{"<table>s": [...], "more_before": bool, "more_after": bool}` |
| `GET database/<table>?id=N` | one full record in the same wrapper |
| `PUT database/<table>` | body is a partial record with `id`: those fields change |
| `POST database/<table>` | body is a new record; the answer carries its `id` |
| `DELETE database/<table>?id=N` | delete |

Measured:

- A list holds short rows for some tables (an access group in the list has no door code and
  no door bitmaps). Ask for the record by id to get everything.
- An unpaged list returned the whole table. On the person table `limit`
  alone is ignored, `start=5&stop=9` returns rows 5 to 8 of the list order (which is not id
  order) and `start=5&limit=3` returns nothing. Paging is not the same everywhere: the app
  itself sends `start=0&limit=30` for the organisation group list and `limit=1` on the
  event log.
- Field names and query parameters are snake_case on the wire. The web app converts to
  camelCase internally, so a name seen in its code as `filterexactObjectId` or `domainId` is
  `filterexact_object_id` or `domain_id` here.
- An id can come back: a new record can get the id of one deleted earlier, though not
  always the lowest free one.

Filters, as query parameters: `filterexact_<field>=`, `filteroutexact_<field>=`,
`filtergreaterthan_<field>=`, `filterlessthan_<field>=`, and `count_only=1` for
`{"count": N}`.

### Persons

- `is_main_item=1` rows are the entries of the user list. A person's further identities
  (tags) are rows with `is_main_item=0` and `main_item_record=<person id>`.
- `password` holds `md5(password)` for a web admin login; `force_pwd_change=1` makes the
  user choose a new one at the next login.
- `pin` is a string. Access groups are in `accessgroup_id_1` to `accessgroup_id_5`, -1 for
  unused.
- `organisationgroup?extendedorglist=1` gives id and name of the groups in the user list.

### Access groups

- The door code is `groupcode`, an integer, so a code cannot start with 0.
- Doors are bitmaps (lists of bytes, bit n = door id n): `door_bitmap_timegroup_0`,
  `door_bitmap_timegroup_1`, `door_bitmap_timegroup_othertime`.

### Bookings

- `reservation_status`: 0 unused, 1 used, 2 blocked, 3 cancelled, 4 hidden (names from the
  app).
- `identity_type`: 0 group, 1 person, 2 service.
- A booking in the list has no `reservation_object`, `reservation_node` or `booking_time`;
  the record fetched by id does (measured).
- A booking is created with `POST database/reservation?domain_id=D`, where
  `D = reservation_object // 8` (8 booking objects per domain). From the app, never run by
  us.

### Info centre files

`genericfile` rows have a `type`: 0 unknown, 1 tenant list, 2 web link, 4 clock, 10 PDF,
11 web server certificate, 12 its private key, 13 MQTT root certificate (from the app), and
14 for an imported lock configuration (measured, not in the app's list).

Uploading a PDF, the way the app does it:

1. `POST database/genericfile` with `{"displayname": "<file name>", "type": 10, "is_main_item": 1, "web_access": 1}`
2. `PUT pdf/genericfile?id=<new id>` with the file as the body, `Content-Type: application/pdf`
3. The full record then has `source`; the file is at `<origin>/files/<source>`

Measured: the file is served a moment after step 2 returns (404 at once, there within a
second). Two PDFs with the same display name can exist side by side; the app avoids that by
deleting the same-named one first.

A playlist item shows files in up to four screens of two frames each:
`file_id_s<1-4>_f<1-2>`, -1 for empty. A playlist names its items in `playlist_item_0` to
`playlist_item_9`. Before the app deletes a file it sets every slot that shows it to -1.

## Actions

Paths directly under `web_client/`. Most of them change something or make the controller
do something, also with GET.

| Path | What we know |
|---|---|
| `check_logged_in` | read; returns the controller's time as `vaka_time` |
| `event_filter_names/person`, `/door`, `/clustercontroller`, `person_filter_names/person`, `person_filter_names_with_profile/person` | read; name lists for filters |
| `export_events?xsrf_token=<XSRF cookie>&from=&to=&lang=` | read; CSV of the event log, see below |
| `door_control?domain=&door=&method=&guid=` | PUT, body `{}`. `domain` = door id // 50, `door` = door id % 50 (50 doors per domain), `method`: 1 unlock for the door's open time, 2 unlock and stay unlocked, 3 lock again, `guid`: a UUID the caller makes up; the answer on the websocket carries it. The app only offers this for doors with `allow_pc_remote_control` = 1. From the app, never run by us |
| `command?type=1&...` | GET that makes the controller take a photo. From the app |
| `backup?notes=&flags=0` | GET that starts a backup. Progress and the file's name come on the websocket; the file is then under `/files/backup/<name>`, see below. Measured: 20 seconds for a system with a few hundred persons, the file is a zip archive, and `last_backup_time` in the system record does not change |
| `event_ack?event_id=<sequence number>` | GET that acknowledges an alarm. From the app, never run by us |
| `set_time?vaka_time=`, `set_time_zone` | PUT, empty body, values as query parameters. From the app |
| `reservation_helper`, `vaka_online`, `external_system`, `offline_doors`, `offline_door_members`, `profiles`, `export_offline_config`, `offline_import_config`, `door_group`, `time_schedule`, `blacklist`, `persons_blacklist`, `global_blacklist`, `blacklist_card` | not looked at |

Unacknowledged alarms are events with `filterexact_evt_defined_alarm=1` and
`filterexact_alarm_acknowledged=0`; the app looks three weeks back.

Other prefixes: `image/` for person photos and pictures of booking objects (the app
resizes a picture to the sizes in the system record before it sends it), and `/files/` for
stored files (needs the `access_id` cookie).

## Websocket

`wss://<host>/admin/websocket/`, opened with the session's cookies. JSON text messages both
ways (measured: it opens, and `door_state` answers).

| Send | Then the controller sends |
|---|---|
| `{"subscribe": "door_state", "door_id": N}` | at once, and on every change: `{"door_state": {"door_id": N, "online": true, "open": false, "unlocked": false, "alert": false, "alarm_activated_side_a": false, "alarm_activated_side_b": false, "bistable_open": false, "unlocktime": false}}` (measured) |
| `{"subscribe": "door_control_response_events"}` | for each door command: `{"guid": ..., "statuscode": N, "door": ..., "domain": ...}`. Status: 1 accepted (more follows), 2 refused, 3 executed, 4 denied, 5 denied by security level, 6 denied by time schedule, 7 not authorised, 8 denied because the alarm is armed, 9 client error, 10 server error (from the app) |
| `{"subscribe": "backup_events"}` | during a backup: `{"status_msg": "progress", "percent": "NN"}`, then `{"status_msg": "start_file_download", "filename": ...}`. The file to fetch is `/files/backup/<first two dash-separated parts of that filename>-<name of the system record>.bak` (measured) |
| `{"unsubscribe": "<channel>"}` | |

It also pushes events, fault reports and which doors are offline without being asked.

## Event log

`database/event` is the log, newest first. It takes `limit=`, `count_only=1`,
`any_in_ts_range=<from>,<to>` in Vaka seconds and the filters above (`count_only` with a
range is measured, the rest is what the app sends). The controller we looked at keeps
about twelve months.

`export_events` returns what the app's export button gives: from <= time < to, oldest first
(measured), not capped (1 239 rows for 24 hours matched the table's count), UTF-8 with a
byte order mark, `;` separated, columns `Time;Source;Event;User;Event Id;Operation`, times
in the controller's local time. `lang=sv` gives Swedish event names, any other value
English. Every login by this client shows up in the log as a login from its address.

## Time

Vaka timestamps are seconds since 2000-01-01 00:00 UTC. Add 946684800 for Unix time.
