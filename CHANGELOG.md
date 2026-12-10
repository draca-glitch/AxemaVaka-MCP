# Changelog

### 2026-12-10

- **0.4.0, changes are switched off until the settings file says otherwise**: nothing that
  changes the door system is sent, by an MCP tool or by the `vaka` command, unless the line
  `VAKA_WRITES=1` stands in the settings file of that system, a plain file that group and
  others cannot write. The environment, the secrets file (where the line is now an error)
  and tool arguments do not count. The file is read again at every preview and right before
  every send, so removing the line stops a running server. While off, previews still work,
  say so and carry no token. **Setting up an existing install needs that line added**, or
  every write is refused.
- **0.4.0, a change is sent once and never repeated**: before, a 401 or 409 answer to a
  change made the client log in again and send it a second time, and a GET that makes the
  controller act (`backup`, `event_ack`, `command`) was resent after a cut connection. Now
  every changing request, whatever its method, goes out once, on a fresh connection, after
  the session was checked with a read. Its outcome is accepted, refused (4xx), not sent (no
  connection) or unknown: a cut connection, a redirect, a 5xx, a non-JSON or empty unframed
  answer, or a create answer without the new id. Unknown is reported as "may or may not have
  been applied"; the CLI exits 3 on it.
- **0.4.0, audit line before every send**: one line `sending` is written and synced to
  `audit.jsonl` before every changing request (no line, no send), then one outcome line,
  then the read-back. The CLI and the Python class log their changes too now. Every line,
  preview and result names the profile and the controller. When a tool call sent something
  and then failed, its error lists what was sent.
- **0.4.0, tokens bound to what the preview showed**: a newer preview of the same target
  retires older tokens. Door control is bound to the door's id, name, open time and the
  action; updates (door code, PIN, password, door in access group included) to the
  record's identity as well as the touched fields; a delete to the whole record; an alarm
  acknowledgement to the alarm; a backup to its notes; `vaka_raw` to method, path,
  parameters and body. `vaka_set_clock` shows the absolute time it would send, is bound to
  the difference within 5 seconds and refuses when this machine's clock jumped against the
  monotonic clock since the preview. A token is only issued while changes are switched on.
- **0.4.0, results say what the read-back proves**: DELETED only when the record is gone
  (a failed read-back says the outcome is not known), CREATED only with the new id, a door
  command EXECUTED only when the controller's answer is for that door and the door state
  read afterwards agrees, the clock SET only when the difference is within 5 seconds, an
  alarm ACKNOWLEDGED only when the event reads back acknowledged. A failed read-back after
  an accepted update is reported as such instead of as an error that hid the write.
- **0.4.0, the right system**: `vaka --profile` is honoured anywhere on the line (it was
  ignored after the subcommand); a profile whose folder does not exist is an error; with a
  profile, `VAKA_URL`, the login, the audit and download folders and the file paths set in
  the environment are an error instead of overriding the profile's files; `--profile` and
  `VAKA_PROFILE` naming different profiles is an error; the names `audit` and `downloads`
  are refused. `vaka get` of an action path needs `--write`.
- **0.4.0, secrets out of errors**: the login query (nonce and hashes), the XSRF token and
  the values of password-, PIN- or code-like parameters of `vaka_raw` are hidden in errors,
  previews, results and the audit log.
- **0.4.0, strict arguments and a sturdier loop**: booleans must be JSON booleans, ids JSON
  integers (no `true`, `3.0` or digits of other scripts), PINs ASCII digits; unknown
  argument names are an error and every schema has `additionalProperties: false`; every tool
  carries MCP annotations (`vaka_download_file` is no longer marked read-only). A tools/call
  without an id runs nothing; non-object lines, deep nesting and ids with lone surrogates no
  longer stop the server; paging stops after 100 pages; websocket reads have a wall
  deadline however slowly a frame arrives; SIGTERM logs out.
- **0.4.0, restore copies and backups**: record copies get unique names, so two writes in
  the same second no longer overwrite the first copy. A backup whose content is not a zip
  archive (an HTML page, nothing) is reported as failed and not saved. An upload or file
  removal that stops half-way writes an audit line and an error saying what exists now, and
  a new file whose content could not be stored is removed again.
- **0.4.0, known and left open**: these guards are tested against the stand-in only. Not
  known from a real controller: whether every action answers with framed JSON (an empty
  unframed 200 now counts as unknown), whether a read of a deleted id returns an empty list
  (DELETED depends on it), and whether the door command's answer carries the door and domain
  it was sent to.

### 2026-12-02

- **0.3.0, profiles for several Vaka systems**: `VAKA_PROFILE=<name>` makes a server read
  `~/.config/axema-vaka/<name>/settings.env` and `secrets.env` and keep its write log,
  record copies and downloads under `~/.local/state/axema-vaka/<name>/`. One server per
  system was possible before with `VAKA_SETTINGS` and `VAKA_SECRETS`, but the write logs
  and downloads of all of them landed in the same folders unless each settings file moved
  them. The server names itself after its profile and says so to the agent;
  `vaka --profile <name>` does the same from a shell.
- **0.3.0, `vaka_backup` has run for real**: one backup made on a real controller and the
  file fetched (20 seconds, 5.8 MB). Door control, acknowledging an alarm and setting the
  clock are still unsent. The preview no longer shows `last_backup_time` from the system
  record: that field did not change after the backup, so it is not the time of the last one.
- **0.2.0, tools for the actions that had none**: `vaka_door_status` (live state of the
  doors), `vaka_door_control` (unlock for a moment, leave unlocked, lock again),
  `vaka_alarms` and `vaka_ack_alarm`, `vaka_set_clock`, `vaka_backup` (makes the backup and
  saves the file). Until now these went through `vaka_raw`, where the caller had to know
  the exact call. Door control and backup read the controller's answer from its websocket,
  for which the client got a small websocket implementation of its own (standard library
  only). `vaka_door_control` refuses doors that have remote control switched off in Vaka.
- **0.2.0, known and left open**: door control, acknowledging an alarm, setting the clock
  and starting a backup have never been sent to a real controller. Their calls are copied
  from the web app's code and tested against a stand-in. Run against a real controller,
  read-only: the websocket, the state of all doors, the alarm list and the previews.
- **0.2.0, a query parameter may be named `method`**: `Vaka.call`, `get`, `put`, `post` and
  `delete` took the request method and path as ordinary arguments, so a query parameter
  with one of those names crashed the call. `door_control` has one, which made it
  unreachable through `vaka_raw` with `params` as well.
- **0.2.0, first call after a pause**: the kept session now checks the connection with a
  read before the next tool does its work, so a write is never the call that finds the
  controller has closed the connection. `fetch_file` takes names with spaces.
- **0.1.2, one login per burst of work**: the server logged in and out of Vaka for every
  tool call, and Vaka writes each login and logout to its event log, so four calls left
  eight lines there. The login is now kept for the calls that follow and ended after
  `VAKA_SESSION_IDLE` seconds without work (default 300, 0 = the old behaviour) or when the
  server stops. A session the controller ended in between is replaced and the call sent
  again.
- **0.1.2, `vaka_bookings` names the object**: `object` was always null, because the list
  of bookings does not carry it. Each booking shown is now read in full; `object` is the
  object's name and `object_id` its id.
- **0.1.2, `vaka_events` says what it shows**: rows now come newest first, with the window
  and a line such as "the 5 newest of 1226, newest first". `limit` already kept the newest
  rows, but listed them oldest first and did not say so, which read as the wrong end of the
  window.
- **0.1.1, three holes closed the day 0.1.0 went up**: found by a security review of the
  first commit. (1) `vaka_get` and `vaka_list` put the table name into the request path
  without checking it, so a name like `door/../../command` could have reached an action path
  without the preview; the name now has to be one of the real tables. (2)
  `vaka_download_file` wrote to any path it was given and could overwrite; it now saves
  into the download directory (`VAKA_DOWNLOAD_DIR`) under a plain file name, mode 600, and
  never over an existing file. Its arguments changed from `path`/`overwrite` to `name`. (3)
  `Vaka.fetch_file` accepted `..` in the file name; it now takes plain name segments only.
- **First version, 0.1.0**: the Vaka client and MCP server that had been built in place on
  one server, made into a package anyone can install. Nothing site-specific is left in the
  code: where the controller is and who logs in come from two files, `settings.env` and
  `secrets.env` (mode 600 or it is refused), or from `VAKA_*` variables.
- **Writes need a preview token**: a write tool returns a `confirm_token` with its preview
  and writes only when called again with it. Before, `confirm=true` on the first call wrote
  at once, so the preview was a convention. The token is random, works for one write and
  for 30 minutes, and is tied to the request and to the values the preview showed, so a
  record changed in between is not overwritten blind and one approval cannot be replayed.
- **Every table is writable**: `vaka_update` and `vaka_create` take any of the 27 tables
  except the event log and live person state, `vaka_delete` the same minus info centre
  files, which have their own tool. Before: five tables for update, two for create and
  delete.
- **Info centre PDFs**: `vaka_files`, `vaka_download_file`, `vaka_upload_pdf`,
  `vaka_delete_file`. An upload stores the new file, reads it back and compares it, moves
  the playlist slots over and only then removes the file it replaces, after saving a copy.
- **`vaka_raw` no longer runs every GET at once**: only table reads, the name lookups and
  `check_logged_in` do. The web app triggers the controller with GET calls too (`command`,
  `backup`), so any other path now takes the preview. The path has to be a plain one: dot
  segments, percent-encoding and a query string in it are refused.
- **Lists are complete**: the old paging sent `start` with `limit`, which the controller
  answers with nothing or ignores. Lists are now read whole and paged by row offset only
  when the controller says there is more. `vaka_list` reports the total.
- **Bookings**: the domain of a new booking is worked out from the booking object and sent
  as `domain_id`, the name the web app puts on the wire. The old code sent `domainId`, the
  name inside the app's code. Not yet run against a controller. Bookings show the status
  name.
- **Codes stay hidden more widely**: besides PIN, password and door code, any field named
  like a password or secret is redacted, and `vaka_download_file` only saves PDFs, so it
  cannot be used to fetch a stored private key.
- **Browser helper**: `tools/browser/vaka-browser.mjs` lists the API calls an admin screen
  makes. It now checks the certificate (the old one switched the check off) and no longer
  sends writes; those go through the client.
- **Errors**: a controller whose web backend is down (HTTP 502) is named as that, a lost
  connection during a write says that the change may or may not have gone through, and a
  failed login no longer leaves a session or socket behind.
- **Known and left open**: the remote door control, backup, clock and blacklist actions
  have no tools of their own and are reachable through `vaka_raw` only. Door codes, PINs and access
  group changes are covered by unit tests but have not been written to a real controller
  through this server.
