# AxemaVaka-MCP

An MCP server and a small Python client for the web admin of an Axema Vaka access control
system. It lets an AI agent do the work a Vaka administrator does: look up people, tags and
access groups, read the event log, handle bookings, change door codes and PINs, and upload
or remove the PDFs shown on the information screens, see the state of the doors, unlock one
remotely, acknowledge alarms and take a backup.

Unofficial. Not made by, endorsed by or supported by Axema, and it contains no code from
Axema. It talks to the same JSON API the Vaka web app itself uses, with an operator account
you create for it in Vaka.

This MCP does not infringe on VAKA Online, Axema's cloud service. It does not use VAKA
Online, connect to it or replace it. It talks only to the web admin on your own controller,
at the address you put in `VAKA_URL`, and nothing passes through Axema's servers.

## Why this exists

Vaka is administered through a Java client or a web app, and neither offers an interface a
program can use. We run Vaka in a housing cooperative and wanted our agent to take over the
routine admin: who has which tag, who booked the laundry room, why a door refused someone
last night, swapping the notice on the info screen. The alternative was an agent clicking
through a browser, which is slow (about ten seconds a page), breaks when the layout changes
and is hard to put a safety check in front of.

So we looked at how the web app talks to the controller and wrote a client for that. One
call takes about 0.3 seconds, needs no browser, and every change the agent makes through
the MCP goes through a preview first, because this system opens real doors.

## How it works

- **Login.** The client fetches a nonce, then logs in with `md5(nonce + md5(password))`, the
  scheme the web app uses. Every later call carries the session cookies and the
  `X-XSRF-TOKEN` header.
- **One login per burst of work.** The server logs in when a tool first needs the
  controller, keeps that session for the tool calls that follow and logs out after five
  idle minutes (`VAKA_SESSION_IDLE`) or when it stops. Vaka writes every login and logout
  to its event log, so a login per call would fill the log. If the controller ends the
  session in between, the server logs in again and repeats a read; a change is never
  repeated (see below), but the server checks the session with a read just before it sends
  one, so a session that has expired is renewed before the change, never after. Vaka allows an
  operator one session at a time, so give the agent its own operator account: a login from
  here ends any session a person has open as the same operator.
- **Reads are direct.** Tables are read through `database/<table>`. PINs, door codes,
  password hashes and any field named like a password or secret are shown as `<set>` unless
  the caller passes `reveal_codes`.
- **Changes are switched off until you switch them on.** Nothing that changes the door
  system is sent, by the MCP server or by the `vaka` command, unless the line
  `VAKA_WRITES=1` stands in the settings file (`~/.config/axema-vaka/settings.env`, or
  `<profile>/settings.env`, or the file `VAKA_SETTINGS` names when no profile is used). Only
  that file counts: not the environment, not the secrets file, not a tool argument. The file
  must be a plain file that group and others cannot write. It is read again at every preview
  and right before every request that changes something, so taking the line out stops a
  running server without a restart. While changes are off, previews still work and say so,
  and they carry no token.
- **Writes are two-step.** A write tool called without `confirm_token` changes nothing: it
  returns what would change and a token. Called again with the same arguments and that
  token, it writes, reads the result back and logs the change. The token is random, works
  for one write and for 30 minutes, and a newer preview of the same thing (the same record,
  door, alarm ...) retires it. It is tied to the request and to what the preview showed: for
  an update the record's identity (name, email, tag and the like) and the previewed values;
  for a delete the whole record; for a door its id, name, open time and the action; for an
  alarm the alarm itself; for a backup the notes; for `vaka_raw` the method, path,
  parameters and body; for the clock the difference shown (within 5 seconds), and it is
  refused when this machine's clock jumped since the preview. Every preview and every result
  names the profile and the controller. Tokens die when the server restarts.
- **Sent once, never repeated.** A request that changes something goes out exactly once,
  whatever its method (the GETs that make the controller act, such as `backup`, `event_ack`
  or `command`, included). Its outcome is one of: accepted (a 2xx answer that reads as one),
  refused (a 4xx answer: by the controller's own word nothing was done), not sent (no
  connection could be made), or unknown: the connection was cut after the request left, or
  the answer was a redirect, a server error, not JSON, or lacked what a done change carries
  (a create without the new id). An unknown outcome is reported as "may or may not have
  been applied", and the tool says to read the state back before trying again.
- **Read back, and only call it done when it is.** After an accepted change the tool reads
  the record or state and reports what it reads: DELETED only when the record is gone,
  CREATED only with the new id and the record found, a door command EXECUTED only when the
  controller's answer is for that door and the door state read afterwards agrees, the clock
  SET only when the difference is gone. A failed read-back is reported as such, together
  with the fact that the change was sent and accepted.
- **Audit.** Before every request that changes something, from a tool or from the `vaka`
  command, a line `sending` is written to `audit.jsonl` in the audit directory and synced
  to disk; if it cannot be written, nothing is sent. Exactly one outcome line follows
  (`accepted`, `refused`, `unknown`, `not_sent`), and the read-back adds its own. A
  multi-step change that stops half-way (an upload, a file removal) writes what exists now.
  Each line names the profile and the controller. Before an update or a delete the record
  is saved there as it was, codes included, under a name of its own, because that copy is
  what you restore from. A PDF that is replaced or deleted is copied there first. The files
  are mode 600 and the directory is created mode 700; if you point `VAKA_AUDIT_DIR` at a
  directory of your own, keep it private. Login hashes, the XSRF token and the values of
  password-, PIN- or code-like parameters never appear in the log, a preview, a result or
  an error.
- **On https the certificate is always checked.** There is no switch to skip that.

## Tools

| Tool | Kind | What it does |
|---|---|---|
| `vaka_whoami` | read | Log in and show the operator session |
| `vaka_find_person` | read | Find persons by name, email or id |
| `vaka_get` | read | One record from any table; persons with their tags and access groups, access groups with their doors |
| `vaka_list` | read | Rows of any table, with Vaka's filters |
| `vaka_doors` | read | All doors with their time schedule |
| `vaka_accessgroups` | read | All access groups with doors, schedule and whether a door code is set |
| `vaka_events` | read | The access and event log for a period, newest first, with a text filter |
| `vaka_bookings` | read | Bookings with time, the object booked (laundry room and the like) and who booked |
| `vaka_files` | read | Files of the info centre and the playlist slots that show each |
| `vaka_door_status` | read | Live state of one door or all: online, open, unlocked, alarm |
| `vaka_alarms` | read | Alarms nobody has acknowledged yet |
| `vaka_download_file` | local write | Save a stored PDF into the download directory on the machine the server runs on; changes nothing on the controller |
| `vaka_update` | write | Change fields on one record of a table |
| `vaka_create` | write | Create a record in a table (person, booking, playlist item ...) |
| `vaka_delete` | write | Delete one record |
| `vaka_set_door_code` | write | Set the door code of an access group |
| `vaka_set_person_pin` | write | Set a person's PIN |
| `vaka_set_operator_password` | write | Set an operator's web admin password |
| `vaka_door_in_accessgroup` | write | Add a door to an access group or take it out |
| `vaka_upload_pdf` | write | Upload a PDF to the info centre; replaces one with the same name and keeps it in the same playlist slots |
| `vaka_delete_file` | write | Remove a PDF or web link and empty the playlist slots that show it |
| `vaka_door_control` | write | Unlock a door for a moment, leave it unlocked, or lock it again, and report the controller's answer |
| `vaka_ack_alarm` | write | Acknowledge one alarm |
| `vaka_set_clock` | write | Set the controller's clock to this machine's clock |
| `vaka_backup` | write | Make the controller write a backup and save the file into the download directory |
| `vaka_raw` | both | Any call under `web_client/`. Table reads, `check_logged_in`, `export_events` and the name lookups run at once; everything else is two-step, GETs included |

Every tool carries MCP annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`,
`openWorldHint`) that say which of these it is, and every input schema is closed
(`additionalProperties: false`): an argument the tool does not know is an error, not
ignored. Booleans have to be JSON `true` or `false` and ids JSON integers; `"false"`, `0`,
`3.0` or digits of another script are refused.

### What the admin can do and how far this gets

Everything the web app stores goes through `database/<table>`. All 27 tables can be read,
and all but the event log and live person state can be changed with `vaka_update`,
`vaka_create` and `vaka_delete` (info centre files are deleted with `vaka_delete_file`).
That covers persons and tags, organisation groups, access groups, time schedules and
calendars, doors, zones, modules, entry phones, booking objects and bookings, the info
centre, fault reports and operator rights.

Some things the app does are actions, not records:

| Action | Tool | State |
|---|---|---|
| See whether doors are online, open or unlocked | `vaka_door_status` | run against a real controller |
| Unlock a door for a moment, leave it unlocked, lock it again | `vaka_door_control` | built from the web app's calls; **never sent to a real door** |
| List and acknowledge alarms | `vaka_alarms`, `vaka_ack_alarm` | listing run for real (there were none); acknowledging never sent |
| Set the controller's clock | `vaka_set_clock` | preview run for real; setting never sent |
| Make a backup and fetch the file | `vaka_backup` | run against a real controller: 20 seconds, a 5.8 MB file |
| Set the time zone | none, `vaka_raw`: `PUT set_time_zone` | call shape known, never run |
| Blacklists, offline doors and profiles | none, `vaka_raw` | not looked at |
| Person photos, pictures of booking objects | none | the app resizes pictures itself before sending them; not done here, and `vaka_raw` carries text only |

`vaka_door_control` only works on doors that have remote control allowed in Vaka (the
door's `allow_pc_remote_control`); the web app greys its button out on the others. It
sends the command, then listens on the controller's websocket and reports what the
controller answered (executed, or denied and why) and the door state it reads afterwards.
An answer that names another door, or a state that contradicts the action, is reported as
such, never as executed. "Never sent" above means what it says:
the calls are copied from the web app's code and tested against a stand-in, and the first
real use is the test.

## Tested

Unit tests run against a stand-in server that speaks the same protocol (`tests/`). "Live"
means run against a real controller, an Axema B60 with Vaka 5.12.0001, on 2026-12-02 with
the code of version 0.1.0; the download tool was run again with 0.1.1, events, bookings and
the kept session with 0.1.2, the door, alarm and clock tools with 0.2.0, the backup with
0.3.0. The guards of 0.4.0 (the switch, send-once, the audit lines, token binding, the
read-back verdicts) are tested against the stand-in only.

| Function | Unit tests | Live |
|---|---|---|
| Login, XSRF header, logout | yes | yes |
| One login kept across tool calls, logged out when idle, replaced when the box ended it | yes | kept across calls: yes |
| No session or socket left behind after a failed login | yes | no |
| Settings and secrets files, permission check, environment override | yes | yes |
| Profiles: separate files, write log and downloads per system | yes | no |
| Clear error when the box or its web backend is down | yes | no |
| `vaka_whoami` | yes | yes |
| `vaka_find_person` | yes | yes |
| `vaka_get` person, access group, file | yes | yes |
| `vaka_list` | yes | yes |
| `vaka_list` paging when the box cuts a list | yes | no: the box returned whole tables; the offsets it takes were checked with one call |
| `vaka_doors`, `vaka_accessgroups` | yes | yes |
| `vaka_events` | yes | yes |
| `vaka_bookings` | yes | yes |
| `vaka_files`, `vaka_download_file` | yes | yes |
| `vaka_upload_pdf`, new file | yes | yes, stored bytes compared with what was sent |
| `vaka_upload_pdf`, replacing a file of the same name | yes | yes |
| `vaka_upload_pdf` moving a playlist slot to the new file | yes | yes, on a playlist item no playlist uses |
| `vaka_delete_file`, emptying the slot | yes | yes, same |
| `vaka_update` | yes | yes, same |
| `vaka_create`, `vaka_delete` | yes | yes, same |
| `vaka_create` person with a login | yes | no |
| `vaka_create` booking | yes | no; the name of its domain parameter is taken from the app's code |
| `vaka_set_door_code`, `vaka_set_person_pin`, `vaka_door_in_accessgroup` | yes | no: they change who gets through a real door |
| `vaka_set_operator_password` | yes | no |
| Preview token refused when made up, used twice, expired or when the previewed values changed | yes | made up and used twice: yes |
| Token retired by a newer preview; bound to the record's identity, the door's name and open time, the alarm, the notes, the raw request | yes | no |
| Changes switched off unless `VAKA_WRITES=1` stands in the settings file, read again before each send | yes | no |
| A change sent once: no resend after a cut connection, a 401 or a 409; redirect, 5xx or garbage reported as unknown | yes | no |
| Audit line before the send, one outcome line after, no send when the log cannot be written | yes | no |
| Login hashes, XSRF token and code-like `vaka_raw` parameters kept out of errors, previews and the log | yes | no |
| stdio loop: non-object lines, deep nesting, a call without id, unknown arguments, SIGTERM logs out | yes | no |
| `vaka_door_status` and the websocket it reads | yes | yes: all doors answered |
| `vaka_door_control`: the call, the controller's answer, refusal, silence | yes | no: never sent to a real door. Refusing a door without remote control: yes |
| `vaka_alarms` | yes | yes (none to list) |
| `vaka_ack_alarm` | yes | no |
| `vaka_set_clock` | yes | preview only |
| `vaka_backup` | yes | yes: backup made and file saved |
| `vaka_raw` table read | yes | yes |
| `vaka_raw` action behind the preview | yes | preview only |
| `vaka export-events` | yes | no (the client it was ported from exported 13 months on the same box) |
| Browser helper `tools/browser/vaka-browser.mjs` | no | yes: `net` on the doors screen, certificate checked |

Run the unit tests with `python3 -m unittest discover -s tests`. They need nothing but
Python.

## Install

Standard library only. Written for Python 3.9 or newer; it has only been run on 3.14.

    pipx install git+https://github.com/draca-glitch/AxemaVaka-MCP

or clone the repository and run it from there with `PYTHONPATH` pointing at the clone.

In Vaka, create an operator for the agent with the rights you want it to have, log in once
by hand as that operator and set its password (Vaka forces a change at first login, and
the client stops if that is still pending).

## Configure

Two files, because one of them is a secret.

`~/.config/axema-vaka/settings.env` (or the path in `VAKA_SETTINGS`):

    VAKA_URL=https://vaka.example.com/admin
    VAKA_TZ=Europe/Stockholm
    VAKA_LANG=sv

`~/.config/axema-vaka/secrets.env` (or the path in `VAKA_SECRETS`), mode 600. The client
refuses to read it if anyone else can:

    VAKA_USER=agent@example.com
    VAKA_PASS=the operator's password

Without a profile, a `VAKA_*` variable in the process environment overrides both files,
except `VAKA_WRITES`, which counts only in the settings file. All settings are listed in
`settings.env.example`.

### Several Vaka systems

One server looks after one Vaka system. For several, say one per customer, give each a
profile: a folder of its own with its two files.

    ~/.config/axema-vaka/north/settings.env
    ~/.config/axema-vaka/north/secrets.env
    ~/.config/axema-vaka/south/settings.env
    ~/.config/axema-vaka/south/secrets.env

and register one server per profile:

    claude mcp add vaka-north --env VAKA_PROFILE=north -- vaka-mcp
    claude mcp add vaka-south --env VAKA_PROFILE=south -- vaka-mcp

Each server then has its own login, its own write log and record copies
(`~/.local/state/axema-vaka/north/audit`) and its own downloads, and tells the agent which
system it is. The agent sees two separate sets of tools, so a door command cannot reach the
wrong customer's controller through a mistyped argument. From a shell:
`vaka --profile north whoami` (`--profile` may stand anywhere on the line).

With a profile, everything that says which system and which login comes from that
profile's folder and nowhere else: `VAKA_URL`, `VAKA_CONNECT_IP`, `VAKA_CA_FILE`,
`VAKA_ALLOW_HTTP`, `VAKA_USER`, `VAKA_PASS`, `VAKA_AUDIT_DIR`, `VAKA_DOWNLOAD_DIR`,
`VAKA_SETTINGS` and `VAKA_SECRETS` set in the environment are an error, not an override.
The others (`VAKA_TZ`, `VAKA_LANG`, `VAKA_TIMEOUT`, `VAKA_SESSION_IDLE`) may still be set
there. A profile whose folder does not exist is an error, `--profile` and `VAKA_PROFILE`
naming two different profiles is an error, and the names `audit` and `downloads` are
refused because the default profile keeps folders of those names.

### Where the controller is

- **Same network.** It works locally: put the controller's address or local name in
  `VAKA_URL`. Ours answers on https only. If yours has its own certificate rather than one
  from a public authority, save that certificate and point `VAKA_CA_FILE` at it; the
  certificate has to name the address or name you put in `VAKA_URL`. (We have not run it
  that way ourselves; ours has a public name.)
- **From the internet.** The controller needs a domain name that points at it, its https
  port reachable from outside and a certificate for that name. `VAKA_URL` is then
  `https://<that name>/admin`. Think before you put a door controller on the open internet;
  a VPN is the safer way in.
- **Through a VPN or tunnel.** Use the domain name in `VAKA_URL` and put the tunnel address
  in `VAKA_CONNECT_IP`. The client connects to the address and still checks the certificate
  against the name. This is how we run it.

Plain `http://` is refused unless `VAKA_ALLOW_HTTP=1` is set. Only a controller on the same
machine (127.0.0.1, localhost) is exempt.

### Switching changes on

Reads work as soon as the two files exist. To let the server or the `vaka` command change
anything, add this line to the settings file of that system:

    VAKA_WRITES=1

The file must not be writable by group or others (`chmod 600` or `644`). Taking the line
out switches changes off again at the next request; no restart is needed.

## Use

As an MCP server (stdio), for example in Claude Code:

    claude mcp add vaka -- vaka-mcp

or from a clone:

    claude mcp add vaka --env PYTHONPATH=/path/to/AxemaVaka-MCP -- python3 -m axema_vaka.server

From a shell:

    vaka whoami
    vaka get 'database/door'
    vaka put 'database/door' '{"id": 3, "name": "Cellar"}' --write
    vaka get 'event_ack?event_id=900' --write
    vaka export-events ./events 13

Every call that changes something needs `--write` on the line and `VAKA_WRITES=1` in the
settings file, a GET of an action path such as `backup`, `event_ack` or `command` included.
It is logged to the audit log like a tool's change and sent once. The command exits 0 when
done, 1 on an error or a refusal, 2 on a usage error and 3 when the outcome is unknown.

From Python:

    from axema_vaka import Vaka
    with Vaka() as v:
        doors = v.get('database/door')['doors']

## Finding out how the web app does something

`tools/browser/vaka-browser.mjs` opens an admin screen in a headless browser as the same
operator and lists the API calls the screen makes (`net <route>`) or prints its text
(`page <route>`). That is how a new admin function gets added here: watch what the app
sends, then send the same. It needs Node and `playwright-core`; setup is in the file.

## Things to know

- Person records hold PINs and personal data, and the event log shows who passed where.
  Decide what your agent may keep and say so in its instructions.
- Tool arguments come from a model, so the server does not trust them: a table name has to
  be one of the real tables, a raw path a plain one, and a download lands in the download
  directory under a plain file name, never over an existing file.
- The `vaka` command and the Python class are for people and scripts. They have no
  preview, but they do have the switch, the audit log and send-once: the command also needs
  `--write`, and every change through `Vaka.call`, `put`, `post`, `delete` or `change` is
  logged before it is sent.
- The two-step write makes sure a preview happened and that nothing changed since. Whether
  a person really approved it is up to the agent and the client it runs in: keep the write
  tools behind a permission prompt.
- A backup file holds the whole system, PINs and door codes included. `vaka_backup` saves it
  mode 600 into the download directory; treat it like the secrets file.
- The controller writes an uploaded PDF a moment after the upload call returns. The upload
  tool waits until it can read the file back and compares it with what it sent before it
  touches the file it replaces.
- The controller can give a new record the id of one deleted earlier. A playlist slot that
  still points at a file deleted long ago will show a new file that happens to get the same
  id. The upload tool reports such slots.
- An update of the Vaka software can change the API. `docs/protocol.md` has what we know
  and which version it was read from.

## Licence

MIT, see `LICENSE`. "Axema" and "Vaka" are names that belong to Axema and are used here
only to say what this software works with.
