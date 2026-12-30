# Release notes

What changed in wirehand, newest first. Each minor version (0.x) has a summary; steps you have to
take are under "Upgrading". Names in quotes refer to sections of the [README](README.md).

## 0.8 - unreleased

Approval outside the chat, and HTTPS.

- **Security:** a change is approved on a web page of wirehand, with a login and a one-time code that
  counts for this one change. Before, a code sent in the chat was valid for any staged change (#65).
- **HTTPS only** on port 8110, with a self-signed certificate or your own (#11).
- `confirm_change` has no `approval` parameter any more. An approval stays valid if nothing was sent,
  e.g. because the device was busy.
- A change is refused if its device got another address or platform after staging.
- The installer sets up the login and the address of this host.

### Upgrading to 0.8.0

Two things change:

- **HTTPS only.** Port 8110 no longer answers plain HTTP. Every client needs the new URL and has
  to trust the certificate.
- **Changes are approved on a web page**, no longer with a code in the chat (issue #65): a code
  for change A could also apply change B. Until the page has a login, `confirm_change` answers
  503 on every `totp` device. `confirm: off` devices are not affected.

1. Set `WIREHAND_URL` in `.env` to the address your browser and front-end reach wirehand under,
   e.g. `https://192.0.2.10:8110`. It is used for the certificate and for the link to the page.
2. Build and start the new version. Then create the login, put the two printed lines into `.env`
   and run `docker compose up -d` again:
   `docker exec -it wirehand python -m app.login --new`
   (`./install.sh up` does steps 1 and 2 and asks for the values.)
3. Make browser and front-end trust the certificate, or install your own: see [HTTPS](README.md#https).
4. In the front-end, change the URL of the tool server to `https://`, reload its tools
   (`confirm_change` has no `approval` parameter any more), and replace the system prompt
   (see "Connecting the front-ends").
5. Bookmark `<WIREHAND_URL>/approval`.
6. Alert workflows and scripts: switch to `https://`. Workflows that waited for a code as a reply
   post the link from the `propose_change` answer instead; the reply only wakes the model up.

An existing `WIREHAND_TOTP_SECRET` and the entry in your authenticator app stay valid.

New audit events: `change_approved`, `approval_denied`, `approval_login` and
`approval_login_failed`. After `DEVICE BUSY` or a failed snapshot, no new code is needed.

## 0.7 - 2026-12-27

Snapshots belong to the change they were taken for, and rejected lines are noticed on more platforms.

- **0.7.0:** `confirm_change` takes the snapshot right before it applies the change; no snapshot, no
  change. New tool `create_snapshot`.
- **0.7.1** (2026-12-28): Junos rollback works (#57). A rejected line stops the change on IOS-XR and
  Junos (#58), IOS-XE and FortiOS (#62). `[confirm]` questions are answered (#63). Reusing a FortiGate
  session no longer times out (#59).

### Upgrading to 0.7.1

Bug fixes.

- **Junos: `rollback_change` works** (issue #57). It waited for the operational prompt after
  `configure`, timed out and ended in `OUTCOME UNKNOWN`. The rollback now runs in
  configuration mode and is committed like any other change.
- **Junos: changes use `configure exclusive`.** Uncommitted lines are discarded when the
  session ends, even if the connection breaks. While another user has uncommitted
  changes, Junos refuses it: `confirm_change` answers 409 `DEVICE BUSY`, nothing is sent
  and the change stays staged.
- **IOS-XR and Junos: a rejected line stops the change** (issue #58). Before, the
  remaining lines were committed and reported as `APPLIED`. Now `confirm_change` answers
  422 `NOT APPLIED`, names the line and discards the candidate (see "Rejected config
  lines").
- **IOS-XE and FortiOS: the same check** (issue #62). These devices have no candidate, so
  the answer can be `PARTIALLY APPLIED`: on IOS-XE the lines before the rejected one are
  active but not saved, on FortiOS the entries completed before it are active and saved.
  IOS, NX-OS and EOS do not detect rejected lines yet: read the device output below
  `APPLIED` there.
- **Commands that ask `[confirm]` are answered** (issue #63), e.g. `clear counters` on
  IOS-XE and IOS-XR. Before, they ended in `OUTCOME UNKNOWN` after 45 s. The read path
  still declines such a question.
- **Reusing a session sends nothing to the device** (issue #59). The NUL byte Netmiko's
  `is_alive()` writes made FortiGate reads on an open session time out first (~13 s), and a `mode='exec'`
  change on an open session end in `OUTCOME UNKNOWN`.
- New keys in `config/platforms/`: `change.config_command`, `change.rollback_in_config`,
  `change.config_errors.verify` and `change.config_errors.applied_by`. If you keep your own copy of the directory, take the new
  `cisco_xr.yaml`, `cisco_xe.yaml`, `juniper_junos.yaml` and `fortinet.yaml` - with the old
  ones #57, #58 and #62 stay.

### Upgrading to 0.7.0

The configuration snapshot moves from `propose_change` /
`rollback_change` to `confirm_change`, and there is a new tool, `create_snapshot`. What
changes:

- **`confirm_change` takes the snapshot**, right before it applies the change and without
  letting another wirehand call in between. Before, every proposal left a snapshot behind,
  also when it was never confirmed, and a snapshot could be up to 10 minutes older than
  the change it belongs to.
- **No snapshot, no change.** If connecting or the snapshot fails, `confirm_change` answers
  `NOT APPLIED` (504 / 502, audit `confirm_not_sent`) and sends nothing. The change stays
  staged under the same change ID; in totp mode it needs a **new** approval code. An error
  message or empty output is no longer saved as if it were the configuration.
- **`WIREHAND_DEADLINE_CONFIRM` now covers snapshot and change together** (still 60 s, so
  the front-end timeout stays as it is). Raise both for devices with a long configuration
  *and* a slow commit. `WIREHAND_DEADLINE_PROPOSE` is gone; remove it from `.env`.
- **`propose_change` and `rollback_change` no longer log in to the device.** They only test
  the SSH port (`WIREHAND_CHECK_TIMEOUT`, 2 s) and answer 502 if it does not respond. Wrong
  credentials show up in `confirm_change` (401), which uses up the change ID.
- **`create_snapshot(device, reason)`** saves the current configuration on demand.
- Audit: new events `snapshot_saved`, `create_snapshot`, `confirm_not_sent` and
  `device_unreachable`; `propose_timeout` is gone, and `propose_change` / `rollback_staged`
  no longer have a `snapshot` field. Snapshots from older versions stay readable and keep
  their status.
- Toggle the tool server in Open WebUI so the model sees the new tool, and add
  `create_snapshot` to your system prompt if it lists the tools.

## 0.6 - 2026-10-09

Every tool call ends in time and says honestly what is known.

- **0.6.0:** overall deadline per tool call, bounded wait for a busy device, and `OUTCOME UNKNOWN`
  instead of a guess. A change command is never sent twice.
- **0.6.1** (2026-10-14): `list_devices` shows in a CONFIRM column what a change on each device needs.
- **0.6.2** (2026-10-15): the code of a staged change is called "Change ID", so that models do not
  take it for an approval.
- **0.6.3** (2026-10-15): new tools `list_snapshots` and `get_snapshot`, automatic snapshot cleanup, and
  `rollback_change` returns the snapshot of the last *applied* change.
- **0.6.4** (2026-11-11): demo videos in the README.
- **0.6.5** (2026-11-21) and **0.6.6** (2026-11-22): on Huawei a rejected line stops the change, and
  missing `quit` lines are added (#47).
- **0.6.7** (2026-12-27): interactive installer (#55).

### Upgrading to 0.6.7

Adds the [installer](README.md#installer). Nothing changes for existing setups.

### Upgrading to 0.6.6

Fixes the `quit` lines 0.6.5 inserted into Huawei changes
written without indentation. 0.6.5 guessed where a view starts from a list of
command patterns (`close_views.openers`). The list matched interface commands such as
`isis ipv6 enable 1` or `isis cost 100` as if they opened the `isis` view, so a `quit`
before them left the interface. With `mpls`, the same line exists in interface and system
view, and the wrongly inserted `quit` would have been accepted. What changes:

- A change without indentation gets no `quit` lines at propose time any more. At
  apply time, a line the device rejects as `Unrecognized command` inside a sub-view is
  sent again after `quit`, up to system-view (VRP's own behaviour outside mmi-mode).
  The device decides where a line belongs; there is no list of commands. The
  `confirm_change` answer lists every `quit` sent this way.
- Indented changes are unchanged: the preview still shows the inserted `quit` lines.
- `change.close_views.openers` is gone; the new keys are `close_views.retry_on` and
  `close_views.view_prompt`. If you keep your own copy of `config/platforms/`, take the
  new `huawei.yaml` and `huawei_vrpv8.yaml`: a file that still has `openers` fails to load.

### Upgrading to 0.6.5

On Huawei VRP8 and VRP5 a config line the device rejects
(`Error: ...`) now stops the change. Before, wirehand sent the remaining lines anyway,
committed/saved and reported `APPLIED` - in mmi-mode the lines after a rejected
`interface Y` then landed on the previous interface (issue #47). What changes:

- `confirm_change` answers HTTP 422 `NOT APPLIED` (VRP8: nothing committed, the
  candidate is discarded) or `PARTIALLY APPLIED` (VRP5: the lines before the rejected
  one are active but not saved) and logs `confirm_rejected`.
- Config lines go to these devices one at a time. This costs no time: Netmiko already
  waits for each line's echo and prompt in a batch (measured on NE40E: 0.025 s per line
  either way; the commit takes 7-14 s).
- `propose_change` inserts the `quit` lines mmi-mode needs between sub-views and marks
  them in the preview (see "Missing quit lines").
- The `propose_change` tool description asks for Huawei changes indented like
  `display current-configuration` - toggle the tool server in Open WebUI so the model
  sees it.
- New keys `change.config_errors` and `change.close_views` in `config/platforms/`. If you keep your own copy of
  `config/platforms/`, take the new `huawei.yaml` and `huawei_vrpv8.yaml` - without the
  keys the old behaviour stays.

### Upgrading to 0.6.3

Two new read tools, `list_snapshots` and `get_snapshot`, and an
automatic snapshot cleanup (see "Audit log & snapshots"). Behaviour changes:

- **Cleanup instead of "last 20 files".** Per device, snapshots of never-applied changes
  are removed after 7 days, all snapshots after 90 days, and beyond 20 the oldest go -
  except the snapshot of the last applied change and those of pending or outcome-unknown
  changes. On the first start after the update this can remove old snapshots at once;
  copy `/app/data` out first if you want to keep them (`docker cp wirehand:/app/data ./backup`),
  or set the three `WIREHAND_SNAPSHOT_*` variables to `0`.
- **`rollback_change` without a native rollback** (IOS/XE/NX-OS, EOS, VRP5, FortiGate) now
  returns the snapshot of the last **applied** change, not the newest snapshot (which could
  belong to a proposal that was never applied). With no applied change it says so instead
  of falling back to the newest one.
- **Linux saves no placeholder snapshots any more.** `propose_change` says that backups are
  part of the change; the audit entry has `snapshot=""`. Existing placeholder files are
  marked in `list_snapshots` and removed by the cleanup.
- `confirm_change` answers name the pre-change snapshot by name, with the `get_snapshot`
  call to read it, instead of a file path.

### Upgrading to 0.6.0

Every tool call now has an overall deadline of 60 s (see
"Timeouts and unknown outcomes"). What changes for existing setups:

- The front-end's tool timeout must be **longer than 60 s**, or it gives up before
  wirehand answers.
- `WIREHAND_CMD_TIMEOUT` defaults to 45 (was 60). If you set it to 60 or more, startup logs
  a warning, because the deadline then always cuts that step off first.
- New answers: HTTP 504 when a deadline runs out, HTTP 409 when a device is still busy
  with another call (nothing sent), and HTTP 502 `NOT CONFIRMED - OUTCOME UNKNOWN` when a
  change step fails after it was sent. Before, a failed exec/rollback command was retried
  once and could still be reported as `EXECUTED` / `ROLLED BACK`.

## 0.5 - 2026-09-19

The model can no longer confirm its own proposals, and all rules are files instead of code.

- **0.5.0:** `confirm_change` needs a one-time code (TOTP) from the user's authenticator app. Can be
  switched off globally or per device with `confirm: off`.
- **0.5.1** (2026-09-19): questions a device asks are answered. Before, a rollback on Huawei VRP8 was
  reported as done while the device was still asking.
- **0.5.2** (2026-09-21): slow models get more time to use a code (`WIREHAND_APPROVAL_MAX_AGE`).
- **0.5.3** (2026-09-30): `confirm: off` per containerlab kind works. A wrong inventory entry is reported with
  its device name.
- **0.5.4** (2026-10-02): the read-path rules move to `config/safety/`, one file per device type, and several
  gaps in them are closed (pipelines, redirections, abbreviated commands).
- **0.5.5** (2026-10-05): platform behaviour moves to `config/platforms/`. SSH keys (`key_file`) are no longer
  supported.
- **0.5.6** (2026-10-09): Apache License 2.0.

### Upgrading to 0.5.0

Changes now require a one-time approval code
by default, so `confirm_change` answers 503 until you either set `WIREHAND_TOTP_SECRET`
(`docker exec wirehand python -m app.approval --new`) or set `WIREHAND_CONFIRM_MODE=off`
to keep the old behaviour. Reading, proposing and staging keep working either way -
only the apply step is gated.

## 0.4 - 2026-09-19

Closes two ways to change a device without approval.

- `rollback_change` only stages the rollback; `confirm_change` applies it.
- On Linux devices `run_read` runs only commands from an allow-list. Before, everything that was not on a
  blocklist ran.

## 0.3 - 2026-08-23

First version in this repository. Tools to read devices and to stage and confirm changes over SSH,
containerlab discovery, snapshots and an audit log.

- **0.3.4** (2026-09-10): `list_devices(check=true)` shows which devices are reachable, and a dead
  session is reopened for reads.
- **0.3.6** (2026-09-14): the reachability check marks addresses that several labs share.
- **0.3.8** (2026-09-19): a failed login no longer makes the model give up on a device for good.

Versions before 0.3 are not documented; they are not part of the Git history.
