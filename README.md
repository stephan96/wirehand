# wirehand

*LLM-driven network operations, with human approval for every change.*

**Version:** 0.8.0 · **License:** [Apache-2.0](LICENSE)

## Contents

- [Summary](#summary)
- [Demo videos](#demo-videos)
- [How it works](#how-it-works)
  - [Overview](#overview)
  - [Tools](#tools)
- [Key properties](#key-properties)
- [Installation](#installation)
  - [Installer](#installer)
  - [Quick start (git clone)](#quick-start-git-clone)
  - [Development install (tarball)](#development-install-tarball)
  - [Updating to a new version](#updating-to-a-new-version)
- [Configuration](#configuration)
  - [`.env`](#env-next-to-docker-composeyml-chmod-600)
  - [`config/inventory.yaml`](#configinventoryyaml)
  - [Device keys reference](#device-keys-reference)
  - [Access control](#access-control)
  - [`config/safety/` - read-path rules per device type](#configsafety---read-path-rules-per-device-type)
  - [`config/platforms/` - how wirehand works with each device type](#configplatforms---how-wirehand-works-with-each-device-type)
  - [Adding a device type](#adding-a-device-type)
- [Connecting the front-ends](#connecting-the-front-ends)
  - [Open WebUI](#open-webui)
  - [Onyx](#onyx)
- [Devices](#devices)
  - [Inventory](#inventory)
  - [containerlab](#containerlab)
  - [containerlab kind mapping](#containerlab-kind-mapping)
  - [Reachability check](#reachability-check)
- [Changes](#changes)
  - [Platform behavior](#platform-behavior)
  - [Approving changes](#approving-changes)
- [Timeouts and unknown outcomes](#timeouts-and-unknown-outcomes)
- [Audit log & snapshots](#audit-log--snapshots)
- [Troubleshooting](#troubleshooting)
- [Tests](#tests)
- [Design rules](#design-rules)
  - [Who is actually using the tools](#who-is-actually-using-the-tools)
  - [The rules, and the problem each one solves](#the-rules-and-the-problem-each-one-solves)
  - [The short version](#the-short-version)
- [Scaling](#scaling)
- [Roadmap](#roadmap)
- [License](#license)

## Summary

**wirehand** lets an LLM front-end such as Open WebUI or Onyx work on real network
devices and Linux servers over SSH. It can:

- run CLI commands to collect system status
- analyze the output
- apply configuration changes, with explicit human approval

wirehand works with devices that are listed in its inventory and reachable via SSH
from the host it runs on. Inventory entries come from a manual inventory file or from a
Containerlab auto-discovery feature.

wirehand is a small FastAPI service, shipped as a Docker container, that exposes a
handful of well-described tools via OpenAPI. Any front-end that can use an
"OpenAPI tool server" can use wirehand.

**Platform support**

wirehand uses [Netmiko](https://github.com/ktbyers/netmiko) for SSH. It currently
accepts the device types it has platform logic for (facts bundles, commit/rollback
handling), so not every device type Netmiko supports works with wirehand yet:

| Status | `device_type` |
|---|---|
| Tested | `cisco_xr`, `huawei_vrpv8`, `fortinet`, `linux` |
| Implemented, not yet tested | `cisco_ios`, `cisco_xe`, `cisco_nxos`, `huawei`, `arista_eos`, `juniper_junos` |

A device with any other type in `config/inventory.yaml` stops the inventory from
loading; the error names the device and lists the supported types.

Adding a device type takes two files: one in `config/platforms/` and its read-path rules
in `config/safety/`. No Python is needed as long as the new type applies changes the way
one of the existing platforms does. See
[Adding a device type](#adding-a-device-type) under Configuration.

**Security by design**

- Credentials stay on the wirehand server; the LLM never sees them.
- Every change is staged, approved by a human on a page outside the chat (login plus a
  one-time TOTP code per change), snapshotted and audited. TOTP approval can be turned off
  globally or per device (e.g. for disposable lab nodes); see Configuration.

## Demo videos

Both demos use Cisco XRd devices running in [containerlab](https://containerlab.dev/).

**Configuration** - an LLM proposes a configuration change, a human approves it,
wirehand snapshots the device and applies it.

https://github.com/user-attachments/assets/dfb961e7-9b55-480c-8ec8-f4645a874474

**Troubleshooting** - an LLM collects status from devices and analyzes the output.

https://github.com/user-attachments/assets/fca9ff9b-2d4a-4be0-83f1-4882bda2c31c

## How it works

### Overview

![wirehand high-level view](wirehand_high_level_view_v0.4.png)

1. **LLM & Orchestration:** The user chats in Open WebUI. The model (local LLM
   served by ollama or optionally a Cloud LLM) decides to call a wirehand tool, which Open WebUI sends over HTTP.
2. **Tool Server:** wirehand's FastAPI/OpenAPI server resolves the device name via the
   inventory, checks permissions (access level, read-only command rules), looks up the
   credentials server-side, and hands the commands to Netmiko.
3. **Target Devices:** Netmiko runs the commands over SSH on the device which can be 
   containers, virtual machines or physical hosts. The output travels back as plain
   text to the chat.

### Tools

Listed in the order a session typically uses them.

| Tool | Type | What it does |
|---|---|---|
| `list_devices(refresh, check)` | read | Device names, platform, access level, CONFIRM (what applying a change needs: `totp` = your approval on the approval page, `off` = change ID only, `-` = read-only), mgmt IP. `refresh=true` forces a rescan; `check=true` adds a STATE column (up / DOWN / `up?`) by TCP-probing each SSH port from the wirehand host. |
| `get_facts(device)` | read | One-call overview bundle (version, interfaces, routing summary, neighbors, recent log) - the intended first step of an analysis. |
| `run_read(device, commands, filter, context)` | read | Read-only commands. On network devices a blocklist plus argument-level checks; on **Linux devices an allow-list**: only known read-only commands run at all, everything else is refused (see "Key properties"). `device` accepts several names comma-separated. `filter` is a server-side case-insensitive regex; only matching lines (plus `context` surrounding lines) are returned - essential for running-configs and logs. |
| `propose_change(device, config, reason, mode)` | stage | Checks that the device is reachable, builds a preview, returns a 6-char change ID. **Applies nothing.** `mode='config'` (default) = configuration lines; `mode='exec'` = operational maintenance commands (reset, clear, process restarts) that must run in user/exec view - e.g. Huawei `reset ospf process 1`. |
| `confirm_change(code)` | write | Saves a configuration snapshot, then applies the staged change identified by its change ID (`code`): config mode + commit/save for `config`, plain exec for `exec` and for a staged `rollback`. Requires `access: rw` and - unless confirmation is switched off for that device - that the user has approved this change on the approval page. See "Approving changes". |
| `rollback_change(device)` | stage | IOS-XR / VRPv8 / Junos: *stages* a native rollback of the last commit and returns a change ID - **undoes nothing** until `confirm_change`. Other platforms: touches nothing and returns the snapshot from before the last **applied** change, so a corrective change can be proposed. Linux has no snapshots. |
| `create_snapshot(device, reason)` | read | Saves the current configuration as a snapshot on demand, e.g. as a baseline before a maintenance window. Changes nothing on the device, needs no approval, works on `access: ro` devices too. Not needed before a change - `confirm_change` saves one itself. Linux has no snapshots. |
| `list_snapshots(device)` | read | The saved configuration snapshots of a device, newest first: change ID, what became of the change (applied, rejected, outcome unknown, on demand, ...), reason, and the rollback base. See "Audit log & snapshots". |
| `get_snapshot(device, name, filter, context)` | read | One snapshot (`name` from `list_snapshots`, or `latest`): the configuration **before** the named change (on demand: when it was created), unmodified. `filter` / `context` work as in `run_read`. |
| `get_audit_log(device, n)` | read | The last `n` audit entries, optionally filtered by device. |

Output of every tool is plain text (small local models handle text much better than
JSON) and capped at ~20k tokens (`WIREHAND_MAX_OUTPUT_CHARS`); truncation is marked in the
output together with the hint to use `filter`.

## Key properties

- **Credentials never reach the LLM.** The model sees what `list_devices` returns: name,
  platform, access level, approval mode, management IP and description. Usernames,
  passwords, enable secrets and the TOTP secret stay server-side (inventory file +
  environment variables).
- **Reading is always safe.** `run_read` refuses write/privileged commands no matter what
  the model asks, in three layers: argument-level hard refusals (redirection, chaining,
  command substitution, `find -delete`, `awk 'BEGIN{system(...)}'`, `ethtool -s`,
  `journalctl --vacuum`, vendor shell escapes such as IOS-XR `run` or Junos `start shell`,
  and write-capable pipe modifiers such as `| file`, `| utility`, `| save`), then the write
  blocklist (configure, commit, rm, sudo, ...), then the allow-list - for every stage of a
  pipeline. On **Linux devices the allow-list is the last word**: what is not on it is refused. A blocklist can only name the
  commands somebody thought of, and on a shell that is never all of them - `touch`, `cp`,
  `ln -s` and `wget` are exactly the kind that used to slip through. Network CLIs keep the
  blocklist and allow unknown verbs: their exec view cannot start arbitrary programs, and
  vendor read verbs are far too varied to enumerate. All three layers are data, not code:
  they live in `config/safety/` - one file per device type plus a shared `common.yaml`
  (see "Configuration") - and are validated on load.
- **Every write is two-stage and human-gated.** `propose_change` and `rollback_change` only
  *stage* an operation and return a change ID. Change IDs are single-use and expire after
  10 minutes.
- **The approval is something the model cannot produce.** The change ID travels back
  through the model, so on its own it proves nothing - a model that decides to approve for
  you simply calls `confirm_change` with the change ID it was just handed, and small local models
  do exactly that. `confirm_change` therefore only applies what a human has approved on
  wirehand's own web page: behind a login, with a one-time code (TOTP) that is consumed on
  first use and counts for that one change. The code never passes through the chat. No
  system prompt can replace this - see "Approving changes".
- **Every tool call ends.** Each tool has an overall deadline (60 s by default). A
  `confirm_change` that runs out of time answers `OUTCOME UNKNOWN` instead of guessing,
  and a change command is never sent twice (see "Timeouts and unknown outcomes").
- **Everything is logged.** Every tool call lands in an append-only audit log; every
  applied change first saves a configuration snapshot - except on Linux, which has no
  configuration to snapshot (see "Audit log & snapshots").

## Installation

Requirements: Docker + Compose on the machine that can reach your devices - for
containerlab that is the clab host itself.

### Installer

```bash
curl -fsSL https://raw.githubusercontent.com/stephan96/wirehand/main/install.sh | bash
```

Run it as your normal user, not as root; it calls `sudo` where it needs to. It goes through
the quick start below step by step and asks before every change:

1. checks git, curl, Docker, Compose and qrencode (optional), and offers to install what is missing
2. clones wirehand to `~/docker/wirehand` (or a folder of your choice)
3. creates `.env` with a random API key, asks for the containerlab folder and the approval mode
4. offers to install containerlab if it is missing (default: no)
5. builds the image, sets up the approval codes (as a QR code, or as text without `qrencode`)
   and the login and address of the approval page, starts wirehand
6. checks `/health` and `list_devices`
7. adds devices to the inventory, if you want

Running it again is safe: existing settings are the defaults, the API key and the approval
secret and login stay, and `.env` and `config/inventory.yaml` are backed up (`*.bak-<time>`) before they change. The
backups contain credentials too; delete them when you no longer need them.

In an existing clone every step also runs on its own, for example `./install.sh add-device`;
`./install.sh --help` lists them. `WIREHAND_REF` selects another branch or tag (default `main`):

```bash
curl -fsSL https://raw.githubusercontent.com/stephan96/wirehand/main/install.sh | WIREHAND_REF=<tag> bash
```

If Docker or containerlab is missing, the installer offers to install it, using
[containerlab's setup script](https://github.com/srl-labs/containerlab/blob/main/utils/quick-setup.sh).
If Docker is already installed, it is left alone.

> **Warning:** be careful if this machine runs containers without Docker (Podman on RHEL, or
> Kubernetes with the distribution's `containerd`): installing Docker removes those packages.
> Answer "no" and install Docker yourself in that case.

### Quick start (git clone)

The same by hand:

```bash
mkdir -p ~/docker && cd ~/docker
git clone https://github.com/stephan96/wirehand.git    # creates ~/docker/wirehand
cd wirehand

cp .env.example .env
cp config/inventory.yaml.example config/inventory.yaml
$EDITOR .env                    # at least WIREHAND_API_KEY and WIREHAND_CLAB_DIR
$EDITOR config/inventory.yaml   # replace the example device with your own (or remove it)
chmod 600 .env config/inventory.yaml

docker compose build --build-arg APP_UID=$(id -u) --build-arg APP_GID=$(id -g)
docker compose up -d
curl -H "Authorization: Bearer $(grep WIREHAND_API_KEY .env | cut -d= -f2)" \
     http://localhost:8110/list_devices
```

The two `.env` lines to set at least:

```bash
WIREHAND_API_KEY=change-me-long-random-string
WIREHAND_CLAB_DIR=/home/<user>/containerlabs   # host folder with your containerlab topologies
```

With a containerlab lab of three XRd routers deployed, the `curl` returns:

```
NAME                  PLATFORM       ACC CONFIRM MGMT-IP         DESCRIPTION
wirehand-lab-xrd-xrd1 cisco_xr       rw  off     172.20.25.4     containerlab wirehand-lab-xrd / cisco_xrd
wirehand-lab-xrd-xrd2 cisco_xr       rw  off     172.20.25.3     containerlab wirehand-lab-xrd / cisco_xrd
wirehand-lab-xrd-xrd3 cisco_xr       rw  off     172.20.25.2     containerlab wirehand-lab-xrd / cisco_xrd
```

CONFIRM is `off` here because this lab runs with `WIREHAND_CONFIRM_MODE=off`; with the
shipped default (`totp`) the column reads `totp`. In that mode, changes can only be applied
once the approval codes and the login of the approval page are set up: see
[Setting it up](#setting-it-up).

To let an LLM use the tools, register wirehand in your front-end; see
[Connecting the front-ends](#connecting-the-front-ends).

If you want to start without an LLM, have a look at [CURL_Examples.md](CURL_Examples.md):
every tool is a plain HTTP endpoint. For example, a read-only command on one of the
routers:

```bash
export WH=http://localhost:8110
export AUTH="Authorization: Bearer $(grep WIREHAND_API_KEY .env | cut -d= -f2)"

curl -s -H "$AUTH" --get \
  --data-urlencode "device=wirehand-lab-xrd-xrd1" \
  --data-urlencode "commands=show lldp neighbors" \
  $WH/run_read
```

```
=== wirehand-lab-xrd-xrd1 : show lldp neighbors ===

Sat Oct 17 08:05:48.967 UTC
Capability codes:
        (R) Router, (B) Bridge, (T) Telephone, (C) DOCSIS Cable Device
        (W) WLAN Access Point, (P) Repeater, (S) Station, (O) Other

Device ID       Local Intf                      Hold-time  Capability      Port ID
xrd2            GigabitEthernet0/0/0/1          120        R               GigabitEthernet0/0/0/1
xrd3            GigabitEthernet0/0/0/2          120        R               GigabitEthernet0/0/0/1

Total entries displayed: 2
```

`.env` and `config/inventory.yaml` are listed in `.gitignore`, so a later `git pull`
never overwrites them. The read-path rules in `config/safety/` and the platform definitions
in `config/platforms/` need no copying - they ship ready to use, and
`docker exec wirehand python -m app.safety --lint` / `python -m app.platforms --lint` show
what is in force.

### Development install (tarball)

Use this when working with a local build that is not (yet) pushed to GitHub.

```bash
tar xzf wirehand-<version>.tar.gz -C ~/docker    # creates/overwrites ~/docker/wirehand
cd ~/docker/wirehand

cp .env.example .env
cp config/inventory.yaml.example config/inventory.yaml
$EDITOR .env                    # see "Configuration" below
$EDITOR config/inventory.yaml
chmod 600 .env config/inventory.yaml

docker compose build --build-arg APP_UID=$(id -u) --build-arg APP_GID=$(id -g)
docker compose up -d

# smoke test (replace the key):
curl -H "Authorization: Bearer $(grep WIREHAND_API_KEY .env | cut -d= -f2)" \
     http://localhost:8110/list_devices
docker logs wirehand | grep "device(s)"          # one line per discovered lab
```

**Why `--build-arg APP_UID/APP_GID`:** bind mounts keep host ownership. A file with mode
600 is only readable by its *owner*, so the user inside the container must have the same
uid as you on the host. The build args bake your uid/gid into the image. If you skip
this on a system where your uid is not 1000, the container dies with
`PermissionError: ... inventory.yaml`.

Do **not** pass them as a variable prefix (`UID=$(id -u) GID=$(id -g) docker compose ...`):
bash and zsh mark `UID` read-only. The shell prints `UID: readonly variable`, the build
then runs anyway and exits 0 with `UID` unset, compose falls back to the `${UID:-1000}`
default - and you get an image with uid 1000. `GID` is *not* read-only and does get
through, so the image ends up half right and the one-line error is easy to scroll past.

`--build-arg` works in every shell. If you prefer a one-liner, put `env` in front
(`env UID=$(id -u) GID=$(id -g) docker compose ...`): that sets the variables for the
child process instead of the shell. Note that `docker compose up --build` takes no
`--build-arg`, so building and starting are two commands.

**Why `network_mode: host`:** Docker isolates bridge networks from each other, so a
normally-bridged container cannot reach the containerlab management bridge
(172.20.20.0/24). Host networking sidesteps that; it also means port 8110 is bound
directly on the host and the local machine is reachable from inside the container as
`127.0.0.1`.

### Updating to a new version

With a git clone, `git pull` in `~/docker/wirehand` replaces the first line below; the
build and start steps are the same.

Do **not** unpack the tarball *inside* `~/docker/wirehand` - the archive contains the
`wirehand/` folder as prefix and you would end up with a nested copy while building
the old code. Unpack in the parent (`~/docker`).

```bash
tar xzf wirehand-<version>.tar.gz -C ~/docker    # safe: .env and config/inventory.yaml are NOT in the archive (only *.example files)
cd ~/docker/wirehand
docker compose build --build-arg APP_UID=$(id -u) --build-arg APP_GID=$(id -g)
docker compose up -d
curl -s http://localhost:8110/openapi.json | grep -o '"version": *"[^"]*"'
```

**Upgrading to 0.5.0 needs one decision.** Changes now require a one-time approval code
by default, so `confirm_change` answers 503 until you either set `WIREHAND_TOTP_SECRET`
(`docker exec wirehand python -m app.approval --new`) or set `WIREHAND_CONFIRM_MODE=off`
to keep the old behaviour. Reading, proposing and staging keep working either way -
only the apply step is gated.

`curl -s http://localhost:8110/health` shows `confirm_mode` and `approval_ready`.

**Upgrading to 0.6.0:** every tool call now has an overall deadline of 60 s (see
"Timeouts and unknown outcomes"). What changes for existing setups:

- The front-end's tool timeout must be **longer than 60 s**, or it gives up before
  wirehand answers.
- `WIREHAND_CMD_TIMEOUT` defaults to 45 (was 60). If you set it to 60 or more, startup logs
  a warning, because the deadline then always cuts that step off first.
- New answers: HTTP 504 when a deadline runs out, HTTP 409 when a device is still busy
  with another call (nothing sent), and HTTP 502 `NOT CONFIRMED - OUTCOME UNKNOWN` when a
  change step fails after it was sent. Before, a failed exec/rollback command was retried
  once and could still be reported as `EXECUTED` / `ROLLED BACK`.

**Upgrading to 0.6.3:** two new read tools, `list_snapshots` and `get_snapshot`, and an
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

**Upgrading to 0.8.0 needs a login.** Changes are now approved on a web page, no longer with
a code in the chat (issue #65): a code for change A could also apply change B. Until the
login exists, `confirm_change` answers 503 on every `totp` device. Reading and proposing keep
working, and `confirm: off` devices are not affected.

1. Create the login and put the two printed lines into `.env`:
   `docker exec -it wirehand python -m app.login --new`
   (`./install.sh up` asks for it and for the address in step 2.)
2. Set `WIREHAND_APPROVAL_URL` in `.env` to the address your browser reaches wirehand under,
   e.g. `http://192.0.2.10:8110`, then run `docker compose up -d`. Bookmark `<that address>/approval`.
3. Replace the system prompt in the front-end (see "Connecting the front-ends") and refresh
   the tool server there: `confirm_change` has no `approval` parameter any more. A code sent in
   the chat approves nothing.
4. Alert workflows that waited for a code as a reply: post the link from the
   `propose_change` answer instead, and let the reply only wake the model up.

An existing `WIREHAND_TOTP_SECRET` and the entry in your authenticator app stay valid.

New audit events: `change_approved`, `approval_denied`, `approval_login` and
`approval_login_failed`. After `DEVICE BUSY` or a failed snapshot, no new code is needed.

**Upgrading to 0.7.1:** bug fixes.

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

**Upgrading to 0.7.0:** the configuration snapshot moves from `propose_change` /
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

**Upgrading to 0.6.7:** adds the [installer](#installer). Nothing changes for existing setups.

**Upgrading to 0.6.6:** fixes the `quit` lines 0.6.5 inserted into Huawei changes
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

**Upgrading to 0.6.5:** on Huawei VRP8 and VRP5 a config line the device rejects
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

**Open WebUI caches the tool description: after an update, toggle the tool-server entry
off/on (or re-add it) so the model sees the new tool descriptions.**

## Configuration

### `.env` (next to docker-compose.yml, chmod 600)

```bash
WIREHAND_API_KEY=change-me-long-random-string
WIREHAND_CONFIRM_MODE=totp                    # totp (default) | off - see "Approving changes"
WIREHAND_TOTP_SECRET=JBSWY3DPEHPK3PXP...      # docker exec wirehand python -m app.approval --new
WIREHAND_APPROVAL_MAX_AGE=120                 # seconds a code stays valid after the app moves on
WIREHAND_APPROVAL_USER=stephan                # login of the approval page; both lines from:
WIREHAND_APPROVAL_PASSWORD_HASH=scrypt:...    # docker exec -it wirehand python -m app.login --new
WIREHAND_APPROVAL_URL=http://192.0.2.10:8110  # address your browser reaches wirehand under
WIREHAND_APPROVAL_SESSION_MINUTES=480         # how long a login on that page lasts
WIREHAND_CLAB_DIR=/path/to/containerlabs       # host path with your labs
UBUNTU_USER=netops                           # credentials referenced from inventory.yaml
UBUNTU_PASS=...
```

Dotenv rules that bite in practice: no spaces around `=`, no `export`, and everything
after `#` counts as a comment - a password containing `#` gets silently cut. Avoid
`$ # " ' \ `` ` `` in values (the same file is used by Compose for interpolation). If the
container reports `env var 'X' which is not set` although you set it, check with
`docker compose config | grep X` what actually arrives, and remember that `.env` changes
need `docker compose up -d` (a plain `restart` does not reread it).

### `config/inventory.yaml`

```yaml
devices:                       # manual devices; {} if you only use containerlab
  UBUNTU:
    host: 127.0.0.1            # the clab host itself, via host networking
    device_type: linux
    username: env:UBUNTU_USER # env:VAR -> resolved from the container environment
    password: env:UBUNTU_PASS
    access: ro                 # ro (default) | rw; start ro, lift deliberately
    confirm: totp              # totp | off - overrides WIREHAND_CONFIRM_MODE for this device
    description: containerlab host
    tags: [host, linux]

containerlab:                  # defaults for every *discovered* lab node
  default_access: rw           # ro | rw for discovered nodes; labs are disposable
  default_confirm: off         # totp | off for discovered nodes - the global
                               #   WIREHAND_CONFIRM_MODE applies when omitted
  long_names: false            # true -> full names like clab-xrd-test-xrd1
  kinds:                       # per-kind overrides; beat the two defaults above
    huawei_vrp: { device_type: huawei_vrpv8 }   # NE40E/CE = VRP8; 'huawei' for VRP5 images
    cisco_xrd: { access: rw, confirm: off }     # device_type | access | confirm
  credentials:                 # for kinds whose generated inventory has no password
    fortinet_fortigate: { username: admin, password: env:FGT_PASS }
```

Discovered nodes get no `confirm:` of their own - they are not in this file - so
`containerlab.default_confirm` (or `kinds.<kind>.confirm`) is the only place to set it
for them. A node listed under `devices:` is a manual device and uses its own `confirm:`.

`config/inventory.yaml.example` ships the same structure with every key spelled out,
including the ones the example above leaves at their default.

### Device keys reference

These are the keys a device entry under `devices:` in `config/inventory.yaml` accepts.

| Key | Default | Meaning |
|---|---|---|
| `host` | *required* | IP or hostname; resolved inside the container |
| `device_type` | *required* | Netmiko driver, see the list below |
| `username` | *required* | the account the LLM effectively works as |
| `password` | - | SSH password |
| `secret` | - | enable password; used on `cisco_ios`, `cisco_xe`, `cisco_nxos`, `arista_eos` |
| `port` | `22` | SSH port |
| `timeout` | `30` | passed to Netmiko as `timeout`; over SSH it has practically no effect (see below) |
| `access` | `ro` | `ro` \| `rw` - whether the device may be changed at all |
| `confirm` | `WIREHAND_CONFIRM_MODE` | `totp` \| `off` - who may approve a change |
| `description` | `""` | free text, shown to the model |
| `tags` | `[]` | free-form labels, shown to the model |

`device_type` is the Netmiko driver: `linux`, `cisco_ios`, `cisco_xe`, `cisco_xr`,
`cisco_nxos`, `huawei`, `huawei_vrpv8`, `fortinet`, `arista_eos`, `juniper_junos`.

`env:VARNAME` works for `username`, `password` and `secret`.

`timeout` does **not** limit how long a command may take. wirehand gives every command an
explicit Netmiko `read_timeout` (`WIREHAND_CMD_TIMEOUT` / `WIREHAND_CHANGE_CMD_TIMEOUT`),
which takes precedence, and the SSH connect has its own fixed limits (15 s TCP connect,
30 s banner). Netmiko 4 uses `timeout` only for telnet and its old delay-factor mode,
neither of which wirehand uses. The key is accepted so existing inventories still load.
There are no per-device deadlines; see "Timeouts and unknown outcomes".

`secret` is only consulted on platforms whose `config/platforms/` file sets
`session.enable: true` (`cisco_ios`, `cisco_xe`, `cisco_nxos`, `arista_eos`) - it triggers
Netmiko's `enable()` when a session opens. On a device whose account already lands in privileged mode, leave
it out.

Unknown keys are refused rather than ignored, so a typo like `passwrod:` fails the load
instead of silently producing a device without a password. The error names the device, the
key it choked on and the keys that do exist:

```
device 'core-sw1': unknown key(s) passwrod. Known keys: access, confirm, description,
device_type, host, password, port, secret, tags, timeout, username
```

A missing `host`, `device_type` or `username` fails the same way.

Missing `env:` variables fail the whole inventory load at startup - deliberately
(fail-fast beats a device with half-empty credentials). Remove dead references.

### Access control

`access: ro` allows `get_facts`/`run_read` only; `rw` additionally allows
propose/confirm/rollback (config **and** exec mode - a rollback is staged and confirmed
like any other change). `rw` decides *whether* a device can be changed, `confirm:` decides
*who may approve* it (see "Approving changes"). Recommended path: everything `ro`,
lift devices to `rw` one at a time, first write test on a disposable lab node.

For Linux devices, the SSH account is what the LLM gets: the read path can `cat`
anything that account can read. Use a dedicated low-privilege user rather than your
personal account, and grant targeted passwordless sudo only for commands you expect in
changes. The read path never escalates (`sudo` is refused there) and runs allow-listed
read commands only - but an allow-listed `cat` still reads every file the account can
read, so the account, not the allow-list, is what bounds exposure.

### `config/safety/` - read-path rules per device type

The lists that decide what `run_read` may execute live in this directory, not in the
code, so they can be reviewed and extended without touching Python. There is one file per
supported `device_type` - the same name you write in `inventory.yaml` - plus one file that
applies to all of them:

| File | Applies to |
| --- | --- |
| `common.yaml` | every device: redirection and chaining in any spelling (`>`, `;`, `&`, `\|\|`), command and process substitution, piping into an interpreter, write-capable pipe modifiers (`\| file`, `\| save`, ...), interpreters (`bash`, `python`, `tclsh`), `ssh`/`telnet`/`curl` |
| `linux.yaml` | `linux` - deny by default, with the full Linux allow-list |
| `cisco_ios.yaml`, `cisco_xe.yaml`, `cisco_xr.yaml`, `cisco_nxos.yaml` | the Cisco platforms, each with its own shell escapes (`run`, `guestshell`, `event manager`) |
| `huawei.yaml`, `huawei_vrpv8.yaml` | Huawei VRP5 / VRP8 (`system-view`/`sys`, `undo`, `save`, `reset`) |
| `fortinet.yaml` | FortiGate (`config`, `execute`, `diagnose ... kill/clear`, `sudo`, `fnsysctl`) |
| `arista_eos.yaml`, `juniper_junos.yaml` | Arista EOS, Junos (`start shell`, `request`, `restart`, op-mode `set`/`file`) |
| `local/<name>.yaml` | optional, your own additions - see below |

A device of type `cisco_xr` is checked against `common.yaml` + `cisco_xr.yaml` (+
`local/common.yaml` + `local/cisco_xr.yaml` if present), so a rule in `cisco_xr.yaml`
never affects a Huawei or a Linux box. Every file has the same three sections, evaluated
in a fixed order that the files cannot change; a device file also sets the default:

| Key | What it holds | On a match |
| --- | --- | --- |
| `hard_refusals` | argument-level checks: `find -delete`, `ethtool -s`, vendor shell escapes, ... | refused, with that entry's `reason` - wins even over an allow-listed verb |
| `blocklist` | known write/privileged verbs, grouped (`package-managers`, `config-mode-and-commit`, ...) | refused |
| `allowlist` | known-good read verbs, grouped (`networking`, `read-verbs`, ...) | allowed |
| `default` (device files only) | `deny` or `allow` | what happens to a command that matches nothing |

**A pipeline is checked stage by stage**, each stage like a command of its own:
`cat x | crontab -` is refused on Linux because `crontab` is not on the allow-list - the
allowed `cat` in front does not carry it through. The split follows shell quoting, so
`grep -E 'a|b' file` stays one stage. On a network CLI the stages are pipe modifiers
(`| include`, `| match`), which the device files list in an allow-list group of their own.

**Network CLIs accept abbreviations** - `config t`, `sys`, `exe reboot`, `wr` - so the
vendor files write a write verb as its shortest distinctive prefix plus `[a-z]*`
(`'^con[a-z]*(\s|$)'`) rather than the full word. Keep that in mind when you add one.

`linux` ships with `default: deny`: nothing runs there unless the allow-list names it. The
network platforms ship with `default: allow`, because their exec view cannot start
arbitrary programs - on them the allow-list only documents the read verbs. Switching a
platform to `default: deny` makes it allow-list only, so extend its `allowlist` first.

Each entry is a Python regular expression, matched with `re.search` against the command
after whitespace collapse, case-insensitively unless the entry sets `case_sensitive: true`
(which is how `ethtool -S` stays readable while `ethtool -s` is refused). Within a section
the order of entries does not matter. Always single-quote a pattern so YAML keeps the
backslashes:

```yaml
# config/safety/linux.yaml
blocklist:
  - group: package-managers
    patterns:
      - '^(apt|apt-get|dnf|yum|pip|pip3|snap|apk)\s+(install|remove|purge|upgrade|autoremove|add|del|fix)'

allowlist:
  - group: networking
    patterns:
      - '^(ss|netstat|arp|traceroute)(\s|$)'    # (\s|$) also matches the bare verb
      - '^(ethtool)(\s|$)'                      # '\s' alone would require an argument
```

Check the rules before they go live, and after every edit. `--explain` answers "why was
this refused?" by naming the file, the entry and the reason:

```bash
docker exec wirehand python -m app.safety --lint      # or: python -m app.safety --lint config/safety
docker exec wirehand python -m app.safety --explain huawei_vrpv8 'system-view'
#   huawei_vrpv8: 'system-view'
#     REFUSED by hard_refusals in huawei_vrpv8.yaml
#     pattern: '^system-view\b'
#     reason:  vendor config view - use propose_change
```

Edits are picked up within `WIREHAND_SAFETY_RESCAN` seconds (30 by default);
`list_devices(refresh=true)` applies them at once. The rules are **fail-closed**: if any
file is unparseable, has an unknown key, a missing section or an uncompilable regex - or
if a supported `device_type` has no file of its own - nothing is loaded. On startup that
aborts the container (`docker logs wirehand` names the file and the offending entry); at
runtime the rules already in memory keep serving and the error is logged, so a typo can
never widen the read path.

Two things to keep in mind when editing:

- **These files are security policy.** Whoever can write them can grant arbitrary command
  execution on the read path. They are mounted read-only into the container; keep them
  owned by the admin account and out of reach of the service user.
- **Adding a verb to `linux.yaml`'s `allowlist` grants it on every Linux device.** Check
  that none of its *arguments* can write - that is what `hard_refusals` is for. The
  pattern matches the verb, so `find` on the allow-list is what made `find ... -delete`
  necessary as a hard refusal.

#### Local additions: `config/safety/local/`

The shipped files are version-controlled and get improved between versions, so a
`git pull` replaces them. Put your own rules in `config/safety/local/<name>.yaml` instead,
where `<name>` is `common` or a `device_type`. That directory is in `.gitignore` and not
part of a release, so updates leave it alone:

```yaml
# config/safety/local/linux.yaml - only the sections you need
allowlist:
  - group: site-tools
    patterns:
      - '^(jq)(\s|$)'

hard_refusals:
  - pattern: '^cat\s+/etc/app/secrets'
    reason: application secrets are off limits on the read path
```

A local file can only **add** entries to its device type (or to every type, for
`local/common.yaml`): it cannot remove a shipped rule and cannot set `default`. A file
whose name is not `common` or a supported `device_type` is refused rather than ignored,
so a typo such as `cisco-xr.yaml` shows up in `--lint` instead of silently not applying.
After an update, `--lint` plus `python -m pytest tests/test_safety.py` tells you whether
the result is sound.

### `config/platforms/` - how wirehand works with each device type

Everything wirehand does differently per platform - apart from the read-path rules - is
described here, again one file per supported `device_type` plus a `common.yaml`. **The set
of files is the list of supported device types:** a `device_type` without a file is
rejected when the inventory loads, and every file needs its counterpart in
`config/safety/` (and the other way round).

| Key | What it decides |
| --- | --- |
| `facts` | the commands `get_facts` runs |
| `snapshot` | the command whose output is saved before every change and by `create_snapshot` (`null` on Linux: nothing is saved) |
| `session.enable` | call `enable()` when the device has a `secret` |
| `session.prep` | commands sent once when a session opens (Huawei: `mmi-mode enable`) |
| `change.apply` | `config_set` (Netmiko config mode) or `shell` (each line is a command) |
| `change.finish` | after `config_set`: `commit`, `save`, or `none` (FortiOS blocks close themselves) |
| `change.rollback_last` | native rollback of the last commit, or `null` (`rollback_change` returns the snapshot of the last applied change) |
| `change.rollback_in_config` | `true`: `rollback_last` runs in config mode and is then committed (Junos), instead of in exec mode |
| `change.config_command` | the command that enters config mode, if not the Netmiko driver's default (Junos: `configure exclusive`) |
| `change.balance_end` | append missing `end` lines to open `config` blocks (FortiOS) |
| `change.drop_trailing` | trailing lines dropped from a config change (`end`, `return`, `exit`) - the tool leaves config mode itself, and the preview names what was dropped |
| `change.last_line_only` | lines that are dropped at the end like `drop_trailing`, but refused anywhere else (`end`, `return`: in the middle they leave config mode with the change uncommitted) |
| `change.config_errors` | how the device reports a rejected config line (`patterns`), and on commit platforms how the uncommitted change is thrown away (`discard`, verified with `dirty_prompt`, or with `verify`: a `command` whose output must match `clean`); `applied_by` lists the lines that save what is complete so far (FortiOS `next`, `end`); `hint` is shown to the model. See "Rejected config lines" |
| `change.close_views` | the command that leaves a sub-view (`command: quit`), the device answers after which a rejected line is sent again in the parent view (`retry_on`), and the config-mode prompt with the view as group 1 (`view_prompt`). `propose_change` inserts the command into indented changes, `confirm_change` sends it where the device rejects a line inside a sub-view. Needs `config_errors`. See "Missing quit lines" |
| `change.refuse_in_config` | lines a config change must not contain (they leave config mode, commit or reboot), with the reason shown to the model |
| `prompts` | device questions and the answers to them; shared ones in `common.yaml` |
| `comment_prefixes` | lines of a proposed change that are dropped as comments (`#`, `!`) |
| `containerlab.kinds` | the containerlab kinds that map to this `device_type`, with their default credentials |

`refuse_in_config` is matched against every line of a config-mode change. CLIs accept
abbreviations, so a verb is written as its shortest distinctive prefix plus `[a-z]*` (`wr`
is `write`), and `(\s|$)` keeps config words that only start the same way
(`config-register`, `end-policy`, `sysname`) out of it. What is refused runs something
from inside a config change (`do`, `run`, `copy`, `execute`) or commits/saves in the middle
of it; merely leaving a mode (`end`, `exit`, `quit`, `return`) is allowed.

`extends: cisco_ios` lets a file start from another one and override only what differs
(that is all `cisco_xe.yaml` does). `change.apply` and `change.finish` name behaviours that
are implemented in code - a new platform that fits one of them needs no Python; one that
does not (a different commit dialogue, say) needs a code change first.

```yaml
# config/platforms/huawei_vrpv8.yaml (abridged)
version: 1
name: Huawei VRP8
facts: [display version, display ip interface brief, display bgp peer]
snapshot: display current-configuration
session:
  prep: [mmi-mode enable]
change:
  apply: config_set
  finish: commit
  rollback_last: [rollback configuration last 1]
  refuse_in_config:
    reason: the tool enters and leaves system-view and commits/saves itself, ...
    patterns:
      - '^run(\s|$)'                  # 'run <cmd>' runs a user-view command from system-view
      - '^com(m(it?)?)?(\s|$)'        # commit
containerlab:
  kinds:
    huawei_vrp: {username: admin, password: admin}
```

The files are read **once, at startup** - unlike the safety rules, they decide how pooled
sessions are opened and changes committed, so an edit takes effect with
`docker compose restart wirehand`. They are fail-closed in the same way: an unknown key, a
missing required key, an uncompilable regex, a file name that is not a Netmiko driver, a
containerlab kind claimed by two files or a contradiction (a native rollback on a platform
without commits) stops the container, and the log names file and key. Check before
restarting:

```bash
docker exec wirehand python -m app.platforms --lint   # or: python -m app.platforms --lint config/platforms
```

Quote prompt answers and reasons that look like booleans (`'Y'`, `'yes'`, `'no'`) - YAML
reads a bare `yes`/`no` as true/false, and the loader refuses that rather than guess.

### Adding a device type

A new device type is two YAML files, one in each of the two directories above, named
after the Netmiko driver (`<device_type>.yaml`). No Python is needed as long as the
device applies changes the way one of the existing platforms does:

| `change.apply` + `change.finish` | How a change is applied | Used by |
|---|---|---|
| `config_set` + `commit` | config mode, then `commit` | `cisco_xr`, `huawei_vrpv8`, `juniper_junos` |
| `config_set` + `save` | config mode, leave it, then save | `cisco_ios`, `cisco_xe`, `cisco_nxos`, `arista_eos`, `huawei` |
| `config_set` + `none` | config mode; the lines close their own blocks and persist at once | `fortinet` |
| `shell` + `none` | every line is a command of its own | `linux` |

If none of these fits (a different commit dialogue, say), the platform needs a code
change first.

1. **Pick the driver name.** The file name must be a Netmiko `device_type`; the loader
   refuses any other name.
2. **Write the platform file.** Copy the closest existing file in `config/platforms/` to
   `<device_type>.yaml` and adjust `name`, `facts`, `snapshot`, `session` and `change`.
   If the new type only differs in a few keys, start it with `extends: <existing type>`
   and set only those keys (`cisco_xe.yaml` is an example). For `refuse_in_config`, list
   every verb that commits, saves, reboots or runs an exec command from config mode, in
   its shortest abbreviation.
3. **Write the read-path rules.** Copy the closest vendor file in `config/safety/` to
   `<device_type>.yaml`. Put the platform's write verbs in `blocklist`, its shell escapes
   in `hard_refusals`, and keep `default: allow` for a network CLI (or `deny` for
   anything that can start programs, like a shell).
4. **Check both files:**

   ```bash
   docker exec wirehand python -m app.platforms --lint
   docker exec wirehand python -m app.safety --lint
   docker exec wirehand python -m app.safety --explain <device_type> 'configure terminal'
   ```

   Run `--explain` for the platform's config, save and reboot commands; each one must be
   `REFUSED`.
5. **Restart and try it read-only.** `docker compose restart wirehand`, add a device with
   the new `device_type` and `access: ro` to `config/inventory.yaml`, then check
   `list_devices`, `get_facts` and a few `run_read` calls.
6. **Test changes on a disposable node.** Switch it to `access: rw` and run a small
   `propose_change` / `confirm_change`, then a rollback. If the device asks a question on
   the way (`NOT COMPLETED`), add it to `prompts` (see "Devices that ask before they act").
7. **Optional: containerlab.** List the containerlab kinds that map to the new type under
   `containerlab.kinds` in the platform file, with their default credentials.

Your new files are not part of the repository, so a `git pull` or a tarball update leaves
them in place, but they also get none of the fixes made to the shipped files. If the
type works, consider contributing it.

## Connecting the front-ends

### Open WebUI

Admin -> Settings -> **External Tools** -> add: URL `http://<clab-host>:8110`, Auth
Bearer, key = `WIREHAND_API_KEY`. Note that Open WebUI's *browser* talks to the tool
server directly: the URL must be reachable from your workstation, and CORS is handled by
the tool (`WIREHAND_CORS_ORIGINS`, default `*`; it never applies to the approval page). The known Save-button issue on LAN-HTTP
applies (workaround: SSH tunnel to localhost:3000).

Per chat: enable the tool and use **Native** function calling. Recommended: a dedicated
"wirehand" model preset (num_ctx 32k, `ENABLE_KB_EXEC` off for that model) with this
system prompt:

> You operate network devices and Linux servers only through the wirehand tools. Use
> device names exactly as shown by list_devices. Start broad analyses with get_facts;
> for specific questions call run_read directly, and for long outputs always pass a
> filter regex. Never claim a command ran unless you called a tool; base all findings
> on tool output only. On AUTHENTICATION FAILED, report it and stop for that device; if
> the user says the credentials are fixed, call list_devices(refresh=true) and try
> again. Changes: call propose_change, show the user the preview, the change ID and, if the
> answer contains one, the link to the approval page, exactly as returned. Then stop and
> wait. The user approves on that page, not in the chat: never ask for a 6-digit code. When
> the user replies (e.g. "approved"), call confirm_change with that exact change ID, then
> verify the result with run_read. If confirm_change says the change is not approved, pass
> on the link and wait again; do not retry on your own. rollback_change works the same way. Maintenance commands (reset, clear, process restarts) go through propose_change
> with mode='exec', never run_read. If unsure about platform CLI syntax, verify it via
> web search before proposing a change.

**Tool timeout:** every wirehand tool answers within 60 s (its deadline, see "Timeouts
and unknown outcomes") plus a little overhead. The front-end's own timeout for tool calls
must be **longer** than that, e.g. 90 s. If it is shorter, the front-end gives up first:
the model never sees the `504 OUTCOME UNKNOWN`, and may report a change as failed or
retry it while it is still running. Check this in Open WebUI and Onyx whenever you raise
a `WIREHAND_DEADLINE_*` value.


#### Extended prompt: forgotten tool switch

The tool switch is per chat. When it is off, the wirehand tools are simply absent from
the model's schema - and a model that still feels obliged to answer a device question
will invent device names and command output instead of saying so. The following
extended prompt adds an availability rule that turns that silent failure into a visible
message. Same text as above, with the middle paragraph added:

> You operate network devices and Linux servers only through the wirehand tools. Use
> device names exactly as shown by list_devices. Start broad analyses with get_facts;
> for specific questions call run_read directly, and for long outputs always pass a
> filter regex. Never claim a command ran unless you called a tool; base all findings
> on tool output only. On AUTHENTICATION FAILED, report it and stop for that device; if
> the user says the credentials are fixed, call list_devices(refresh=true) and try
> again.
>
> Tool availability: the wirehand tools (list_devices, get_facts, run_read,
> propose_change, confirm_change, rollback_change, create_snapshot, list_snapshots, get_snapshot,
> get_audit_log) are only present when
> the wirehand tool server is enabled for this chat. If a request requires one of them
> and it is not among your available tools, do NOT answer from your own knowledge, do
> not guess device names, inventory contents or command output, and do not describe
> what you would have run. Reply only with a short note, in the user's language, saying
> that the wirehand tool is not active in this chat and that it has to be enabled (chat
> controls / tool selector, Native function calling). This applies only to wirehand -
> questions that need no device access (concepts, CLI syntax, planning) are answered
> normally.
>
> Changes: call propose_change, show the user the preview, the change ID and, if the answer
> contains one, the link to the approval page, exactly as returned. Then stop and wait.
> The user approves on that page, not in the chat: never ask for a 6-digit code, and if
> the user sends one, say that it belongs on the page. When the user replies (e.g.
> "approved"), call confirm_change with that exact change ID, then verify the result with
> run_read. If confirm_change says the change is not approved, pass on the link and wait
> again; do not retry on your own. The same applies to rollback_change: it only stages the
> undo and returns a change ID.
> Maintenance commands (reset, clear, process restarts) go through propose_change with
> mode='exec', never run_read. If unsure about platform CLI syntax, verify it via web
> search before proposing a change.

Put this on the model preset, not in the global system prompt: in chats that have
nothing to do with wirehand the rule would fire on unrelated questions. Keep
`ENABLE_KB_EXEC` off for the preset - otherwise the model still sees a "run commands"
tool and considers the condition satisfied.

This is a prompt heuristic, not an enforced check: the model cannot ask *why* a tool is
missing, it only sees a reduced schema. Small local models (<= 8B) are exactly the ones
that keep hallucinating here, and Legacy function calling injects tools differently, so
the rule is unreliable there. Verify with prompts 17 and 18 of `tests/toolcall_suite.md`
after every model change.

### Onyx

Admin -> **Actions** -> Add -> OpenAPI schema: fetch `http://<clab-host>:8110/openapi.json`,
auth header `Authorization: Bearer <key>`, attach the action to an Agent. If Onyx runs in
Docker on another host, its `api_server` and `background` containers need
`extra_hosts: ["host.docker.internal:host-gateway"]` to resolve host-mapped services.

## Devices

wirehand knows two sources of devices, merged at runtime; both can be used at the same
time. A manual entry with the same name as a discovered node overrides it, which is also
the way to pin different credentials or a different access level for a single lab node.

Both sources are re-checked every 30 s (`WIREHAND_CLAB_RESCAN`) using file modification
times, so deploying/destroying a lab or editing `inventory.yaml` shows up without a
restart. To force an immediate reload, ask the model to call `list_devices` with
`refresh=true`. Only `.env` changes require a container recreate (`docker compose up -d`),
because environment variables are fixed when a container starts - that is a Docker
property, not a tool limitation.

### Inventory

Manual entries go in `config/inventory.yaml` under `devices:` - for anything that is not
a lab node (the containerlab host itself, physical routers, servers). Every key a device
accepts is listed under "Configuration".

The file `config/inventory.yaml` is **never written by the tool** - it is your file, and
it is mounted read-only into the container.

### containerlab

Point `WIREHAND_CLAB_DIR` at the folder that holds your containerlab topologies (e.g.
`/home/<user>/containerlabs`). For every *deployed* lab, containerlab generates a
`clab-<lab>/ansible-inventory.yml` with node kind, management IP and default credentials -
wirehand scans these recursively. Nodes appear under the name `<lab>-<node>` (e.g.
`xrd-test-xrd1`) and disappear automatically when the lab is destroyed, because destroying
a lab removes the generated folder. Defaults for discovered nodes (access, confirm mode,
credentials) are set under `containerlab:` in `config/inventory.yaml`.

### containerlab kind mapping

Shipped in the `containerlab.kinds` of `config/platforms/*.yaml`:

| clab kind | Netmiko driver | default creds |
|---|---|---|
| cisco_xrd, cisco_xrv9k | cisco_xr | clab / clab@123 |
| cisco_iol | cisco_ios | admin / admin |
| cisco_csr1000v, c8000v, cat9kv | cisco_xe | - |
| cisco_n9kv | cisco_nxos | - |
| huawei_vrp | huawei_vrpv8 | admin / admin |
| fortinet_fortigate | fortinet | admin / admin |
| arista_ceos / veos | arista_eos | admin / admin |
| juniper_vjunos*, vmx, vsrx | juniper_junos | - |
| linux, sonic-vs, generic_vm | linux | clab / clab@123 |

Precedence: `containerlab.credentials` in inventory.yaml > generated
`ansible_user`/`ansible_password` > the defaults above; `containerlab.kinds` in
inventory.yaml can map a kind to a different driver. Unmapped kinds are
skipped with a log line (`docker logs wirehand`).

### Reachability check

`list_devices(check=true)` opens a TCP connection to each device's SSH port (2 s timeout,
`WIREHAND_CHECK_TIMEOUT`, all devices in parallel). It verifies the network path and a
listening sshd - **not** credentials: a device can show `up` and still fail the login.

containerlab puts every lab on the same default management subnet (`172.20.20.0/24`)
unless told otherwise, so two labs can legitimately contain the same management IP - and
stale `clab-*` folders from labs destroyed without `--cleanup` keep such entries alive in
discovery. A TCP probe cannot tell which lab answered. wirehand therefore marks every
device whose management IP is shared with another device and answered as `up?`, and
appends a warning naming the colliding entries. A shared IP that does not answer is
shown as `DOWN` without a warning: then every device behind it is down, whichever lab
it belongs to.

To get unambiguous results, give each lab its own subnet in its `.clab.yml`:

```yaml
mgmt:
  network: clab-<labname>
  ipv4-subnet: 172.20.30.0/24      # one distinct /24 per lab
```

and destroy unused labs with `--cleanup` so their generated folders disappear.

## Changes

Every change goes the same way: `propose_change` (or `rollback_change`) stages it and
returns a change ID, `confirm_change` applies it. How it is applied depends on the
platform; who may approve it depends on the confirm mode.

### Platform behavior

Set per device type by `change.*` in `config/platforms/`:

| device_type | Change path | Rollback |
|---|---|---|
| cisco_xr, huawei_vrpv8, juniper_junos | config-set + commit | native (`rollback configuration last 1`; Junos: `rollback 1` + commit), staged + confirmed; VRP needs `mmi-mode` (see below) |
| cisco_ios/xe/nxos, arista_eos, huawei (VRP5) | config-set + save | snapshot of last applied change -> corrective change |
| fortinet | config-set (persists immediately) | snapshot of last applied change |
| linux | commands run sequentially as the login user | none, and no snapshots - include backups in the change (`sudo cp x x.bak`) |

`mode='exec'` runs in user/exec view on all platforms, commits nothing, and states that
in its response.

#### Devices that ask before they act

Huawei VRP answers a maintenance command with a question:

```
> rollback configuration last 1
Warning: This operation will revert configuration changes... Continue? [Y/N]:
```

Netmiko's `send_command` returns as soon as the output looks like a prompt, and the `]`
in `[Y/N]` is enough - so the command has **not** run, the session sits at the question,
and the next command becomes its answer. Until 0.5.1 wirehand reported "ROLLED BACK" for
exactly this, while the device had rolled back nothing.

The opposite happens with a question that does not look like a prompt, such as
`[confirm]` on IOS: `send_command` waits for the real prompt until it times out. So
wirehand looks at the output while it is being read: when the device is quiet for a second
and the last, unfinished line is a known question, the question is answered.

Two things prevent the first case. Sessions to VRP devices open with **`mmi-mode enable`**
(`session.prep` in `config/platforms/`) - Huawei's own switch for "a machine is typing", which stops
the questions at the source. And any question that still appears is **answered**
(`prompts` in `config/platforms/common.yaml`): `proceed` when a human has approved the operation via
`confirm_change`, `abort` on the read path, where an unexpected question is backed out of
rather than agreed to. If a question is still standing afterwards, `confirm_change`
returns HTTP 502 `NOT COMPLETED`, drops the session and logs `confirm_incomplete` -
it never claims work that did not happen.

IOS-XR needs neither: `rollback configuration last 1` runs there without asking. To teach
wirehand a new question, add the pattern and its two answers to `prompts` - in
`common.yaml`, or in one platform's file if only that platform asks it - and restart.

#### Rejected config lines

In mmi-mode, VRP does not fall back to the parent view: a line that does not belong to
the current view is rejected, and the session stays where it was.

```
[*vrp3-Ethernet3/0/0]interface Ethernet3/0/1
Error[1]: Unrecognized command found at '^' position.
[*vrp3-Ethernet3/0/0]ip address 1.1.1.2 255.255.255.0     <- lands on Ethernet3/0/0
```

IOS-XR and Junos stay in the right place, but would commit the remaining lines without the
rejected one. On platforms with `change.config_errors` (both Huawei files, `cisco_xr`,
`cisco_xe`, `juniper_junos`, `fortinet`), wirehand therefore sends
the lines **one at a time** and stops at the first output line that matches
`config_errors.patterns`. It never commits or saves such a change:

| Platform | What happens | `confirm_change` answers |
|---|---|---|
| huawei_vrpv8 | `clear configuration candidate`, then the prompt must show `[~...]` (nothing uncommitted) | 422 `NOT APPLIED` - device unchanged |
| cisco_xr | `clear` (after closing an open route-policy or set), then `show configuration` must be empty | 422 `NOT APPLIED` - device unchanged |
| juniper_junos | `rollback 0`, then `show \| compare` must be empty | 422 `NOT APPLIED` - device unchanged |
| these three, discard not verifiable | session dropped | 422 `NOT APPLIED ... could not verify` - check with `run_read` |
| fortinet, no entry completed yet | `abort` for every open block, then the prompt must be back at the top level | 422 `NOT APPLIED` - device unchanged |
| fortinet, after a `next`, `end` or `delete` | the unfinished entry is discarded with `abort` | 422 `PARTIALLY APPLIED` - what was completed before is active **and saved**, a corrective change is needed |
| huawei (VRP5), cisco_xe (no candidate) | not saved | 422 `PARTIALLY APPLIED` - the lines before it are active, a corrective change is needed |

The session is dropped in every case, the change ID is used up, and the audit log gets
`confirm_rejected` with `line`, `rejected`, `error` and `state`. The answer includes
`config_errors.hint`, which tells the model to check the line's syntax and view. A multi-line
`banner` is sent in one go, because the device shows no prompt inside it. A
partial change counts as applied in `list_snapshots`, so its snapshot is the rollback base.

#### Missing quit lines

The same mmi-mode behaviour also catches changes that are written the way they look in
`display current-configuration`, without `quit`. Small models do this all the time.
Platforms with `change.close_views` (both Huawei files) add the missing `quit` lines in
two places:

**Indented change, at propose time.** `propose_change` inserts the missing `quit`
lines **before** staging, so the preview shows exactly what will be sent:

```
Configuration lines to send:
  + aaa
  +  authentication-scheme default_admin
  +   authentication-mode local hwtacacs
  + quit   (added: leaves 'authentication-scheme default_admin')
  +  authorization-scheme default_admin
  +   authorization-mode local hwtacacs
  + quit   (added: leaves 'authorization-scheme default_admin')
  + quit   (added: leaves 'aaa')
  + interface LoopBack1
(3 'quit' line(s) added - this device rejects a line that does not belong to the current view)
```

- A line opens a view when the next line is indented deeper, and every step back out
  closes one view. This also covers lines that open no view themselves
  (`ip route-static ...` after an interface block).
- A `quit` that is already in the change closes the innermost view and is kept. Lines
  are only ever added, never removed or changed. A trailing `quit` is still dropped.

**Any change, at apply time.** Without indentation, wirehand cannot know where a view
ends: `isis 1` opens a view, `isis ipv6 enable 1` is an interface command, and VRP has
thousands of commands. So `confirm_change` asks the device. When a line is rejected with
one of `close_views.retry_on` (`Unrecognized command`) while the prompt
(`close_views.view_prompt`) shows a sub-view, wirehand sends `quit` and the same line
again, view by view up to system-view. That is what VRP itself does outside mmi-mode.
The answer lists every `quit` sent:

```
APPLIED on vrp3 (change ID F9E4C4). native rollback available via rollback_change.

2 'quit' line(s) sent where the device rejected a line inside a sub-view (mmi-mode does not fall back to the parent view):
  line 5 'interface Ethernet3/0/1': rejected in 'vrp3-LoopBack1', accepted after 1 'quit'
  line 10 'isis 1': rejected in 'vrp3-Ethernet3/0/1', accepted after 1 'quit'
```

- Only `retry_on` errors cause a `quit`. `Incomplete command`, `Wrong parameter` and
  the like stop the change in the view where they happened.
- wirehand never sends `quit` in system-view (that would leave config mode). A line
  that is also unknown there is rejected as described in "Rejected config lines", with
  `(also after leaving '<view>' with 'quit')` in the error.
- The preview of a multi-line change says that this can happen. Rollback is not
  affected: it uses the snapshot and the commit, not the lines sent.

### Approving changes

Wirehand refuses to let the model approve its own proposal, because that is the one thing
it will eventually try. A real transcript (qwen3.6:35b-a3b):

```
propose_change(...) -> STAGED, NOT APPLIED. Confirmation code: 65C02D
                       Ask the user to approve. Then call confirm_change(code='65C02D').
Thought: Executing confirm_change...
confirm_change(code='65C02D')
```

(That transcript is from before 0.6.2. The 6-character code is now labelled
"Change ID", and in `off` mode the next-step text no longer says "Ask the user to
approve" - it says what actually happens.)

Nothing in a system prompt fixes this. The model is *told* to wait, and the change ID it needs
is in its own context - instructions it can ignore, plus a secret it already has.

A one-time code in the chat does not fix it either, which is how it worked until 0.7.1. The
code says nothing about the change it was read out for, and the model decides which change
ID it sends along, so a code for change A could apply change B (issue #65). So the approval
is given **outside the chat**: wirehand serves a page, `http://<wirehand-host>:8110/approval`,
that shows the staged changes straight from the server. You log in, compare device and
lines, and enter a **time-based one-time code (TOTP)** next to the change. That code counts
for this one change, and the model never sees it.

| `WIREHAND_CONFIRM_MODE` | `confirm_change` needs | Use for |
|---|---|---|
| `totp` (default) | the change ID (`code`) **and** your approval of this change on the page | anything you care about |
| `off` | the change ID (`code`) only - the model may apply its own proposal | disposable labs, unattended runs |

`confirm: totp` / `confirm: off` per device in [`config/inventory.yaml`](#configinventoryyaml)
overrides the global mode, so lab nodes can stay frictionless while real devices need a
human. Containerlab nodes are discovered rather than listed, so theirs is set once for
the whole fleet as `containerlab.default_confirm` - or per kind as
`containerlab.kinds.<kind>.confirm`, which wins over it. Resolution order for any device:

```
device `confirm:`  >  kinds.<kind>.confirm  >  containerlab.default_confirm  >  WIREHAND_CONFIRM_MODE
```

The model does not have to guess which rule applies: `list_devices` shows the effective
mode per device in its CONFIRM column (`totp`, `off`, or `-` for read-only devices). It is
the result of this resolution, not the raw `confirm:` key, so the model can tell you
*before* proposing a change whether you will have to approve it. A `totp` device
stays `totp` in that column even when no usable secret is configured, because
`confirm_change` will refuse it.

Write `off` unquoted if you like: YAML turns it into a boolean and Wirehand accepts that
spelling. Anything other than `totp`/`off` fails the inventory load at startup. Until
0.5.2 that boolean was read as "unset" on the containerlab path, so a per-kind
`confirm: off` was silently ignored and the node kept asking for a code.

#### Setting it up

```bash
docker exec wirehand python -m app.approval --new     # prints secret + otpauth:// URI
docker exec -it wirehand python -m app.login --new    # asks for user name and password, prints two lines
$EDITOR .env                                          # those three lines, and WIREHAND_APPROVAL_URL
docker compose up -d
```

Add the secret to an authenticator app (Aegis, FreeOTP, Google Authenticator, ...) by
typing it or by scanning the URI - `qrencode -t ANSIUTF8 '<uri>'` turns it into a QR code
in the terminal. The secret lives only in `.env` and the app; **no API endpoint ever
returns it**, precisely so a front-end (and with it the model) cannot fetch it.

The login is one local user; `.env` holds only a hash of the password. It opens the page
and nothing else: every approval still needs its own code. The API key does not open the
page. `WIREHAND_APPROVAL_URL` is the address your *browser* reaches wirehand under; the tool
answers build their link from it.

**Bookmark the page, and trust only what it shows.** Everything in the chat passes through
the model: a preview, a tool output or a link shown there proves nothing, and a manipulated
model could show a link to a different site.

**Plain HTTP is for lab use only.** wirehand has no TLS yet (issue #11), so password, session
cookie and codes can be read on the network path between your browser and wirehand. That
is not enough for production devices.

#### What a change looks like in the chat

```
you:   add a loopback on vrp1
model: <calls propose_change, shows the preview, change ID 65C02D and the link, then stops>
you:   <open the bookmarked page, compare device and lines, enter 734891, "Approve change 65C02D">
you:   approved
model: <calls confirm_change(code='65C02D')>  -> APPLIED, then checks it with run_read
```

The reply only wakes the model up; it approves nothing. If you reply without having
approved on the page, `confirm_change` answers HTTP 403 with the link, logs
`confirm_denied`, and the change stays staged. The page never applies anything itself. In
an alert workflow, post the link from the tool answer and continue on any reply.

What the page guarantees:

- It shows the exact lines that are sent, and the device's platform and address. Lines, device
  and mode cannot change after staging. If the device gets another address or platform before
  `confirm_change`, the change is refused (409).
- The reason comes from the model and is marked as such. Control characters and other
  invisible characters are shown as `U+XXXX`.
- Notes below the lines name what wirehand may add while sending, e.g. a `quit` on Huawei.

The approval belongs to the change and ends with it: when it is applied, when it expires
(10 minutes after staging), or when wirehand restarts. If `confirm_change` could not send
anything (device busy, failed snapshot), the approval stays valid, because it was given for
exactly these lines and none of them reached the device.

A wrong code is refused, logged as `approval_denied`, and leaves the change open. Five failures
within two minutes lock approvals for a while (`WIREHAND_APPROVAL_MAX_FAILURES`,
`WIREHAND_APPROVAL_LOCKOUT`) - six digits are guessable if you may keep trying. Each code is
consumed on use, so the next change needs the next code. Five failed logins from one address
within five minutes lock the login for that address; 50 from all addresses lock it for everyone.

A code is still accepted for `WIREHAND_APPROVAL_MAX_AGE` seconds (default 120) after your app
stopped showing it. Codes from the *next* step are accepted too (`WIREHAND_APPROVAL_SKEW_STEPS`,
default 1), for a phone clock that runs slightly ahead.

If the mode is `totp` and the secret or the login is missing or unusable, `confirm_change` fails
**closed** (HTTP 503) with setup instructions. Changes stop; nothing gets applied by accident.

## Timeouts and unknown outcomes

Every tool call has an **overall deadline**. When it runs out, wirehand stops waiting,
closes that device's SSH connection, and answers HTTP 504 with a text that says honestly
what is known. It does **not** roll back automatically: after a timeout wirehand cannot
tell what the device did, and undoing a change that never landed would be a change of
its own.

| Setting (env) | Default | Limits | When it expires |
|---|---|---|---|
| `WIREHAND_DEADLINE_READ` | 60 s | a whole `run_read` (all devices), `get_facts` or `create_snapshot` call | 504 `TIMED OUT ... Nothing was changed`; audit `read_timeout` |
| `WIREHAND_DEADLINE_CONFIRM` | 60 s | `confirm_change` (snapshot, sending, commit/save, answering device questions) | before anything was sent: 504 `TIMED OUT ... NOT APPLIED`, the change stays staged; audit `confirm_not_sent`. After that: 504 `OUTCOME UNKNOWN ... Do NOT retry`, the change ID is used up; audit `confirm_timeout` |
| `WIREHAND_LOCK_WAIT` | 20 s | waiting for another call on the same device to finish | 409 `DEVICE BUSY ... Nothing was sent`, retry later; audit `device_busy`. For `confirm_change` the change stays staged under the same code |
| `WIREHAND_CMD_TIMEOUT` | 45 s | one read command (Netmiko `read_timeout`) | the read is retried once on a fresh connection; if that fails too, the error appears in that command's output (a snapshot fails instead: nothing is saved, and `confirm_change` applies nothing) |
| `WIREHAND_CHANGE_CMD_TIMEOUT` | 45 s | one change step: each exec/rollback command, the config lines, `commit` | 502 `NOT CONFIRMED - OUTCOME UNKNOWN`, never retried; audit `confirm_unknown` |
| inventory `timeout` | 30 s | nothing over SSH (see "Every key a device accepts") | - |
| `WIREHAND_CHECK_TIMEOUT` | 2 s | one TCP probe of `list_devices(check=true)`, `propose_change` and `rollback_change` | the device is shown as `DOWN`; nothing is staged, 502, audit `device_unreachable` |
| SSH connect | 15 s TCP, 30 s banner | opening a session (fixed) | 502 `connection timeout` (read path: noted for that device; `confirm_change`: `NOT APPLIED`, still staged) |

The per-step limits are also capped at **the time left in the deadline**, and no step
starts with less than 1 s left. Netmiko's `commit()` defaults to 120 s, so wirehand passes
its own `read_timeout` (IOS-XR, VRPv8, Junos). `save_config()` (IOS, NX-OS, EOS, VRP5)
takes no timeout in any Netmiko driver, so only the deadline limits it. Keep every
per-step limit **below** its deadline. Otherwise the step never ends on its own timeout
(with a clean error), and the deadline always cuts it off with a 504. wirehand logs a
warning at startup when that is the case.

All five timeout settings above the inventory row can be set in `.env` (see
`.env.example`); `docker-compose.yml` falls back to the defaults shown. After a change,
run `docker compose up -d` - a plain `restart` does not reread `.env`.

**How a hung call ends.** The device work runs in a worker thread. At the deadline the
endpoint stops waiting and force-closes the connection that call is using, without
waiting for the device's lock, which the hung call still holds. The hung call's next read
fails, it releases the lock, and the next call to that device reconnects. One case is
not covered: a call that hangs while it is still *opening* the connection keeps the lock
until the SSH connect limits above run out. Calls in that time get 409 `DEVICE BUSY`.

**What the model is told after a confirm_change problem:**

| Answer | Meaning | What the model should do |
|---|---|---|
| 504 `OUTCOME UNKNOWN` | the deadline ran out while the change was being applied | do not retry; check the state with `run_read`, report to the user |
| 502 `NOT CONFIRMED - OUTCOME UNKNOWN` | a change step failed after it was sent (e.g. the connection dropped) | the same |
| 403 `NOT APPLIED - the user has not approved ...` | no approval on the page yet; the change stays staged | pass on the link, wait for the user's reply, do not retry on its own |
| 502 `NOT COMPLETED` | the device is still asking a question; the operation did not run | report it; it needs a `prompts` fix on the host |
| 504 / 502 `NOT APPLIED ... still staged` | connecting or the configuration snapshot failed; nothing was sent | tell the user, then call `confirm_change` again; an approval stays valid |
| 409 `DEVICE BUSY` | another call still holds the device; nothing was sent | wait, then call `confirm_change` again; an approval stays valid |

A change command is **never sent twice**. Reads reconnect and retry once after an error,
because a pooled session may have been closed silently by the device. Change commands
(`confirm_change` in exec and rollback mode) are not retried, because the first attempt
may already have run.

**The front-end must wait longer than the deadline** (see "Connecting the front-ends").
If its tool timeout is 60 s or less, it gives up before wirehand answers, and the
requester never sees the 504.

## Audit log & snapshots

Everything lives in the named volume `wirehand_data` (`/app/data` inside the container):

```
/app/data/audit.jsonl                                # append-only audit trail
/app/data/snapshots/<device>/<YYYYmmdd-HHMMSS>.txt   # configuration BEFORE a change, or on demand
```

`confirm_change` saves a snapshot each time, right **before** it applies a change (or a
staged rollback), so it is the configuration *before* that change. A proposal that is
never confirmed leaves no snapshot. If the snapshot fails, the change is not applied.
`create_snapshot` saves one on demand, also on read-only devices. Linux
devices have no configuration to snapshot and save none (`snapshot: null` in
`config/platforms/linux.yaml`); backups belong in the change itself. What became of the
change is not stored with the file: wirehand reads it from the audit log by change ID.

**From the chat:** ask "what was changed on xrd-test-xrd1 today?" - the model calls
`get_audit_log`. For snapshots:

```
User:  Which config snapshots are there for xrd-test-xrd1?
Model: list_snapshots(device='xrd-test-xrd1')

Snapshots for xrd-test-xrd1 (4, newest first). Each snapshot is the configuration BEFORE the change (on demand: when it was created).

NAME              SIZE    TRIGGER          CHANGE  STATUS              REASON
20261015-201502   14.2k   propose_change   65C02D  applied             OSPF cost on Gi0/0/0/1
20261015-193011   14.1k   create_snapshot  -       on demand           baseline before maintenance
20261014-110847   14.1k   rollback_staged  9F3E21  applied (rollback)  -
20261014-110120   13.9k   -                -       no audit entry      -

Rollback base (last applied change): 20261015-201502
Read one with get_snapshot(device='xrd-test-xrd1', name='20261015-201502').
Retention - kept: max 20, 90 days, unapplied 7 days.

User:  How was OSPF configured before the cost change?
Model: get_snapshot(device='xrd-test-xrd1', name='20261015-201502', filter='router ospf|cost', context=2)
```

| STATUS | Meaning |
|---|---|
| `applied` / `applied (rollback)` | `confirm_change` applied it (a wrong approval code before does not matter) |
| `applied partially (line N rejected, not saved)` | VRP5, IOS-XE: the device rejected line N, the lines before it are active. FortiOS: without `not saved` - completed entries are active and saved (see "Rejected config lines") |
| `outcome unknown` | `confirm_change` ran into a timeout or a broken connection after sending, or a rejected VRP8 change whose discard could not be verified; also while the change is being applied, or if wirehand was stopped during it |
| `on demand` | saved by `create_snapshot`; belongs to no change and is never the rollback base |
| `incomplete` | the device asked a question wirehand could not answer; nothing ran |
| `failed` | `confirm_change` failed before anything reached the device (connection, credentials) |
| `rejected` | the device rejected a line; nothing was committed and nothing is left behind |
| `denied` | (before 0.7.0) only refused approval codes, then the change ID expired |
| `expired` | (before 0.7.0) staged, never confirmed |
| `no audit entry` | no audit entry names this file (e.g. the audit log was cleared) |

**Snapshot content is returned unfiltered.** `get_snapshot` returns the file as the
device printed it, including whatever secrets the running configuration contains
(password hashes, keys, SNMP communities) - the same exposure as
`run_read('show running-config')`. Only devices from the inventory can be queried.

**Cleanup.** Per device, at startup, after every new snapshot and once a day. Set in
`.env`; `0` switches a rule off:

| Setting (env) | Default | Removes |
|---|---|---|
| `WIREHAND_SNAPSHOT_UNAPPLIED_DAYS` | 7 | snapshots older than this whose change was never applied (`expired`, `denied`, `incomplete`, `failed`, `rejected`, `no audit entry`) |
| `WIREHAND_SNAPSHOT_MAX_AGE_DAYS` | 90 | any snapshot older than this |
| `WIREHAND_SNAPSHOT_KEEP` | 20 | the oldest snapshots beyond this number |

The rules run in this order. **Never removed**, whatever the rules say: the snapshot of
the last applied configuration change (the rollback base, even when it is older than
`MAX_AGE_DAYS`), and snapshots whose change has an `outcome unknown`.
Protected snapshots count towards `KEEP`, but the next-oldest one goes instead. Each
removal is audited as `snapshot_pruned` with `snapshot` and `reason` (`unapplied_age`,
`max_age`, `max_count`); empty device folders are removed. The age comes from the file
name (container local time). Startup logs the active rules, and warns when `KEEP` and
`MAX_AGE_DAYS` are both `0`, because snapshots then grow without limit. Reading tools
never remove anything.

Names have a resolution of one second. A second snapshot of the same device within the
same second waits for the next one; nothing is overwritten. On-demand snapshots count
towards `KEEP` and `MAX_AGE_DAYS`, not towards `UNAPPLIED_DAYS`. A snapshot removed because
the change could not be sent in time is logged with `reason=not_sent`.

**From the shell:**

```bash
# follow the audit log live
docker exec wirehand tail -f /app/data/audit.jsonl

# pretty-print the last 20 entries (jq on the host)
docker exec wirehand tail -20 /app/data/audit.jsonl | jq .

# all changes on one device
docker exec wirehand cat /app/data/audit.jsonl \
  | jq 'select(.device=="xrd-test-xrd1" and (.event|startswith("confirm")))'

# list and read snapshots
docker exec wirehand ls -l /app/data/snapshots/xrd-test-xrd1/
docker exec wirehand cat /app/data/snapshots/xrd-test-xrd1/20260823-141502.txt

# what the cleanup removed
docker exec wirehand grep snapshot_pruned /app/data/audit.jsonl

# copy everything out (backup)
docker cp wirehand:/app/data ./wirehand-data-backup
```

Each audit entry holds timestamp, event (`run_read`, `propose_change`, `confirm_change`,
`rollback_staged`, `rollback_snapshot`, `confirm_denied`, `confirm_incomplete`, `confirm_rejected`,
`confirm_unknown`, `confirm_timeout`, `read_timeout`, `confirm_not_sent`, `device_busy`,
`device_unreachable`, `change_approved`, `approval_denied`, `approval_login`, `approval_login_failed`, `snapshot_saved`, `create_snapshot`,
`list_snapshots`, `get_snapshot`, `snapshot_pruned`, ...), device, the commands/lines
involved and, for changes, the change ID and snapshot path - never credentials. The file
is plain JSONL: one JSON object per line, greppable and jq-able.

**Operational endpoints** (curl, not exposed as LLM tools): `GET /health` (no auth;
status, device count, pending changes) and `GET /pending` (Bearer auth; currently staged
changes with age).

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `PermissionError ... inventory.yaml` at startup | container uid != owner of the 600-file | rebuild with `docker compose build --build-arg APP_UID=$(id -u) --build-arg APP_GID=$(id -g)`; once: `docker volume rm wirehand_wirehand_data` |
| `env var 'X' which is not set` | dotenv syntax (spaces, `#` in value) or `.env` edited without recreate | fix syntax; `docker compose up -d` (not `restart`) |
| Browser: "Failed to fetch", log: `OPTIONS ... 400/405` | CORS preflight rejected | check `WIREHAND_CORS_ORIGINS`; tool URL must be reachable from the *browser* |
| Open WebUI shows an old version, or the model does not know `create_snapshot` | cached OpenAPI spec | toggle the tool-server entry off/on or re-add it |
| Model runs `reset`/`clear` into a 403 | maintenance command on the read path | that is by design - `propose_change(mode='exec')` is the way |
| `confirm_change` returns 502 `NOT COMPLETED: the device asked ...` | the platform asks a question wirehand does not know | add the pattern to `prompts` in `config/platforms/` and restart; nothing was applied, the session was dropped |
| `confirm_change` returns 504 `OUTCOME UNKNOWN` | the device did not finish within `WIREHAND_DEADLINE_CONFIRM` | check the device state with `run_read` and decide by hand; nothing is rolled back automatically. If the device is just slow at committing, raise `WIREHAND_DEADLINE_CONFIRM` (and the front-end's tool timeout with it) |
| `confirm_change` returns 502 `NOT CONFIRMED - OUTCOME UNKNOWN` | the connection broke after the change was sent | check the device state with `run_read`; the change ID is used up, propose again if needed |
| `confirm_change` returns 504 / 502 `NOT APPLIED ... still staged` | connecting to the device or saving its configuration snapshot failed; nothing was sent | fix what the answer names, then confirm again; an approval stays valid. If the configuration is just long, raise `WIREHAND_CMD_TIMEOUT` and `WIREHAND_DEADLINE_CONFIRM` (and the front-end's tool timeout with them) |
| `propose_change` returns 502 `does not answer on its SSH port` | the device is down or not reachable from the wirehand host | `list_devices(check=true)`; propose again once it is up |
| HTTP 409 `DEVICE BUSY` | another call (often one that timed out) still holds that device | wait a minute and retry; nothing was sent |
| Junos: HTTP 409 `DEVICE BUSY ... refused configuration mode` | another user has uncommitted changes or holds the configuration exclusively | let them commit or discard (`rollback 0`), then confirm again; nothing was sent |
| The model reports a timeout, wirehand's audit log shows the call succeeded | the front-end's tool timeout is shorter than wirehand's deadline | raise the front-end's tool timeout above 60 s (or above your `WIREHAND_DEADLINE_*`) |
| `confirm_change` returns 503 with a setup hint | `WIREHAND_CONFIRM_MODE=totp`, but `WIREHAND_TOTP_SECRET` or the login of the approval page is missing or unusable | follow the hint (`python -m app.approval --new` / `python -m app.login --new`), put the lines in `.env`, `docker compose up -d` - or set `WIREHAND_CONFIRM_MODE=off` |
| `confirm_change` returns 403 "the user has not approved change ..." | nobody approved this change on the page; a code or "approved" in the chat does not count | open the page, enter the code there, then reply in the chat |
| The tool answers contain no link, only "WIREHAND_APPROVAL_URL is not set" | the setting is missing, or not of the form `http://host:port` | set it in `.env`, `docker compose up -d` |
| Approval page: 403 "this form was not sent from the approval page" | a reverse proxy changes the host name or adds TLS | set `WIREHAND_APPROVAL_URL` to the address in the browser |
| Approval page: "approval code is not valid - wrong, or expired" | phone clock drift, or a typing error | compare `docker exec wirehand python -m app.approval` with your app; enable automatic time on the phone; the change stays open, just enter the next code |
| "too many wrong approval codes - locked" | five refused approvals in two minutes | wait it out, or raise `WIREHAND_APPROVAL_MAX_FAILURES` / lower `WIREHAND_APPROVAL_LOCKOUT` |
| A harmless-looking Linux command gets a 403 | the read path is allow-list only for Linux devices | `python -m app.safety --explain linux '<command>'` shows why; if it really is read-only, add it to `config/safety/local/linux.yaml` (then `python -m app.safety --lint`); if it writes, it belongs in `propose_change` |
| Container exits at startup, log says `safety rule directory not found`, `no rule file for ...` or names an entry in `config/safety/` | the read-path rules are missing or malformed, or a device type has no file - wirehand refuses to run without them | `python -m app.safety --lint config/safety` on the host names file and entry; check that the `./config` bind mount is present |
| Container exits at startup, log names a file in `config/platforms/` | a platform file is missing a key, has an unknown one, or contradicts itself | `python -m app.platforms --lint config/platforms` on the host names file and key |
| An edit in `config/platforms/` has no effect | platform files are read at startup only | `docker compose restart wirehand` |
| An edit in `config/safety/` has no effect | not reloaded yet, or it was refused | wait `WIREHAND_SAFETY_RESCAN` seconds or call `list_devices(refresh=true)`; `docker logs wirehand` shows either `reloaded safety rules` or `NOT reloaded, keeping the previous ones: <reason>` |
| Device missing from `list_devices` | lab not deployed (no `clab-*` dir), unmapped kind, or stale scan | deploy the lab; check `docker logs`; `list_devices(refresh=true)` |
| UBUNTU/local host unreachable | sshd not listening on the address used | with host networking use `host: 127.0.0.1` |
| Change fails with prompt/timeout errors | wrong Netmiko driver for the platform | check `kinds:` mapping (VRP5 vs VRP8 is the classic) |
| `AUTHENTICATION FAILED` (HTTP 401) | stored credentials rejected by the device | fix them server-side: `config/inventory.yaml` (manual device) or `containerlab.credentials` for that kind. Edits to `inventory.yaml` are picked up within `WIREHAND_CLAB_RESCAN` seconds (30 by default); `list_devices(refresh=true)` applies them at once, and only `env:` credentials need `docker compose up -d`. The tool never retries an auth failure by itself, but the device is **not** blocked: once the credentials are corrected the next call uses them and succeeds. |

## Tests

```bash
pip install -r requirements.txt pytest httpx
python -m pytest tests/                  # read path, platform files, approval codes and page, device prompts, containerlab discovery, timeouts, snapshots, installer
PYTHONPATH=. python tests/test_api.py    # full propose/confirm/rollback/approval flow against a fake pool
```

`tests/toolcall_suite.md` is a 22-prompt regression set for judging how reliably a
given LLM drives these tools - run it after every model or prompt change.

## Design rules

*Why it looks the way it does.*

Some of wirehand's choices may look unusual or even old-fashioned. They are deliberate.
This section explains them without assuming background in AI or operations tooling.

### Who is actually using the tools

wirehand is not operated by a person clicking buttons. It is operated by a *language
model* (an LLM - the AI behind a chat interface like Open WebUI). When you ask in the chat
"is OSPF up on router r1?", the model decides on its own which wirehand *tool* to call
(a tool is simply a function the model is allowed to use, such as `run_read`), fills in
the arguments, reads the result, and writes you an answer.

The expected model is often a **small model running locally** - on your own hardware,
so no device data leaves your network. Small models are useful but make mistakes large
cloud models rarely make. Each rule below exists because one of these mistakes was
observed in practice.

### The rules, and the problem each one solves

**1. Few tools, each with a clear job.**
With twenty similar-sounding tools, a small model regularly picks the wrong one. wirehand
has ten, and their names say what they do (`list_devices`, `run_read`,
`propose_change`, `list_snapshots`, ...). Fewer choices mean fewer wrong choices.

**2. Simple arguments - mostly plain text.**
Tools take a few simple values: a device name, a block of commands as text, a yes/no
flag. There are no nested structures (lists inside objects inside lists). Small models
often drop or garble fields in complex structures, and a missing field means a failed
call. Example: `commands` is one string with one command per line, not a list of
command objects.

**3. Answers are plain text, not JSON.**
JSON is a structured data format that programs love and small models struggle with -
they misread nesting or lose track of which value belongs where. Device output is text
anyway (`show ip route` prints text), so wirehand passes it on as text, the same way a
human would see it in a terminal.

**4. Worked examples inside every tool description.**
The model learns how to use a tool only from its description. A sentence like "config
lines to apply" leaves room for guessing; a concrete example such as
`propose_change(device='r1', config='interface Loopback10 ...', reason='add test loopback')`
does not. Models copy patterns very reliably, so the descriptions show the pattern.

**5. An output limit with a visible "truncated" note.**
A model can only keep a limited amount of text in view at once (its *context window*,
a kind of short-term memory). A full router configuration can be larger than that. If
the text simply got cut off silently, the model would reason about half a config
without knowing it - or forget your original question. wirehand therefore caps each
answer (about 80,000 characters, `WIREHAND_MAX_OUTPUT_CHARS`) and, when it cuts, says
so explicitly and suggests using `filter` to fetch only the relevant lines.

**6. The model cannot pretend.**
A known weakness of LLMs is *hallucination*: confidently inventing an answer, including
fake command output that looks real. wirehand cannot fully prevent that, but it makes it
detectable: every real command goes through a tool call and lands in the audit log, and
the recommended system prompt tells the model to base findings on tool output only. If
the chat claims something ran and the audit log has no entry, it did not run.

**7. Safety is enforced by the server, not by trusting the model.**
Instructions to a model are requests, not guarantees. So the rules that really matter
are enforced in wirehand's own code, where the model cannot talk its way around them:
the model never sees passwords, reading refuses anything that could change a device,
and changes need an approval that a human gives outside the chat. See "Key properties".

**8. Exactly one server process.**
Web services are often run as several parallel copies (*workers*) for speed. wirehand
deliberately runs a single one. The changes waiting to be confirmed with their approvals,
and the open SSH connections to devices, are kept in that process's memory. With two
copies, a change could be proposed in one and confirmed in the other, which would not
know the change ID - confirmation would fail at random. For a tool used by a few people through
a chat, one process is fast enough.

### The short version

Every rule trades a little elegance for reliability: keep the model's choices few, its
inputs simple, its outputs readable and bounded - and never rely on the model for
anything that must not go wrong.

## Scaling

The current version is built for small, local setups: one user or a few, working on
some 10 lab devices. It has not been designed or tested beyond that.

What this means in practice:

- **One process.** wirehand runs with a single uvicorn worker (`--workers 1`). Pending
  change IDs and the SSH connection pool live in that process, so it cannot be scaled
  out to several workers or containers.
- **Shared identities.** All front-ends use the same `WIREHAND_API_KEY`, and every
  approval uses the same login and `WIREHAND_TOTP_SECRET`. wirehand cannot tell users apart:
  the audit log names the login that approved a change, but not the person, and not who
  proposed it.
- **Local files.** The audit log and snapshots are plain files under `WIREHAND_DATA`.

Multi-user use has not been designed yet. Before several people work through one
wirehand instance, how their sessions interact has to be checked and designed: for
example two users staging changes on the same device, or one user confirming a change
another user proposed.

## Roadmap

- v0.7: Audit log, pending changes and locks move to Postgres/Redis, the inventory comes from Nautobot, and devices are reached via bastion/jump hosts.

- v0.8: Every action is tied to a person via OIDC and authorized through RBAC scopes from Nautobot, with per-user TOTP and secrets from OpenBao/Vault.

- v0.9: API and SSH workers are split, and reads across many devices run as jobs with server-side aggregation, so the model only sees summaries.

- v1.0: Four-eyes approval, blast-radius limits, SIEM export and HA make wirehand production-ready for a team.

## License

Copyright 2026 Stephan Baenisch

wirehand is licensed under the [Apache License, Version 2.0](LICENSE). You may use,
modify and redistribute it, including commercially, as long as you keep the copyright
and license notices, include the [NOTICE](NOTICE) file, and state which files you
changed. The license also grants a patent license from contributors and comes without
warranty - see [LICENSE](LICENSE) for the exact terms.

The license was added in version 0.5.6. All earlier versions are also available under
Apache-2.0.

Every Python source file carries an SPDX header (`SPDX-License-Identifier: Apache-2.0`),
the Docker image has the label `org.opencontainers.image.licenses="Apache-2.0"` and
ships `LICENSE` and `NOTICE` in `/app`, and `/openapi.json` reports the license under
`info.license`.

Unless stated otherwise, any contribution submitted for inclusion in wirehand is
licensed under the same terms, without additional conditions (Apache-2.0, section 5).
