# Testing wirehand with curl (no LLM involved)

Every tool is a simple HTTPS endpoint. These calls are exactly what the model sends, so
they are the fastest way to tell "the tool is broken" from "the model used it wrong".

## Setup

```bash
cd ~/docker/wirehand
export WH=https://localhost:8110                      # from another host: https://<clab-host>:8110
docker exec wirehand python -m app.tls > wirehand.crt   # the self-signed certificate
export CURL_CA_BUNDLE=$PWD/wirehand.crt               # curl trusts it (not needed with a public certificate)
export KEY=$(grep WIREHAND_API_KEY .env | cut -d= -f2)
export AUTH="Authorization: Bearer $KEY"
```

`-s` silences the progress meter, `-i` shows response headers (useful for status codes),
`--get --data-urlencode` handles spaces and regex characters in query parameters so you
do not have to escape them by hand.

## 0. health - is the service alive? (no auth)

```bash
curl -s $WH/health
# {"status":"ok","devices":7,"pending_changes":0}
```

## 1. list_devices - which devices exist?

```bash
curl -s -H "$AUTH" $WH/list_devices
# NAME  PLATFORM  ACC  CONFIRM (totp | off | - for ro)  MGMT-IP  DESCRIPTION

# force a re-read of inventory.yaml + containerlab rescan
curl -s -H "$AUTH" "$WH/list_devices?refresh=true"

# with reachability probe (STATE column: up / DOWN / up?)
curl -s -H "$AUTH" "$WH/list_devices?check=true"
```

## 2. get_facts - one-call overview of a device

```bash
curl -s -H "$AUTH" --get --data-urlencode "device=xrd-test-xrd1" $WH/get_facts
```

## 3. run_read - read-only commands

```bash
# single command
curl -s -H "$AUTH" --get \
  --data-urlencode "device=xrd-test-xrd1" \
  --data-urlencode "commands=show lldp neighbors" \
  $WH/run_read

# several commands (newline or ';' separated)
curl -s -H "$AUTH" --get \
  --data-urlencode "device=ubuntu2" \
  --data-urlencode "commands=df -h; free -m; uptime" \
  $WH/run_read

# several devices at once
curl -s -H "$AUTH" --get \
  --data-urlencode "device=xrd-test-xrd1,xrd-test-xrd2" \
  --data-urlencode "commands=show version" \
  $WH/run_read

# long output + server-side regex filter with context lines
curl -s -H "$AUTH" --get \
  --data-urlencode "device=xrd-test-xrd1" \
  --data-urlencode "commands=show running-config" \
  --data-urlencode "filter=interface|description" \
  --data-urlencode "context=2" \
  $WH/run_read

# expected refusal (write command on the read path) -> HTTP 403
curl -s -i -H "$AUTH" --get \
  --data-urlencode "device=ubuntu2" \
  --data-urlencode "commands=systemctl restart nginx" \
  $WH/run_read | head -1

# Linux devices are allow-list only: these are all HTTP 403, even though no
# blocklist entry names them
for c in "touch /tmp/x" "cp /etc/passwd /tmp/x" "find /tmp -name x -delete" \
         "awk 'BEGIN{system(\"id\")}'" "wget http://example.com" "ethtool -s eth0 speed 100"; do
  printf '%-40s -> ' "$c"
  curl -s -o /dev/null -w '%{http_code}\n' -H "$AUTH" --get \
    --data-urlencode "device=ubuntu2" --data-urlencode "commands=$c" $WH/run_read
done

# network CLIs keep working (vendor read verbs are not enumerable) ...
curl -s -H "$AUTH" --get --data-urlencode "device=xrd-test-xrd1" \
  --data-urlencode "commands=ping 8.8.8.8 count 5" $WH/run_read

# ... but cannot escape the read-only exec view -> 403
curl -s -i -H "$AUTH" --get --data-urlencode "device=xrd-test-xrd1" \
  --data-urlencode "commands=show running-config | file /tmp/x" $WH/run_read | head -1
```

## 4. propose_change - stage a change (applies nothing)

POST with a JSON body. `\n` inside the JSON string separates the configuration lines.

```bash
# Cisco IOS-XR: config lines only, no 'configure'/'commit'
curl -s -H "$AUTH" -H "Content-Type: application/json" -X POST $WH/propose_change -d '{
  "device": "xrd-test-xrd1",
  "config": "interface Loopback10\n description wirehand test\n ipv4 address 10.99.0.10/32",
  "reason": "curl smoke test"
}'

# FortiGate: complete section blocks including config/end
curl -s -H "$AUTH" -H "Content-Type: application/json" -X POST $WH/propose_change -d '{
  "device": "fg-rr11-1",
  "config": "config system global\nset lldp-reception enable\nset lldp-transmission enable\nend",
  "reason": "enable LLDP"
}'

# Huawei maintenance command (user/exec view) -> mode=exec
curl -s -H "$AUTH" -H "Content-Type: application/json" -X POST $WH/propose_change -d '{
  "device": "hui-r11",
  "config": "reset ospf process 1",
  "mode": "exec",
  "reason": "restart OSPF"
}'

# Linux
curl -s -H "$AUTH" -H "Content-Type: application/json" -X POST $WH/propose_change -d '{
  "device": "ubuntu2",
  "config": "sudo cp /etc/motd /etc/motd.bak\necho test | sudo tee -a /etc/motd",
  "reason": "motd test"
}'
```

The response starts with the 6-character change ID, e.g.
`STAGED, NOT APPLIED. Change ID: 7F80AE`.

## 5. confirm_change - apply the staged change

Unless the device is set to `confirm: off` (or `WIREHAND_CONFIRM_MODE=off`), the change must
first be approved in the browser: open `https://<clab-host>:8110/approval`, log in, compare
device and lines, and enter the current 6-digit code next to the change. Without that the
call is refused and the change stays staged.

```bash
# not approved on the page yet -> 403 with the link, change still staged
curl -s -i -H "$AUTH" -X POST "$WH/confirm_change?code=7F80AE"

# the same call after the approval -> APPLIED
curl -s -H "$AUTH" -X POST "$WH/confirm_change?code=7F80AE"

# a code in the API call has no effect -> still 403
curl -s -i -H "$AUTH" -X POST "$WH/confirm_change?code=7F80AE&approval=734891" | head -1

# the API key does not open the page -> 401, only the login form
curl -s -i -H "$AUTH" $WH/approval | head -1

# what the current code is (on the wirehand host, for testing - normally you read
# this from your phone)
docker exec wirehand python -m app.approval
```

Propose and confirm in one go (grabs the change ID automatically - convenient for smoke
tests on a `confirm: off` device, never do this in production):

```bash
CODE=$(curl -s -H "$AUTH" -H "Content-Type: application/json" -X POST $WH/propose_change \
  -d '{"device":"xrd-test-xrd1","config":"interface Loopback10\n description test","reason":"smoke"}' \
  | sed -n 's/.*Change ID: \([A-F0-9]\{6\}\).*/\1/p')
echo "code=$CODE"
curl -s -H "$AUTH" -X POST "$WH/confirm_change?code=$CODE"
```

Error cases worth testing once:

```bash
# unknown/expired change ID -> 404
curl -s -i -H "$AUTH" -X POST "$WH/confirm_change?code=ZZZZZZ" | head -1

# read-only device -> 403
curl -s -i -H "$AUTH" -H "Content-Type: application/json" -X POST $WH/propose_change \
  -d '{"device":"<a ro device>","config":"interface Loopback11"}' | head -1
```

## 6. rollback_change - stage an undo of the last change

Like propose_change, this applies nothing: on IOS-XR / VRPv8 / Junos it stages the native
rollback and returns a change ID, which confirm_change then applies - after the approval
on the page, like any other change.

```bash
curl -s -H "$AUTH" -X POST "$WH/rollback_change?device=xrd-test-xrd1"
# STAGED, NOT APPLIED. Change ID: 3C19B4 ...

curl -s -H "$AUTH" -X POST "$WH/confirm_change?code=3C19B4"
# ROLLED BACK on xrd-test-xrd1 (change ID 3C19B4). ...
```

Platforms without a native rollback (IOS/NX-OS/EOS/VRP5/FortiGate) touch nothing and
return the snapshot from before the last **applied** change for a manual corrective change -
no code involved. Linux has no snapshots; undo a change there with a corrective change.

## 7. create_snapshot / list_snapshots / get_snapshot - saved configurations

`confirm_change` saves the configuration before every change; `create_snapshot` saves it on
demand and changes nothing on the device.

```bash
curl -s -H "$AUTH" --get -X POST \
  --data-urlencode "device=xrd-test-xrd1" \
  --data-urlencode "reason=baseline before maintenance" \
  $WH/create_snapshot
# Snapshot 20261015-193011 of xrd-test-xrd1 saved (14.1k). Nothing was changed on the device.

# Linux has no configuration to snapshot -> 400
curl -s -i -H "$AUTH" -X POST "$WH/create_snapshot?device=ubuntu2" | head -1

curl -s -H "$AUTH" "$WH/list_snapshots?device=xrd-test-xrd1"
# NAME              SIZE    TRIGGER          CHANGE  STATUS   REASON
# 20261015-201502   14.2k   propose_change   65C02D  applied  OSPF cost on Gi0/0/0/1
# ...
# Rollback base (last applied change): 20261015-201502

curl -s -H "$AUTH" --get \
  --data-urlencode "device=xrd-test-xrd1" \
  --data-urlencode "name=20261015-201502" \
  --data-urlencode "filter=router ospf|cost" \
  --data-urlencode "context=2" \
  $WH/get_snapshot
```

`name=latest` returns the newest snapshot. Invalid names answer 400, missing ones 404.

## 8. get_audit_log - what happened

```bash
curl -s -H "$AUTH" $WH/get_audit_log

curl -s -H "$AUTH" --get \
  --data-urlencode "device=xrd-test-xrd1" \
  --data-urlencode "n=50" \
  $WH/get_audit_log
```

## 9. pending - currently staged changes (operational, not an LLM tool)

```bash
curl -s -H "$AUTH" $WH/pending | jq .
```

## Auth and spec

```bash
# missing/wrong key -> 401
curl -s -i $WH/list_devices | head -1

# the OpenAPI spec the front-ends consume; also shows the running version
curl -s $WH/openapi.json | jq '.info.version, [.paths | keys[]]'
```

## A 30-second smoke test after every update

```bash
curl -s $WH/health &&
curl -s $WH/openapi.json | grep -o '"version": *"[^"]*"' &&
curl -s -H "$AUTH" "$WH/list_devices?check=true" &&
curl -s -H "$AUTH" --get --data-urlencode "device=<a reachable device>" $WH/get_facts | head -5
```

If these four succeed, wirehand itself is healthy - anything that still fails in the chat
is a front-end, model, or prompt problem.

