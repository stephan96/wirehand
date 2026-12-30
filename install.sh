#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Stephan Baenisch
# SPDX-License-Identifier: Apache-2.0
#
# wirehand installer - asks before every change it makes to the system.
#
#   curl -fsSL https://raw.githubusercontent.com/stephan96/wirehand/main/install.sh | bash
#   ./install.sh [step]          # from an existing clone; see --help
#
# Everything is a function and main runs on the last line, so a download that
# breaks off half way executes nothing. Prompts read /dev/tty, because with
# 'curl | bash' stdin is the script itself.

set -euo pipefail

REPO_URL="https://github.com/stephan96/wirehand.git"
CLAB_SETUP_URL="https://raw.githubusercontent.com/srl-labs/containerlab/main/utils/quick-setup.sh"
BASE_URL="https://localhost:8110"       # port and container name are fixed in docker-compose.yml
PORT=8110
CONTAINER=wirehand
# Characters Docker Compose would interpret in .env instead of passing them on
ENV_BAD_CHARS=$'[$#"\'\\\\`]'

WH_DIR=""                              # the wirehand folder, set by locate_dir / step_fetch
DOCKER=(docker)                        # becomes (sudo docker) if the user may not reach the daemon
STAMP=$(date +%Y%m%d-%H%M%S)           # one backup per file and run

# ---------------------------------------------------------------- output ----

if [[ -t 1 ]]; then
    BOLD=$'\033[1m'; RED=$'\033[31m'; GREEN=$'\033[32m'; YELLOW=$'\033[33m'; RESET=$'\033[0m'
else
    BOLD=""; RED=""; GREEN=""; YELLOW=""; RESET=""
fi
title() { printf '\n%s== %s%s\n' "$BOLD" "$*" "$RESET"; }
info()  { printf '   %s\n' "$*"; }
ok()    { printf ' %s+%s %s\n' "$GREEN" "$RESET" "$*"; }
warn()  { printf ' %s!%s %s\n' "$YELLOW" "$RESET" "$*" >&2; }
warning() { printf ' %sWARNING: %s%s\n' "$BOLD$RED" "$*" "$RESET" >&2; }
die()   { printf '\n%sERROR:%s %s\n' "$RED" "$RESET" "$*" >&2; exit 1; }

# --------------------------------------------------------------- prompts ----

open_tty() {
    { exec 3</dev/tty; } 2>/dev/null || die "this installer asks questions and needs a terminal"
}

# ask VAR "question" [default]
ask() {
    local __answer
    printf ' %s?%s %s%s: ' "$BOLD" "$RESET" "$2" "${3:+ [$3]}"
    IFS= read -r __answer <&3 || die "no input"
    __answer="${__answer#"${__answer%%[![:space:]]*}"}"
    __answer="${__answer%"${__answer##*[![:space:]]}"}"
    printf -v "$1" '%s' "${__answer:-${3:-}}"
}

# ask_secret VAR "question" - not echoed, not trimmed
ask_secret() {
    local __answer
    printf ' %s?%s %s (hidden): ' "$BOLD" "$RESET" "$2"
    IFS= read -rs __answer <&3 || die "no input"
    printf '\n'
    printf -v "$1" '%s' "$__answer"
}

# confirm "question" y|n   (the second argument is the default)
confirm() {
    local reply hint="y/N"
    [[ $2 == y ]] && hint="Y/n"
    while true; do
        ask reply "$1 ($hint)"
        case "${reply:-$2}" in
            [Yy]|[Yy]es) return 0 ;;
            [Nn]|[Nn]o)  return 1 ;;
        esac
    done
}

# ------------------------------------------------------------ .env access ----

# A value Compose passes on unchanged: none of the special characters, no outer blanks.
env_safe() {
    [[ ! $1 =~ $ENV_BAD_CHARS && $1 != [[:space:]]* && $1 != *[[:space:]] ]]
}

env_has() { grep -q "^$1=" "$WH_DIR/.env"; }

env_get() {
    local value
    value=$(sed -n "s/^$1=//p" "$WH_DIR/.env" | tail -n 1)
    value="${value%$'\r'}"
    if [[ $value =~ ^\"([^\"]*)\" || $value =~ ^\'([^\']*)\' ]]; then
        value="${BASH_REMATCH[1]}"
    else
        value="${value%%[[:space:]]#*}"
        value="${value%"${value##*[![:space:]]}"}"
    fi
    printf '%s' "$value"
}

# Rewrites go through a temp file in the same folder (mktemp: mode 600) and mv, so an
# interrupted run never leaves half a file. The value travels in the environment of
# awk, not on its command line, where 'ps' would show it.
env_set() {
    local tmp
    tmp=$(mktemp "$WH_DIR/.env.tmp.XXXXXX")
    WH_VALUE="$2" awk -v key="$1" '
        index($0, key "=") == 1 { if (!done) print key "=" ENVIRON["WH_VALUE"]; done = 1; next }
        { print }
        END { if (!done) print key "=" ENVIRON["WH_VALUE"] }' "$WH_DIR/.env" > "$tmp"
    mv "$tmp" "$WH_DIR/.env"
}

env_unset() {
    local tmp
    tmp=$(mktemp "$WH_DIR/.env.tmp.XXXXXX")
    awk -v key="$1" 'index($0, key "=") != 1' "$WH_DIR/.env" > "$tmp"
    mv "$tmp" "$WH_DIR/.env"
}

backup() {
    local copy="$1.bak-$STAMP"
    [[ -e $copy ]] && return 0
    cp -p "$1" "$copy"
    chmod 600 "$copy"
    info "backup: $copy"
}

# ---------------------------------------------------------------- system ----

need_sudo() { command -v sudo >/dev/null || die "sudo is needed to $1"; }

install_packages() {
    need_sudo "install $*"
    if   command -v apt-get >/dev/null; then sudo apt-get update && sudo apt-get install -y "$@"
    elif command -v dnf     >/dev/null; then sudo dnf install -y "$@"
    elif command -v yum     >/dev/null; then sudo yum install -y "$@"
    else return 1
    fi
}

# Runs one function of containerlab's quick-setup.sh. Never its 'all': that also edits
# sshd_config and sudoers and installs gh and make.
clab_setup() {
    local script rc=0
    need_sudo "run containerlab's $1"
    script=$(mktemp)
    if curl -fsSL "$CLAB_SETUP_URL" -o "$script" && [[ -s $script ]]; then
        sudo -E bash "$script" "$1" || rc=$?
    else
        rc=1
    fi
    rm -f "$script"
    return "$rc"
}

# Sets DOCKER to whatever reaches the daemon; fails if nothing does.
detect_docker() {
    command -v docker >/dev/null || return 1
    if docker info >/dev/null 2>&1; then DOCKER=(docker); return 0; fi
    if command -v sudo >/dev/null && sudo docker info >/dev/null 2>&1; then
        DOCKER=(sudo docker); return 0
    fi
    return 1
}

require_docker() {
    detect_docker || die "cannot reach the Docker daemon - run '$0 check' first"
}

compose() { (cd "$WH_DIR" && "${DOCKER[@]}" compose "$@"); }

port_busy() { (exec 4<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; }

# Folder an existing wirehand container was started from (empty: no such container)
container_dir() {
    "${DOCKER[@]}" inspect -f '{{index .Config.Labels "com.docker.compose.project.working_dir"}}' \
        "$CONTAINER" 2>/dev/null || true
}

is_wirehand_dir() { [[ -f $1/docker-compose.yml && -f $1/app/approval.py ]]; }

# The clone this script lies in, if any (empty with 'curl | bash')
script_clone() {
    local src="${BASH_SOURCE[0]:-}" dir
    [[ -n $src && -f $src ]] || return 0
    dir=$(cd "$(dirname "$src")" && pwd -P)
    if is_wirehand_dir "$dir"; then printf '%s' "$dir"; fi
}

# For single steps: find the installed folder without asking
locate_dir() {
    WH_DIR="${WIREHAND_DIR:-$(script_clone)}"
    WH_DIR="${WH_DIR:-$HOME/docker/wirehand}"
    is_wirehand_dir "$WH_DIR" || die "no wirehand in $WH_DIR - run the full installer, or set WIREHAND_DIR"
    WH_DIR=$(cd "$WH_DIR" && pwd -P)
}

require_config() {
    [[ -f $WH_DIR/.env && -f $WH_DIR/config/inventory.yaml ]] \
        || die "wirehand is not configured yet - run '$0 configure' first"
}

# Two installations would fight over the container name and the port
check_conflicts() {
    local other
    other=$(container_dir)
    if [[ -n $other && $(realpath -m "$other") != "$(realpath -m "$WH_DIR")" ]]; then
        die "a '$CONTAINER' container from $other already exists.
       Use that folder (WIREHAND_DIR=$other), or remove the container there with 'docker compose down'."
    fi
    if port_busy && [[ $("${DOCKER[@]}" inspect -f '{{.State.Running}}' "$CONTAINER" 2>/dev/null) != true ]]; then
        die "port $PORT is already in use by another program"
    fi
}

# ----------------------------------------------------------------- steps ----

step_check() {
    title "Requirements"
    [[ $(uname -s) == Linux ]] || die "wirehand needs Linux (it uses Docker host networking)"

    local tool missing=()
    for tool in git curl; do
        if command -v "$tool" >/dev/null; then ok "$tool"; else missing+=("$tool"); fi
    done
    if (( ${#missing[@]} )); then
        warn "missing: ${missing[*]}"
        confirm "Install ${missing[*]} now?" y || die "please install ${missing[*]} and start again"
        install_packages "${missing[@]}" || die "could not install ${missing[*]}"
    fi

    # Optional: without it the approval secret is shown as text only
    if command -v qrencode >/dev/null; then
        ok "qrencode"
    else
        warn "qrencode is missing (optional: shows the approval secret as a QR code)"
        if confirm "Install qrencode now?" y; then
            if install_packages qrencode && hash -r && command -v qrencode >/dev/null; then
                ok "qrencode"
            else
                warn "could not install qrencode (on RHEL and its clones it is in EPEL) - continuing without it"
            fi
        fi
    fi

    if ! command -v docker >/dev/null; then
        warn "Docker is not installed"
        info "The containerlab setup script can install Docker CE from Docker's own repository."
        # Without docker, these mean that something else may run containers here
        local found=() default=y
        for tool in podman containerd runc; do
            if command -v "$tool" >/dev/null; then found+=("$tool"); fi
        done
        printf '\n'
        warning "Installing Docker REMOVES conflicting packages:"
        warning "docker.io, containerd and runc; on RHEL and its clones also podman."
        warning "Containers that run without Docker (Podman, Kubernetes) can stop working."
        if (( ${#found[@]} )); then
            default=n
            warning "Found on this machine: ${found[*]}"
            warning "If you use them, answer 'no' and install Docker yourself."
        fi
        printf '\n'
        confirm "Install Docker now?" "$default" || die "please install Docker: https://docs.docker.com/engine/install/"
        clab_setup install-docker || die "the Docker installation failed (see above)"
        hash -r
        command -v docker >/dev/null \
            || die "Docker was not installed - unsupported OS? See https://docs.docker.com/engine/install/"
    fi
    if docker --version 2>/dev/null | grep -qi podman; then
        die "'docker' is podman here; wirehand is only made for Docker"
    fi

    if ! detect_docker; then
        warn "the Docker daemon is not reachable"
        confirm "Start it now and at every boot (systemctl enable --now docker)?" y \
            || die "please start the Docker daemon"
        need_sudo "start Docker"
        sudo systemctl enable --now docker || die "could not start Docker"
        detect_docker || die "the Docker daemon is still not reachable"
    fi
    ok "Docker $("${DOCKER[@]}" version --format '{{.Server.Version}}')"

    if ! "${DOCKER[@]}" compose version >/dev/null 2>&1; then
        warn "Docker Compose v2 is missing"
        confirm "Install the Compose plugin now?" y || die "please install the Docker Compose plugin"
        # first name: Docker's repository, second: Ubuntu's own packages
        install_packages docker-compose-plugin || install_packages docker-compose-v2 || true
        "${DOCKER[@]}" compose version >/dev/null 2>&1 \
            || die "Docker Compose v2 is still missing: https://docs.docker.com/compose/install/linux/"
    fi
    ok "Docker Compose $("${DOCKER[@]}" compose version --short)"

    if [[ ${DOCKER[0]} == sudo ]]; then
        warn "your user cannot use Docker without sudo; the installer uses 'sudo docker'"
        info "Members of the group 'docker' can, but membership equals root rights."
        if confirm "Add $(id -un) to the group 'docker' (active after the next login)?" n; then
            sudo usermod -aG docker "$(id -un)" || warn "could not add you to the group"
        fi
    fi
}

step_fetch() {
    title "wirehand files"
    local default target ref="${WIREHAND_REF:-}"
    target=$(script_clone)
    if [[ -n $target ]]; then
        info "using the folder of this script: $target"
    else
        default="${WIREHAND_DIR:-$(container_dir)}"
        ask target "Install folder" "${default:-$HOME/docker/wirehand}"
        # shellcheck disable=SC2088  # a typed '~/' is text, the shell does not expand it
        [[ $target == "~/"* ]] && target="$HOME/${target:2}"
        [[ $target == /* ]] || target="$PWD/$target"
    fi
    WH_DIR="$target"
    check_conflicts

    if ! is_wirehand_dir "$WH_DIR"; then
        if [[ -e $WH_DIR && -n $(ls -A "$WH_DIR" 2>&1) ]]; then
            die "$WH_DIR exists and is not a wirehand folder"
        fi
        mkdir -p "$(dirname "$WH_DIR")" || die "cannot create $(dirname "$WH_DIR")"
        git clone --branch "${ref:-main}" "$REPO_URL" "$WH_DIR" || die "git clone failed"
    elif [[ ! -e $WH_DIR/.git ]]; then
        info "not a git clone - keeping the files as they are"
    elif [[ -n $ref ]]; then
        if confirm "Switch $WH_DIR to '$ref'?" y; then
            require_clean
            git -C "$WH_DIR" fetch --tags origin || die "git fetch failed"
            git -C "$WH_DIR" checkout "$ref" || die "git checkout $ref failed"
            if git -C "$WH_DIR" rev-parse '@{u}' >/dev/null 2>&1; then
                git -C "$WH_DIR" merge --ff-only '@{u}' || die "cannot fast-forward $ref"
            fi
        fi
    elif ! git -C "$WH_DIR" rev-parse '@{u}' >/dev/null 2>&1; then
        info "no upstream branch (tag or local branch) - not updating"
    elif confirm "Update the existing clone (git pull)?" y; then
        require_clean
        git -C "$WH_DIR" pull --ff-only || die "git pull failed"
    fi
    WH_DIR=$(cd "$WH_DIR" && pwd -P)
    ok "$WH_DIR"
}

require_clean() {
    [[ -z $(git -C "$WH_DIR" status --porcelain --untracked-files=no) ]] \
        || die "$WH_DIR has local changes - commit or stash them, or answer 'no' to the update"
}

step_configure() {
    title "Configuration"
    local env="$WH_DIR/.env" inventory="$WH_DIR/config/inventory.yaml" key
    umask 077                          # both files hold credentials

    if [[ -f $env ]]; then
        info "keeping the existing .env; Enter keeps a current value"
        backup "$env"
    else
        # without the credentials of the example device
        grep -v '^LAB_SRV1_' "$WH_DIR/.env.example" > "$env"
        ok "created .env"
    fi
    chmod 600 "$env"

    key=$(env_get WIREHAND_API_KEY)
    if [[ -z $key || $key == change-me* ]]; then
        env_set WIREHAND_API_KEY "$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
        ok "generated a random WIREHAND_API_KEY"
    else
        ok "WIREHAND_API_KEY is already set"
    fi

    configure_clab_dir
    configure_approval

    if [[ -f $inventory ]]; then
        ok "keeping the existing config/inventory.yaml"
    else
        # The example device exists nowhere: comment it out, keep it as a template
        awk '/^  lab-srv1:/ { inside = 1; sub(/^  /, "  # "); print; next }
             inside && /^    / { sub(/^  /, "  # "); print; next }
             { inside = 0; print }' "$inventory.example" > "$inventory"
        ok "created config/inventory.yaml (without devices)"
    fi
    chmod 600 "$inventory"
}

configure_clab_dir() {
    local current dir
    current=$(env_get WIREHAND_CLAB_DIR)
    [[ $current == /path/to/* ]] && current=""
    if [[ -z $current && -d $HOME/containerlabs ]]; then current="$HOME/containerlabs"; fi
    info "Containerlab labs are discovered automatically below one folder."
    while true; do
        ask dir "Folder with your containerlab topologies, or 'none'" "${current:-none}"
        if [[ $dir == none ]]; then
            env_set WIREHAND_CLAB_DIR ""     # compose then mounts the empty clab-empty/
            return
        fi
        # shellcheck disable=SC2088
        [[ $dir == "~" || $dir == "~/"* ]] && dir="$HOME${dir:1}"
        if [[ $dir != /* ]]; then warn "please give an absolute path"; continue; fi
        if ! env_safe "$dir" || [[ $dir == *:* ]]; then
            warn "the path must not contain : \$ # \" ' \\ or a backtick"; continue
        fi
        if [[ ! -d $dir ]]; then
            # Docker would create a missing folder itself, owned by root
            confirm "$dir does not exist. Create it?" y || continue
            (umask 022; mkdir -p "$dir") || { warn "could not create $dir"; continue; }
        fi
        env_set WIREHAND_CLAB_DIR "$dir"
        return
    done
}

configure_approval() {
    local current mode
    current=$(env_get WIREHAND_CONFIRM_MODE)
    info "How is a change approved before wirehand applies it?"
    info "  totp  you approve each change on a web page, with a code from an authenticator app (recommended)"
    info "  off   the model may apply its own proposals - only for disposable labs"
    while true; do
        ask mode "Approval mode, totp or off" "${current:-totp}"
        case "$mode" in
            totp) break ;;
            off)  [[ $current == off ]] && break
                  warn "without approval the model can change every 'rw' device on its own"
                  if confirm "Really switch approval off?" n; then break; fi ;;
        esac
    done
    env_set WIREHAND_CONFIRM_MODE "$mode"
}

step_containerlab() {
    title "containerlab (optional)"
    if command -v containerlab >/dev/null; then
        ok "containerlab is installed"
        return
    fi
    info "containerlab runs virtual network labs that wirehand discovers by itself."
    info "It is only needed for labs on this machine. The packages come from"
    info "netdevops.fury.site, a repository without package signatures."
    confirm "Install containerlab now?" n || return 0
    if clab_setup install-containerlab && hash -r && command -v containerlab >/dev/null; then
        ok "containerlab is installed"
    else
        warn "containerlab was not installed (see above); wirehand works without it"
    fi
}

# validate_inventory [file name in config/] - loads it in a throwaway container with the
# current .env, the same way wirehand does at startup
validate_inventory() {
    compose run --rm --no-deps -T -e "WIREHAND_INVENTORY=/app/config/${1:-inventory.yaml}" \
        wirehand python -W ignore -c '
import sys
from app.inventory import Inventory
try:
    Inventory()
except Exception as exc:
    sys.exit(f"inventory: {exc}")' </dev/null
}

setup_totp() {
    local out secret uri reply
    [[ $(env_get WIREHAND_CONFIRM_MODE) == off ]] && return 0
    if [[ -n $(env_get WIREHAND_TOTP_SECRET) ]]; then
        ok "the approval secret is already set"
        return
    fi
    title "Approval codes"
    out=$(compose run --rm --no-deps -T wirehand python -m app.approval --new </dev/null) \
        || die "could not generate the approval secret"
    secret=$(sed -n 's/^WIREHAND_TOTP_SECRET=//p' <<<"$out")
    uri=$(grep -o 'otpauth://[^[:space:]]*' <<<"$out" | head -n 1)
    [[ -n $secret && -n $uri ]] || die "could not generate the approval secret"
    env_set WIREHAND_TOTP_SECRET "$secret"
    info "Add this to an authenticator app (Aegis, FreeOTP, Google Authenticator, ...):"
    if command -v qrencode >/dev/null; then qrencode -t ANSIUTF8 <<<"$uri" || true; fi
    info "secret: $secret"
    info "URI:    $uri"
    info "Keep it away from the model: it is one half of every approval."
    ask reply "Press Enter when it is in the app"
}

# The login of the approval page
setup_approval_page() {
    [[ $(env_get WIREHAND_CONFIRM_MODE) == off ]] && return 0
    if [[ -n $(env_get WIREHAND_APPROVAL_USER) && -n $(env_get WIREHAND_APPROVAL_PASSWORD_HASH) ]]; then
        ok "the login of the approval page is already set"
    else
        title "Approval page"
        info "You approve changes on a web page (/approval), outside the chat."
        info "Choose a login for it. The password is stored as a hash only."
        create_page_login
    fi
}

create_page_login() {
    local user password repeated out hash
    while true; do
        ask user "User name for the approval page" "$(id -un)"
        ask_secret password "Password, at least 10 characters"
        ask_secret repeated "Repeat the password"
        if [[ $password != "$repeated" ]]; then warn "the passwords differ"; continue; fi
        # through stdin: 'ps' would show an argument
        out=$(printf '%s\n' "$password" \
              | compose run --rm --no-deps -T wirehand python -m app.login --new --user "$user" --password-stdin) \
            || { warn "this login was not accepted (see above)"; continue; }
        hash=$(sed -n 's/^WIREHAND_APPROVAL_PASSWORD_HASH=//p' <<<"$out")
        [[ -n $hash ]] || die "could not create the login"
        env_set WIREHAND_APPROVAL_USER "$user"
        env_set WIREHAND_APPROVAL_PASSWORD_HASH "$hash"
        return
    done
}

# The address clients use: for the link to the approval page and in the certificate
setup_url() {
    local url
    [[ $(env_get WIREHAND_URL) == https://* ]] && return 0
    title "Address"
    info "Which address do your browser and your front-end reach this host under?"
    while true; do
        ask url "Address" "https://$(uname -n):$PORT"
        [[ $url =~ ^https://[A-Za-z0-9.-]+(:[0-9]+)?/?$ || $url =~ ^https://\[[A-Fa-f0-9:]+\](:[0-9]+)?/?$ ]] && break
        warn "please enter it like https://192.0.2.10:$PORT"
    done
    env_set WIREHAND_URL "$url"
}

step_up() {
    title "Build and start"
    # The image user needs your uid/gid to read the 600-files (see README)
    compose build --build-arg "APP_UID=$(id -u)" --build-arg "APP_GID=$(id -g)" \
        || die "the image build failed"
    setup_totp
    setup_approval_page
    setup_url
    validate_inventory || die "wirehand would not start with this configuration (see above)"
    compose up -d || die "docker compose up failed"
}

# -k in the calls below: they only go to localhost, and the certificate may be self-signed.
# api PATH - authenticated GET; the key goes through stdin, not the command line
api() {
    printf 'Authorization: Bearer %s\n' "$(env_get WIREHAND_API_KEY)" \
        | curl -kfsS --noproxy '*' --max-time 60 -H @- "$BASE_URL$1"
}

wait_healthy() {
    local _
    for _ in {1..30}; do
        curl -kfs --noproxy '*' --max-time 3 "$BASE_URL/health" >/dev/null 2>&1 && return 0
        sleep 2
    done
    warn "no answer from $BASE_URL/health - last log lines:"
    compose logs --tail 30 wirehand >&2 || true
    return 1
}

step_verify() {
    title "Local check"
    wait_healthy || die "wirehand did not start"
    ok "health: $(curl -kfsS --noproxy '*' "$BASE_URL/health")"
    api "/list_devices?refresh=true" || die "list_devices failed"
    printf '\n'
    ok "wirehand answers and accepts the API key"
}

# ------------------------------------------------------------ add device ----

device_types() {
    local file
    for file in "$WH_DIR"/config/platforms/*.yaml; do
        file=$(basename "$file" .yaml)
        [[ $file == common ]] || printf '%s\n' "$file"
    done
}

device_exists() {
    grep -qE "^  [\"']?${1//./\\.}[\"']?:" "$WH_DIR/config/inventory.yaml"
}

# Prefix for the credential variables of a device: core-sw1 -> CORE_SW1. Different
# names can end up the same (a-1, a_1), hence the counter.
env_prefix() {
    local base prefix n=2
    base=$(tr '[:lower:]' '[:upper:]' <<<"$1" | tr -c 'A-Z0-9\n' '_')
    [[ $base == [0-9]* ]] && base="DEV_$base"
    prefix="$base"
    while env_has "${prefix}_USER" || env_has "${prefix}_PASS" || env_has "${prefix}_ENABLE"; do
        prefix="${base}_$((n++))"
    done
    printf '%s' "$prefix"
}

# insert_device BLOCK OUTFILE - inventory plus BLOCK at the top of 'devices:'. Works on
# the text, because a YAML round trip would drop all comments.
insert_device() {
    WH_BLOCK="$1" awk '
        !done && /^devices:[[:space:]]*(\{[[:space:]]*\}|null|~)?[[:space:]]*(#.*)?$/ {
            print "devices:"; print ENVIRON["WH_BLOCK"]; done = 1; next }
        { print }
        END { if (!done) exit 3 }' "$WH_DIR/config/inventory.yaml" > "$2"
}

ask_credential() {   # VAR "question" ask|ask_secret
    while true; do
        "$3" "$1" "$2"
        if [[ -z ${!1} ]]; then
            warn "must not be empty"
        elif ! env_safe "${!1}"; then
            warn "must not contain \$ # \" ' \\ or a backtick (Docker Compose would change them), nor outer blanks"
            info "Such a password can go straight into config/inventory.yaml, in single quotes."
        else
            return 0
        fi
    done
}

add_device() {
    local name host port type user pass enable="" access description prefix block types number
    local candidate="inventory.yaml.new" key

    while true; do
        ask name "Device name (as the model will see it, e.g. core-sw1)"
        if [[ ! $name =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; then warn "letters, digits, . _ - only"
        elif device_exists "$name"; then warn "'$name' is already in the inventory"
        else break; fi
    done
    while true; do
        ask host "IP address or hostname"
        [[ $host =~ ^[A-Za-z0-9][A-Za-z0-9.:_-]*$|^::[A-Fa-f0-9:.]*$ ]] && break
        warn "not a valid address"
    done
    while true; do
        ask port "SSH port" 22
        [[ $port =~ ^[1-9][0-9]{0,4}$ ]] && (( port <= 65535 )) && break
        warn "not a valid port"
    done

    mapfile -t types < <(device_types)
    info "Device types:"
    for number in "${!types[@]}"; do info "  $((number + 1))) ${types[number]}"; done
    while true; do
        ask type "Device type (number or name)"
        if [[ $type =~ ^[1-9][0-9]?$ ]] && (( type <= ${#types[@]} )); then
            type="${types[type - 1]}"
        fi
        [[ " ${types[*]} " == *" $type "* && $type != *" "* && -n $type ]] && break
        warn "please choose from the list"
    done

    ask_credential user "Username" ask
    ask_credential pass "Password" ask_secret
    if grep -qE '^[[:space:]]+enable:[[:space:]]*true' "$WH_DIR/config/platforms/$type.yaml" \
       && confirm "Does the device need an enable password?" n; then
        ask_credential enable "Enable password" ask_secret
    fi

    info "ro = the model can only read; rw = it can also propose changes"
    while true; do
        ask access "Access, ro or rw" ro
        [[ $access == ro || $access == rw ]] && break
    done
    while true; do
        ask description "Description (optional, the model sees it)"
        [[ $description != *[\"\\]* ]] && break
        warn "no double quotes or backslashes, please"
    done

    prefix=$(env_prefix "$name")
    block="  \"$name\":
    host: \"$host\"
    port: $port
    device_type: $type
    username: env:${prefix}_USER
    password: env:${prefix}_PASS"
    [[ -n $enable ]] && block+="
    secret: env:${prefix}_ENABLE"
    block+="
    access: $access
    description: \"$description\""

    printf '\n%s\n\n' "$block"
    confirm "Add this device?" y || { info "not added"; return 0; }

    backup "$WH_DIR/.env"
    backup "$WH_DIR/config/inventory.yaml"
    (umask 077; insert_device "$block" "$WH_DIR/config/$candidate") || {
        rm -f "$WH_DIR/config/$candidate"
        warn "found no plain 'devices:' line in config/inventory.yaml - please add the block above by hand"
        return 1
    }
    env_set "${prefix}_USER" "$user"
    env_set "${prefix}_PASS" "$pass"
    [[ -n $enable ]] && env_set "${prefix}_ENABLE" "$enable"

    # Only a file wirehand can load replaces the live one
    if ! validate_inventory "$candidate"; then
        rm -f "$WH_DIR/config/$candidate"
        for key in USER PASS ENABLE; do env_unset "${prefix}_$key"; done
        warn "wirehand refused the new inventory (see above) - '$name' was not added"
        return 1
    fi
    chmod 600 "$WH_DIR/config/$candidate"
    mv "$WH_DIR/config/$candidate" "$WH_DIR/config/inventory.yaml"

    compose up -d || die "docker compose up failed"     # recreates: .env has changed
    wait_healthy || die "wirehand did not start"
    ok "added '$name'"
    api "/list_devices?check=true" || warn "list_devices failed"
    printf '\n'
    info "STATE only says whether the SSH port answers. This tests the login:"
    info "  curl -sk -H \"Authorization: Bearer \$(grep ^WIREHAND_API_KEY= $WH_DIR/.env | cut -d= -f2)\" \\"
    info "       '$BASE_URL/get_facts?device=$name'"
}

step_add_device() {
    title "Devices"
    info "Containerlab nodes appear by themselves; other devices go into config/inventory.yaml."
    info "Adding one restarts wirehand, which drops changes that still wait for approval."
    local question="Add a device now?"
    while confirm "$question" n; do
        add_device || true
        question="Add another device?"
    done
}

# ------------------------------------------------------------------ main ----

finish() {
    title "Done"
    cat <<EOT
   Folder        $WH_DIR
   URL           $(env_get WIREHAND_URL)   (listens on all interfaces, HTTPS only)
   API key       grep ^WIREHAND_API_KEY= $WH_DIR/.env
   Approve       $(env_get WIREHAND_URL)/approval   (bookmark it, do not rely on links in the chat)
   Add devices   $WH_DIR/install.sh add-device
   Logs          docker logs wirehand

   Certificate   docker exec wirehand python -m app.tls > wirehand.crt

   The certificate is self-signed unless you put your own into config/tls/. Browser and
   front-end must trust it: https://github.com/stephan96/wirehand#https

   Next: register wirehand in your front-end (Open WebUI, Onyx) with the URL and the
   API key, and set the front-end's tool timeout above 60 s:
   https://github.com/stephan96/wirehand#connecting-the-front-ends
EOT
}

usage() {
    cat <<EOT
Usage: install.sh [step]

Without a step, the whole installation runs, asking before every change.

Steps (for an existing installation):
  check         check the requirements, offer to install what is missing
  configure     create or change .env and config/inventory.yaml
  containerlab  offer to install containerlab
  up            build the image and start wirehand
  verify        check the running wirehand
  add-device    add devices to config/inventory.yaml

Environment:
  WIREHAND_DIR  wirehand folder (default: the clone of this script, else ~/docker/wirehand)
  WIREHAND_REF  branch or tag to install (default: main)
EOT
}

main() {
    local step="${1:-all}"
    case "$step" in
        -h|--help|help) usage; return ;;
        all|check|configure|containerlab|up|verify|add-device) ;;
        *) usage >&2; exit 2 ;;
    esac
    (( $# <= 1 )) || { usage >&2; exit 2; }
    # uid 0 cannot be the image user, and the 600-files would belong to root
    (( EUID != 0 )) || die "please run this as your normal user; it calls sudo where needed"
    open_tty

    case "$step" in
        all)
            step_check
            step_fetch
            step_configure
            step_containerlab
            step_up
            step_verify
            step_add_device
            finish ;;
        check)        step_check ;;
        containerlab) step_containerlab ;;
        configure)
            locate_dir; step_configure
            info "active after: $WH_DIR/install.sh up" ;;
        up)           locate_dir; require_config; require_docker; check_conflicts; step_up; step_verify ;;
        verify)       locate_dir; require_config; require_docker; step_verify ;;
        add-device)   locate_dir; require_config; require_docker; check_conflicts; step_add_device ;;
    esac
}

# Not when sourced (tests). With 'curl | bash' BASH_SOURCE is empty.
if [[ "${BASH_SOURCE[0]:-$0}" == "$0" ]]; then
    main "$@"
fi
