#!/usr/bin/env bash
# Run after test_enrollment.sh with its checked release and cached, pinned image.
# Only this script knows which disposable cluster to restart.
set +x
set -euo pipefail
umask 077
[[ $# == 0 && "${SYN443_TEST_RELEASE_DIR:-}" == /* ]]
api="$SYN443_TEST_RELEASE_DIR/enrollment-api"
[[ -f "$api" && -x "$api" && ! -L "$api" ]]
unset DOCKER_HOST DOCKER_CONTEXT DOCKER_TLS_VERIFY DOCKER_CERT_PATH
image=postgres@sha256:afc7e2d441324c0388fa80c3d24f733b4194a4eb7f47dd8ee2b08eb1a24a647c
database="syn443_chat_$(openssl rand -hex 12)"
port=$(python3 -c 'import socket
with socket.socket() as s:
    s.bind(("127.0.0.1", 0))
    print(s.getsockname()[1])')
scratch=$(mktemp -d)
helper=''
cid=''

local_docker() {
  timeout -k 3s 25s docker --host=unix:///var/run/docker.sock "$@"
}
owned() {
  [[ "$cid" =~ ^[0-9a-f]{64}$ ]] &&
    [[ "$(local_docker inspect --type container --format '{{.Id}} {{index .Config.Labels "syn443.chat.restart"}}' "$cid")" == "$cid $database" ]]
}
cleanup() {
  local rc=$?
  trap - EXIT INT TERM HUP
  if [[ -n "$helper" ]]; then
    : > "$scratch/abort"
    wait "$helper" 2>/dev/null || true
  fi
  if [[ -z "$cid" && -s "$scratch/cid" ]]; then cid=$(<"$scratch/cid"); fi
  if [[ -n "$cid" ]]; then
    if owned; then
      local_docker rm -f -v "$cid" >/dev/null || rc=1
    else
      echo 'Unable to verify temporary chat container for cleanup' >&2
      rc=1
    fi
  fi
  rm -f -- "$scratch"/{cid,request,ready,abort}
  rmdir -- "$scratch"
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP

password=$(openssl rand -hex 32)
POSTGRES_PASSWORD="$password" local_docker create --pull=never --cidfile "$scratch/cid" \
  --label "syn443.chat.restart=$database" --cpus=0.5 --memory=256m --shm-size=32m \
  -e POSTGRES_PASSWORD -e "POSTGRES_DB=$database" -p "127.0.0.1:$port:5432" "$image" >/dev/null
cid=$(<"$scratch/cid")
start_postgres() {
  owned
  local_docker start "$cid" >/dev/null
  local deadline=$((SECONDS + 45))
  while ((SECONDS < deadline)); do
    [[ ! -f "$scratch/abort" ]] || return 1
    if local_docker exec "$cid" pg_isready -q -h 127.0.0.1 -U postgres -d "$database"; then return 0; fi
    sleep 1
  done
  echo 'Temporary chat database did not become ready' >&2
  return 1
}
start_postgres
(
  trap - EXIT INT TERM HUP
  for ((i=0; i<300; i++)); do
    [[ ! -f "$scratch/abort" ]] || exit 1
    if [[ -f "$scratch/request" ]]; then
      owned
      local_docker stop --time 10 "$cid" >/dev/null
      [[ "$(local_docker inspect --type container --format '{{.State.Running}}' "$cid")" == false ]]
      start_postgres
      : > "$scratch/ready"
      exit 0
    fi
    sleep 1
  done
  exit 1
) &
helper=$!
# Keep the temporary owner password off the command line. The API process
# helper strips PGPASSWORD and receives only its own database role in config.
timeout -k 10s 5m env -i PATH="$PATH" HOME="$HOME" GOENV=off GOTOOLCHAIN=local GOPROXY=off \
  GOMODCACHE="${GOMODCACHE:-$HOME/go/pkg/mod}" GOCACHE="${GOCACHE:-$HOME/.cache/go-build}" \
  SYN443_TEST_BINARY_DIR="$SYN443_TEST_RELEASE_DIR" SYN443_CHAT_RESTART_DIR="$scratch" \
  SYN443_TEST_DATABASE="postgres://postgres@127.0.0.1:$port/$database?sslmode=disable" \
  bash -ec 'read -r PGPASSWORD; export PGPASSWORD; exec "$@"' chat-restart \
  go test -json -mod=readonly -count=1 -race -timeout=2m -tags 'postgres chatrestart' \
    -run '^TestChatReplayAfterPostgresAndAPIProcessRestart$' ./internal/enrollment <<<"$password"
[[ -f "$scratch/ready" ]]
wait "$helper"
helper=''
