#!/usr/bin/env bash
# Only ephemeral synthetic fixtures; never use credentials from an existing realm.
set +x
set -euo pipefail
mode=keycloak
if (( $# )); then
  [[ "$#" == 1 && "$1" == --native-publication && "${GITHUB_ACTIONS:-}" == true ]]
  mode=keycloak-native-publication
fi
port=${SYN443_KEYCLOAK_TEST_PORT:-17845}
[[ "$port" =~ ^[0-9]+$ ]] && (( port >= 1024 && port <= 65535 ))
export SYN443_TEST_ISSUER="http://127.0.0.1:$port/realms/syn443-test"
export KC_BOOTSTRAP_ADMIN_PASSWORD
KC_BOOTSTRAP_ADMIN_PASSWORD=$(openssl rand -hex 32)
export SYN443_TEST_ADMIN_PASSWORD="$KC_BOOTSTRAP_ADMIN_PASSWORD"
container_id=''
cleanup() {
  if [ -n "$container_id" ]; then docker rm -f "$container_id" >/dev/null; fi
  unset KC_BOOTSTRAP_ADMIN_PASSWORD SYN443_TEST_ADMIN_PASSWORD
}
trap cleanup EXIT
container_id=$(docker run -d --cpus=1 --memory=640m \
  -p "127.0.0.1:$port:8080" \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=fixture-admin -e KC_BOOTSTRAP_ADMIN_PASSWORD \
  -e JAVA_OPTS_KC_HEAP='-Xms64m -Xmx256m -XX:MaxMetaspaceSize=192m' \
  -e KC_HOSTNAME="http://127.0.0.1:$port" \
  -v "$PWD/deploy/keycloak/syn443-test-realm.json:/opt/keycloak/data/import/syn443-test-realm.json:ro" \
  quay.io/keycloak/keycloak:26.8.2@sha256:b12c63c23040beff917078db3d32acfefae21383dc96362cd4b47dd7a9e3ec43 \
  start-dev --import-realm)
ready=false
# A fresh, one-CPU Quarkus augmentation plus schema import can exceed 90 seconds.
for ((i=0; i<150; i++)); do
  if curl --silent --fail --max-time 2 "$SYN443_TEST_ISSUER/.well-known/openid-configuration" >/dev/null; then ready=true; break; fi
  sleep 1
done
if [ "$ready" != true ]; then
  echo 'Temporary Keycloak fixture did not become ready'
  docker inspect --format 'fixture exit={{.State.ExitCode}} oom={{.State.OOMKilled}} running={{.State.Running}}' "$container_id"
  # Only startup, before any user/token request. Still redact the generated fixture secret.
  docker logs "$container_id" 2>&1 | python3 -c 'import os,sys; s=sys.stdin.read(); p=os.environ["KC_BOOTSTRAP_ADMIN_PASSWORD"]; print(s.replace(p,"[redacted]")[-8000:])'
  exit 1
fi
bash tools/test_enrollment.sh "$mode"
