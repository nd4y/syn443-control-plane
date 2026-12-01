#!/usr/bin/env bash
# Own short-lived PostgreSQL only. No existing database or operator credentials.
set +x
set -euo pipefail
if [[ "${1:-}" == keycloak-native-publication ]]; then
  [[ "$#" == 1 && "${GITHUB_ACTIONS:-}" == true && -n "${SYN443_TEST_ISSUER:-}" ]]
fi
port=${SYN443_POSTGRES_TEST_PORT:-17846}
[[ "$port" =~ ^[0-9]+$ ]] && (( port >= 1024 && port <= 65535 ))
export POSTGRES_PASSWORD
POSTGRES_PASSWORD=$(openssl rand -hex 32)
export PGPASSWORD="$POSTGRES_PASSWORD"
export SYN443_TEST_DATABASE="postgres://postgres@127.0.0.1:$port/postgres?sslmode=disable"
container_id=''
tls_dir=$(mktemp -d)
cleanup() {
  if [ -n "$container_id" ]; then docker rm -f -v "$container_id" >/dev/null; fi
  rm -f -- "$tls_dir"/{ca.key,ca.crt,server.key,server.csr,server.crt,extensions}
  rm -f -- "$tls_dir/capacity-engine.json" "$tls_dir/previous-schema.sql"
  rmdir -- "$tls_dir"
  unset POSTGRES_PASSWORD PGPASSWORD SYN443_TEST_DATABASE
}
trap cleanup EXIT
container_id=$(docker run -d --cpus=0.5 --memory=256m --shm-size=32m \
  -p "127.0.0.1:$port:5432" -e POSTGRES_PASSWORD \
  postgres@sha256:afc7e2d441324c0388fa80c3d24f733b4194a4eb7f47dd8ee2b08eb1a24a647c)
ready=false
for ((i=0; i<45; i++)); do
  if docker exec "$container_id" pg_isready -q -h 127.0.0.1 -U postgres; then ready=true; break; fi
  sleep 1
done
if [ "$ready" != true ]; then echo 'Temporary PostgreSQL fixture did not become ready'; exit 1; fi

if [[ "${1:-}" == --measurement-scope ]]; then
  [[ "$#" == 1 && -n "${SYN443_MEASUREMENT_INTEROP_OUTPUT:-}" ]]
  go test -count=1 -timeout=2m -tags postgres -run '^TestSQLMeasurementScopePolicyOptInAndBinding$' ./internal/enrollment
  test -s "$SYN443_MEASUREMENT_INTEROP_OUTPUT"
  exit 0
fi

if [[ "${1:-}" == keycloak ]]; then
  [[ "$#" == 1 && -n "${SYN443_TEST_ISSUER:-}" ]]
  go test -tags keycloak -race -count=1 -timeout=4m -v ./integration/keycloak
  exit 0
fi

if [[ "${1:-}" == keycloak-native-publication ]]; then
  go test -tags keycloak,nativepublication -race -count=1 -timeout=4m -v \
    -run '^TestNativeKeycloakMFAScopedPublicationLostReplyReconcilesOnce$' ./integration/keycloak
  exit 0
fi

# Only the disposable PostgreSQL container receives this short-lived server key.
# Both trust files and credentials remain outside the checkout and CI artifacts.
(
  umask 077
  cd "$tls_dir"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
    -subj '/CN=SYN443 test CA' -addext 'basicConstraints=critical,CA:TRUE' \
    -keyout ca.key -out ca.crt 2>/dev/null
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -subj '/CN=localhost' -keyout server.key -out server.csr 2>/dev/null
  printf '%s\n' 'basicConstraints=CA:FALSE' 'subjectAltName=DNS:localhost' 'extendedKeyUsage=serverAuth' > extensions
  openssl x509 -req -days 1 -in server.csr -CA ca.crt -CAkey ca.key -set_serial 1 \
    -extfile extensions -out server.crt 2>/dev/null
)
docker cp "$tls_dir/server.crt" "$container_id:/tmp/syn443-server.crt"
docker cp "$tls_dir/server.key" "$container_id:/tmp/syn443-server.key"
docker exec --user root "$container_id" chown postgres /tmp/syn443-server.crt /tmp/syn443-server.key
docker exec --user root "$container_id" chmod 0600 /tmp/syn443-server.key
docker exec "$container_id" psql -X -U postgres -v ON_ERROR_STOP=1 \
  -c "ALTER SYSTEM SET ssl_cert_file = '/tmp/syn443-server.crt'" \
  -c "ALTER SYSTEM SET ssl_key_file = '/tmp/syn443-server.key'" \
  -c "ALTER SYSTEM SET ssl = 'on'" -c 'SELECT pg_reload_conf()' >/dev/null
export SYN443_TEST_DATABASE_CA="$tls_dir/ca.crt"
if [[ "${1:-}" == capacity ]]; then
  [[ "$#" == 1 && "${GITHUB_ACTIONS:-}" == true && -n "${RUNNER_TEMP:-}" ]]
  export SYN443_CAPACITY_ENGINE="$tls_dir/capacity-engine.json"
  export SYN443_CAPACITY_REPORT="$RUNNER_TEMP/small-service-capacity.json"
  go test -count=1 -tags capacity -run '^TestExportCapacityEngineFrom500CompiledProfiles$' ./internal/configuration
  go test -count=1 -timeout=7m -tags 'postgres capacity' -run '^(TestCapacityKeepsEveryScheduledOutcomeInEachPercentile|TestCapacityOutcomeSeparatesHTTPTransportAndInvalidReceipts|TestCapacity503PhaseRequiresExactClosedResponse|TestCapacity503SummaryCannotPublishResponseDetails|TestSmallServiceCapacityWithIssuedPoliciesAndDurableTelemetry)$' -v ./internal/enrollment
  exit 0
fi
# Exercise actual prior published SQL, including previous defaults and indexes.
baseline=136537e496fe119c9da7c1c976d271ab0c65a390
export SYN443_TEST_PREVIOUS_SCHEMA="$tls_dir/previous-schema.sql"
for schema in internal/enrollment/schema.sql internal/supportchat/schema.sql; do
  git show "$baseline:$schema" >> "$SYN443_TEST_PREVIOUS_SCHEMA"
done

if [[ "${GITHUB_ACTIONS:-}" == true ]]; then
  # Actions accepts the exact scanned artifact, never a new fixture build.
  [[ -z "${SYN443_GO_IMAGE:-}" && -n "${SYN443_TEST_RELEASE_DIR:-}" && -n "${SYN443_TEST_RELEASE_RECEIPT:-}" ]]
  python3 tools/check_enrollment_release.py prepare "$SYN443_TEST_RELEASE_DIR" "$SYN443_TEST_RELEASE_RECEIPT" "$(git rev-parse HEAD)"
  export SYN443_TEST_BINARY_DIR="$SYN443_TEST_RELEASE_DIR"
  export SYN443_RESTORE_FIXTURE_CONTAINER="$container_id"
  go test -tags postgres -race -count=1 -timeout=2m -coverpkg=./internal/enrollment,./internal/supportchat -coverprofile=enrollment-coverage.out -v ./internal/enrollment ./internal/supportchat
elif [ -n "${SYN443_GO_IMAGE:-}" ]; then
  # Optional bounded builder for the shared build host; CI uses its pinned Go installation.
  mkdir -p "$PWD/.fixture-cache/mod" "$PWD/.fixture-cache/build"
  docker run --rm --network host --cpus=1 --memory=768m -e GOMAXPROCS=2 -e SYN443_TEST_DATABASE -e PGPASSWORD \
    -e SYN443_TEST_DATABASE_CA=/tmp/syn443-fixture-ca.crt \
    -e SYN443_TEST_PREVIOUS_SCHEMA=/tmp/syn443-previous-schema.sql \
    -v "$tls_dir/previous-schema.sql:/tmp/syn443-previous-schema.sql:ro" \
    -v "$tls_dir/ca.crt:/tmp/syn443-fixture-ca.crt:ro" \
    -v "$PWD:/src" -v "$PWD/.fixture-cache/mod:/go/pkg/mod" \
    -v "$PWD/.fixture-cache/build:/root/.cache/go-build" -w /src "$SYN443_GO_IMAGE" \
    sh -c 'export SYN443_TEST_BINARY_DIR="$PWD/bin"; go build -o bin/enrollment-api ./cmd/enrollment-api && go build -o bin/enrollment-worker ./cmd/enrollment-worker && go build -o bin/enrollment-admin ./cmd/enrollment-admin && go build -o bin/overlay-worker ./cmd/overlay-worker && go build -o bin/telemetry-ingest ./cmd/telemetry-ingest && go test -p 1 -tags postgres -race -count=1 -timeout=2m -coverpkg=./internal/enrollment,./internal/supportchat -coverprofile=enrollment-coverage.out -v ./internal/enrollment ./internal/supportchat'
else
  export SYN443_TEST_BINARY_DIR="$PWD/bin"
  export SYN443_RESTORE_FIXTURE_CONTAINER="$container_id"
  go build -o bin/enrollment-api ./cmd/enrollment-api
  go build -o bin/enrollment-worker ./cmd/enrollment-worker
  go build -o bin/enrollment-admin ./cmd/enrollment-admin
  go build -o bin/overlay-worker ./cmd/overlay-worker
  go build -o bin/telemetry-ingest ./cmd/telemetry-ingest
  go test -tags postgres -race -count=1 -timeout=2m -coverpkg=./internal/enrollment,./internal/supportchat -coverprofile=enrollment-coverage.out -v ./internal/enrollment ./internal/supportchat
fi
