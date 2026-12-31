#!/usr/bin/env bash
# Disposable Actions-only identity/catalog invitation role fixture.
set +x
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true
port=17848
export POSTGRES_PASSWORD PGPASSWORD SYN443_TEST_DATABASE
POSTGRES_PASSWORD=$(openssl rand -hex 32)
PGPASSWORD="$POSTGRES_PASSWORD"
SYN443_TEST_DATABASE="postgres://postgres@127.0.0.1:$port/postgres?sslmode=disable"
container_id=''
fixture_dir=$(mktemp -d)
previous_configuration="$fixture_dir/configuration.sql"
previous_invitation="$fixture_dir/invitation.sql"
previous_owner_upgrade="$fixture_dir/owner-upgrade.sql"
recent_owner_upgrade="$fixture_dir/recent-owner-upgrade.sql"
fixture_failure_summary() {
  local state
  state=$(timeout 5s docker inspect --format '{{.State.Running}} {{.State.OOMKilled}} {{.State.ExitCode}}' "$container_id" 2>/dev/null) || state=''
  if [[ $state =~ ^(true|false)[[:space:]](true|false)[[:space:]]([0-9]{1,3})$ ]]; then
    printf 'PostgreSQL fixture container: running=%s oom_killed=%s exit_code=%s\n' "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}"
  else
    printf 'PostgreSQL fixture container: state unavailable\n'
  fi
  local memory_events
  memory_events=$(timeout 5s docker exec "$container_id" cat /sys/fs/cgroup/memory.events 2>/dev/null) || memory_events=''
  if [[ -n $memory_events ]]; then
    LC_ALL=C awk '
      $1 == "oom" && $2 ~ /^[0-9]+$/ { oom=$2 }
      $1 == "oom_kill" && $2 ~ /^[0-9]+$/ { killed=$2 }
      END { printf "PostgreSQL fixture cgroup: oom=%s oom_kill=%s\n", oom == "" ? "unknown" : oom, killed == "" ? "unknown" : killed }
    ' <<< "$memory_events"
  fi
  if ! timeout 5s docker logs --tail 2000 "$container_id" 2>&1 | LC_ALL=C awk -f tools/postgres_fixture_failure.awk; then
    printf 'PostgreSQL fixture log summary: incomplete\n'
  fi
}

cleanup() {
  local status=$?
  if [ -n "$container_id" ]; then
    if [ "$status" -ne 0 ]; then fixture_failure_summary >&2; fi
    docker rm -f -v "$container_id" >/dev/null
  fi
  rm -f -- "$previous_configuration" "$previous_invitation" "$previous_owner_upgrade" "$recent_owner_upgrade"
  rmdir -- "$fixture_dir"
  unset POSTGRES_PASSWORD PGPASSWORD SYN443_TEST_DATABASE SYN443_RESTORE_FIXTURE_CONTAINER
  unset SYN443_TEST_PREVIOUS_CONFIGURATION_SQL SYN443_TEST_PREVIOUS_INVITATION_SQL SYN443_TEST_PREVIOUS_OWNER_UPGRADE_SQL
  unset SYN443_TEST_RECENT_OWNER_UPGRADE_SQL
}
trap cleanup EXIT
baseline=63067b67e5c13ed74109b0ea855b7e77bfb7530c
for schema in internal/deviceprovisioning/layer_schema.sql internal/deviceprovisioning/layer_roles.sql; do
  git show "$baseline:$schema" >> "$previous_configuration"
done
export SYN443_TEST_PREVIOUS_CONFIGURATION_SQL="$previous_configuration"
git show 1c0475db803b7d7f75b1fddf29380e57355b59c2:internal/invitation/schema.sql > "$previous_invitation"
export SYN443_TEST_PREVIOUS_INVITATION_SQL="$previous_invitation"

# Reconstruct each public baseline's enrollment, catalog, invitation and
# configuration schema and grants in the same order as the owner upgrade.
append_owner_upgrade_sql() {
  local baseline="$1" output="$2" schema
  shift 2
  for schema in "$@"; do
    git show "$baseline:$schema" >> "$output"
    printf '\n' >> "$output"
  done
}
owner_upgrade_sql() {
  local baseline="$1" output="$2"
  append_owner_upgrade_sql "$baseline" "$output" internal/enrollment/schema.sql internal/supportchat/schema.sql \
    internal/enrollment/{overlay,broker,broker_resource,capability}_schema.sql internal/enrollment/roles.sql
  # These revisions export the support chat roles as a Go raw string.
  git show "$baseline:internal/supportchat/schema.go" | awk '
    /^const Roles = `$/ { started++; reading=1; next }
    reading && /^`$/ { finished++; reading=0; next }
    reading { print; lines++ }
    END { if (started != 1 || finished != 1 || !lines) exit 1 }
  ' >> "$output"
  append_owner_upgrade_sql "$baseline" "$output" internal/enrollment/{overlay,broker,broker_resource,capability}_roles.sql \
    internal/catalog/schema.sql internal/invitation/schema.sql internal/catalog/roles.sql internal/invitation/roles.sql \
    internal/deviceprovisioning/layer_schema.sql internal/deviceprovisioning/layer_roles.sql
}
owner_upgrade_sql 6456417ec12b317b2fec6f3b9a4a02b251f64aa1 "$previous_owner_upgrade"
owner_upgrade_sql 5ffc6e2ae0fa78ff5e10d693930f8c6200d132df "$recent_owner_upgrade"
export SYN443_TEST_PREVIOUS_OWNER_UPGRADE_SQL="$previous_owner_upgrade"
export SYN443_TEST_RECENT_OWNER_UPGRADE_SQL="$recent_owner_upgrade"

container_id=$(docker run -d --cpus=1 --memory=1g --shm-size=32m \
  -p "127.0.0.1:$port:5432" -e POSTGRES_PASSWORD \
  postgres@sha256:afc7e2d441324c0388fa80c3d24f733b4194a4eb7f47dd8ee2b08eb1a24a647c)
ready=false
for ((i=0; i<45; i++)); do
  if docker exec "$container_id" pg_isready -q -h 127.0.0.1 -U postgres; then ready=true; break; fi
  sleep 1
done
test "$ready" = true
export SYN443_RESTORE_FIXTURE_CONTAINER="$container_id"
# Startup owns fresh fixture roles only, before other suites provision theirs.
# It removes its database/roles; it never resets another suite's credentials.
GOMAXPROCS=2 GOMEMLIMIT=384MiB go test -p 1 -tags postgres -race -count=1 -timeout=2m \
  -run '^TestEnrollment(Archive|RouteDiagnostic|LocalTrial)Startup.*Postgres$' ./cmd/enrollment-api
GOMAXPROCS=2 GOMEMLIMIT=384MiB go test -p 1 -tags postgres -race -count=1 -timeout=2m \
  -run '^TestControl(ArchiveStartupRequiresStatusReadAuthority|LocalTrialStartup.*)Postgres$' ./cmd/control-api
GOMAXPROCS=2 GOMEMLIMIT=384MiB go test -p 1 -tags postgres -race -count=1 -timeout=2m \
  -run '^TestLocalTrialOwnerStartup.*Postgres$' ./cmd/local-trial-owner
GOMAXPROCS=2 GOMEMLIMIT=384MiB go test -p 1 -tags postgres -race -count=1 -timeout=2m \
  -run '^TestLocalTrialReaderStartup.*Postgres$' ./cmd/local-trial-reader

GOMAXPROCS=2 GOMEMLIMIT=384MiB go test -p 2 -tags postgres -race -count=1 -timeout=3m \
  -coverpkg=./internal/invitation -coverprofile=invitation-coverage.out ./internal/invitation

# More than 640 serial cases share this watchdog, including real SQL and HTTP.
# A hosted runner reached the last case at 835 s. Allow for runner variance
# while keeping every per-fixture, lock and request deadline unchanged.
GOMAXPROCS=2 GOMEMLIMIT=384MiB go test -p 1 -tags postgres -race -count=1 -timeout=18m \
  -coverpkg=./internal/invitation,./internal/deviceprovisioning,./internal/enrollment,./internal/supportstatusstore,./internal/supportreconnectstore,./internal/supportdiagnosticstore \
  -coverprofile=provisioning-coverage.out ./internal/deviceprovisioning

GOMAXPROCS=2 GOMEMLIMIT=384MiB go test -p 1 -tags postgres -race -count=1 -timeout=2m \
  -run '^Test(ControlPlaneUpgradeRollsBackLateDDLAndKeepsRevocations|ExactPublicBaselineOwnerUpgradePreservesRowsAndScopedGrants|DiagnosticOwnerUpgradeKeepsOrdinaryRoleAccess|ArchiveOwnerUpgradePreservesBindingsAndRollsBackLateDDL|RouteDiagnosticOwnerUpgradePreservesRowsAndRollsBackLateDDL|LocalTrialConfigOwnerUpgradePreservesAuthorityAndRollsBackLateDDL|LocalTrialAdmissionOwnerUpgradeIsAtomicRepeatableAndNarrow|LocalTrialExpectedBootstrapOwnerCommandKeepsItsExactBinding|LocalTrialConfigBootstrapFenceOwnerUpgradeIsExplicitAndNarrow|LocalTrialPolicyOwnerUpgradeIsAtomicRepeatableAndNarrow)$' ./cmd/enrollment-admin
