#!/usr/bin/env bash
set -euo pipefail
umask 077

acceptance_cleanup() {
    local exit_status="$1"
    local state_path="$2"
    local restart_path="$3"
    local private_venv="${4:-}"
    local tenant_close="${5:-not-attempted}"
    local pending_path="${6:-}"
    # RAY-1029: the private acceptance venv never outlives the run, pass or fail.
    if [[ -n "$private_venv" ]]; then
        rm -rf -- "$private_venv"
    fi
    if [[ "$exit_status" -eq 0 ]]; then
        rm -f -- "$state_path" "$restart_path" ${pending_path:+"$pending_path"}
    elif [[ "$tenant_close" == "closed" ]]; then
        # RAY-1152: the failed run's tenant is CLOSED, so it cannot be resumed;
        # the next run starts from before-restart with a new tenant.
        rm -f -- "$state_path" "$restart_path" ${pending_path:+"$pending_path"}
        echo "acceptance_state=discarded tenant=closed secrets=not-printed" >&2
    elif [[ -f "$state_path" || ( -n "$pending_path" && -f "$pending_path" ) ]]; then
        echo "acceptance_state=preserved tenant=not-closed secrets=not-printed" >&2
        echo "close it with: run-live-acceptance.sh --cleanup CA_CERT" >&2
    fi
}

# RAY-1152: on a failed exit, close this run's tenant once, unless a close was
# already attempted. A tenant is known from the private state or, before that
# exists, from the pending-tenant record. Sets the global tenant_close.
acceptance_close_on_exit() {
    local exit_status="$1"
    local state_path="$2"
    local pending_path="$3"
    shift 3
    if [[ "$exit_status" -ne 0 && "$tenant_close" == "not-attempted" ]] \
        && [[ -f "$state_path" || -f "$pending_path" ]]; then
        if "$@"; then
            tenant_close="closed"
        else
            tenant_close="failed"
        fi
    fi
}

# RAY-1152: a pending-tenant record without private state means an earlier
# run left a tenant it could not close. A new run would overwrite the record.
acceptance_pending_blocks_run() {
    local state_path="$1"
    local pending_path="$2"
    [[ -f "$pending_path" && ! -f "$state_path" ]]
}

# RAY-1159: the tenant id in a pending-tenant record, for messages only.
acceptance_pending_tenant_id() {
    local pending_path="$1"
    local tenant_id=""
    if [[ -r "$pending_path" ]]; then
        tenant_id="$(sed -n 's/.*"tenant_id": *"\([0-9a-fA-F-]\{36\}\)".*/\1/p' "$pending_path" | head -n 1)"
    fi
    printf '%s\n' "${tenant_id:-unreadable}"
}

# RAY-1159: one acceptance run or --cleanup at a time. Holds an exclusive,
# non-blocking flock on file descriptor 9 until the script exits.
acceptance_lock() {
    local lock_path="$1"
    if ! command -v flock >/dev/null 2>&1; then
        echo "flock (util-linux) is not installed; cannot take the run lock $lock_path" >&2
        return 1
    fi
    # The acceptance directory belongs to the service user; never follow a link.
    if [[ -L "$lock_path" ]]; then
        echo "refusing the run lock: $lock_path is a symbolic link" >&2
        return 1
    fi
    if ! exec 9>>"$lock_path"; then
        echo "cannot open the run lock $lock_path" >&2
        return 1
    fi
    if ! flock -n 9; then
        echo "another run-live-acceptance.sh is running (lock $lock_path); try again when it has finished" >&2
        return 1
    fi
}

acceptance_phase() {
    local state_path="$1"
    local restart_path="$2"
    if [[ ! -f "$state_path" ]]; then
        echo "before-restart"
    elif [[ ! -f "$restart_path" ]]; then
        echo "restart-required"
    else
        echo "after-restart"
    fi
}

acceptance_public_junit_path() {
    local redacted_output="$1"
    printf '%s-postgres.xml\n' "${redacted_output%.json}"
}

acceptance_public_oss_path() {
    local redacted_output="$1"
    printf '%s-oss.json\n' "${redacted_output%.json}"
}

main() {
if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    echo "run-live-acceptance.sh must run as root" >&2
    exit 2
fi
cleanup_only=0
if [[ "${1:-}" == "--cleanup" ]]; then
    cleanup_only=1
    shift
    if [[ "$#" -ne 1 || ! -f "$1" ]]; then
        echo "usage: run-live-acceptance.sh --cleanup CA_CERT" >&2
        exit 2
    fi
    set -- "$1" /dev/null
fi
if [[ "$#" -ne 2 || ! -f "$1" ]]; then
    echo "usage: run-live-acceptance.sh CA_CERT REDACTED_OUTPUT" >&2
    echo "       run-live-acceptance.sh --cleanup CA_CERT" >&2
    exit 2
fi

ca_cert="$1"
redacted_output="$2"
public_junit_file="$(acceptance_public_junit_path "$redacted_output")"
public_oss_file="$(acceptance_public_oss_path "$redacted_output")"
service_user="feetforceplate"
app_root="/opt/feetforceplate/app"
acceptance_root="/var/lib/feetforceplate/acceptance"
state_file="$acceptance_root/private-state.json"
pending_file="$acceptance_root/pending-tenant.json"
restart_marker="$acceptance_root/restart-complete"
evidence_file="$acceptance_root/aliyun-seed-summary.json"
junit_file="$acceptance_root/postgres-role-parity.xml"
oss_evidence_file="$acceptance_root/aliyun-oss-summary.json"
env_file="/etc/feetforceplate/seed.env"
# RAY-1029: every Python step runs from this private venv (runtime lock plus the
# acceptance group, synced offline from the shared uv cache); the runtime venv the
# API runs from is never synced or extended here.
acceptance_venv="$acceptance_root/venv"

install -d -o "$service_user" -g "$service_user" -m 0700 "$acceptance_root"
# RAY-1159: lock before the exit trap exists and before touching the venv, so a
# refused second run neither removes the running one's venv nor closes its tenant.
# Commands run as the service user get 9>&- so none of them inherits the lock.
acceptance_lock "$acceptance_root/.run.lock" || exit 2
rm -rf -- "$acceptance_venv"
# RAY-1152: every tenant this script creates is CLOSED before it exits. A
# failure inside before-restart is closed by the Python phase itself; any
# later failure is closed here, once, from the private state.
tenant_close="not-attempted"
cleanup() {
    local exit_status="$?"
    acceptance_close_on_exit "$exit_status" "$state_file" "$pending_file" \
        run_seed_python cleanup
    acceptance_cleanup "$exit_status" "$state_file" "$restart_marker" \
        "$acceptance_venv" "$tenant_close" "$pending_file"
}
trap cleanup EXIT

run_seed_python() {
    local phase="$1"
    runuser -u "$service_user" -- bash -c '
        set -euo pipefail
        cd /opt/feetforceplate/app
        export FEETFORCEPLATE_VENV=/var/lib/feetforceplate/acceptance/venv
        export FEETFORCEPLATE_VENV_SYNC=1
        export FEETFORCEPLATE_ACCEPTANCE=1
        export XDG_CACHE_HOME=/var/lib/feetforceplate/runtime/cache
        set -a
        source /etc/feetforceplate/seed.env
        set +a
        exec ./deploy/aliyun/seed/venv-python.sh scripts/verify_seed_live.py \
            --phase "$1" \
            --base-url "$FEETFORCEPLATE_PUBLIC_BASE_URL" \
            --ca-file "$2" \
            --state "$3" \
            --evidence "$4"
    ' bash "$phase" "$ca_cert" "$state_file" "$evidence_file" 9>&-
}

if [[ "$cleanup_only" -eq 1 ]]; then
    if [[ ! -f "$state_file" && ! -f "$pending_file" ]]; then
        echo "no acceptance state: nothing to close" >&2
        exit 0
    fi
    tenant_close="failed"
    run_seed_python cleanup
    tenant_close="closed"
    rm -f -- "$state_file" "$restart_marker" "$pending_file"
    echo "acceptance_state=discarded tenant=closed secrets=not-printed"
    exit 0
fi

if acceptance_pending_blocks_run "$state_file" "$pending_file"; then
    echo "an earlier acceptance tenant (tenant_id=$(acceptance_pending_tenant_id "$pending_file")) is still open" >&2
    # The exit trap prints the --cleanup command.
    # Not closed by this run: the exit trap leaves it to --cleanup.
    tenant_close="failed"
    exit 2
fi

phase="$(acceptance_phase "$state_file" "$restart_marker")"
if [[ "$phase" == "before-restart" ]]; then
    run_seed_python before-restart
fi
if [[ "$phase" != "after-restart" ]]; then
    rm -f -- "$restart_marker"
    systemctl restart postgresql
    systemctl restart feetforceplate-seed

source "$env_file"
public_base_url="$FEETFORCEPLATE_PUBLIC_BASE_URL"
ready=0
for _attempt in $(seq 1 30); do
    if curl --silent --show-error --fail --cacert "$ca_cert" \
        "$public_base_url/health/ready" \
        >/dev/null; then
        ready=1
        break
    fi
    sleep 1
done
    if [[ "$ready" -ne 1 ]]; then
        echo "seed service did not recover after PostgreSQL and application restart" >&2
        exit 1
    fi
    install -o "$service_user" -g "$service_user" -m 0600 /dev/null "$restart_marker"
fi

run_seed_python after-restart
runuser -u "$service_user" -- bash -c '
    set -euo pipefail
    cd /opt/feetforceplate/app
    export FEETFORCEPLATE_VENV=/var/lib/feetforceplate/acceptance/venv
    export FEETFORCEPLATE_VENV_SYNC=1
    export FEETFORCEPLATE_ACCEPTANCE=1
    export XDG_CACHE_HOME=/var/lib/feetforceplate/runtime/cache
    set -a
    source /etc/feetforceplate/seed.env
    set +a
    exec ./deploy/aliyun/seed/venv-python.sh scripts/verify_aliyun_oss_live.py \
        --output "$1"
' bash "$oss_evidence_file" 9>&-
runuser -u "$service_user" -- bash -c '
    set -euo pipefail
    cd /opt/feetforceplate/app
    export FEETFORCEPLATE_VENV=/var/lib/feetforceplate/acceptance/venv
    export FEETFORCEPLATE_VENV_SYNC=1
    export FEETFORCEPLATE_ACCEPTANCE=1
    export XDG_CACHE_HOME=/var/lib/feetforceplate/runtime/cache
    set -a
    source /etc/feetforceplate/seed.env
    set +a
    export FEETFORCEPLATE_TEST_TENANT_DSN="$FEETFORCEPLATE_TENANT_DSN"
    export FEETFORCEPLATE_TEST_ACTIVATION_DSN="$FEETFORCEPLATE_ACTIVATION_DSN"
    export FEETFORCEPLATE_TEST_PLATFORM_DSN="$FEETFORCEPLATE_PLATFORM_DSN"
    export PYTEST_DISABLE_PLUGIN_AUTOLOAD=1
    exec ./deploy/aliyun/seed/venv-python.sh -m pytest \
        tests/test_ffp_postgres_access_repository.py \
        --deselect tests/test_ffp_postgres_access_repository.py::test_adapter_and_migration_encode_locking_routing_and_least_privilege \
        --junitxml "$1" -q
' bash "$junit_file" 9>&-

runuser -u "$service_user" -- bash -c '
    export FEETFORCEPLATE_VENV=/var/lib/feetforceplate/acceptance/venv
    export FEETFORCEPLATE_VENV_SYNC=1
    export FEETFORCEPLATE_ACCEPTANCE=1
    export XDG_CACHE_HOME=/var/lib/feetforceplate/runtime/cache
    cd /opt/feetforceplate/app
    "$1" - "$2" <<"PY"
import json
from pathlib import Path
path = Path(__import__("sys").argv[1])
value = json.loads(path.read_text())
value["postgres_role_parity_verified"] = True
path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")
PY
' bash "$app_root/deploy/aliyun/seed/venv-python.sh" "$evidence_file" 9>&-

tenant_close="failed"
run_seed_python cleanup
tenant_close="closed"

systemctl start feetforceplate-backup.service
install -D -o "${SUDO_USER:-root}" -g "${SUDO_USER:-root}" -m 0644 \
    "$evidence_file" "$redacted_output"
install -D -o "${SUDO_USER:-root}" -g "${SUDO_USER:-root}" -m 0644 \
    "$junit_file" "$public_junit_file"
install -D -o "${SUDO_USER:-root}" -g "${SUDO_USER:-root}" -m 0644 \
    "$oss_evidence_file" "$public_oss_file"
printf 'live_acceptance=passed tenant=closed evidence=%s postgres_junit=%s oss_evidence=%s secrets=not-printed\n' \
    "$redacted_output" "$public_junit_file" "$public_oss_file"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
