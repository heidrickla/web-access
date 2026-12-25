#!/usr/bin/env bash
# Compiles each permit construction outside its owner and requires the compiler to refuse it.
# The snippets of one group share a compile, and each needs its own error in its own file. The
# compiler checks privacy (E0451) only in a crate without type errors, so those are a group apart.
set -u
status=0
check_group() {
  local guard name file code features=
  for guard in "$@"; do features+="${guard%% *},"; done
  local output
  output=$(cargo check --offline --locked --message-format short --features "${features%,}" 2>&1)
  for guard in "$@"; do
    read -r name file code <<<"$guard"
    if grep -Eq "[/\\]$file:[0-9]+:[0-9]+: error\[$code\]" <<<"$output"; then
      echo "$name: guarded"
    else
      echo "$name: unguarded (no $code in $file)"
      status=1
    fi
  done
  [ "$status" -eq 0 ] || tail -c 5000 <<<"$output"
}
check_group "guard-fixed-permit guard_fixed_permit.rs E0423" \
            "guard-slot guard_slot.rs E0061" \
            "guard-flight-permit guard_flight_permit.rs E0061" \
            "guard-fixed-acquire guard_fixed_acquire.rs E0061" \
            "guard-fixed-allowance guard_fixed_allowance.rs E0603" \
            "guard-socket-new guard_socket_new.rs E0624" \
            "guard-socket-raw-write guard_socket_raw_write.rs E0599"
check_group "guard-slot-owner guard_slot_owner.rs E0451" \
            "guard-flight-owner guard_flight_owner.rs E0451" \
            "guard-fixed-owner guard_fixed_owner.rs E0451" \
            "guard-startup-fixed-owner guard_startup_fixed_owner.rs E0451" \
            "guard-directory-fixed-owner guard_directory_fixed_owner.rs E0451" \
            "guard-main-fixed-owner guard_main_fixed_owner.rs E0451"
exit $status
