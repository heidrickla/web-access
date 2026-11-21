#!/usr/bin/env bash
# Compiles each permit construction outside its owner and requires the compiler to refuse it.
set -u
status=0
for guard in "guard-fixed-permit guard_fixed_permit.rs E0423" \
             "guard-slot guard_slot.rs E0061" \
             "guard-flight-permit guard_flight_permit.rs E0061" \
             "guard-fixed-acquire guard_fixed_acquire.rs E0061" \
             "guard-fixed-allowance guard_fixed_allowance.rs E0603" \
             "guard-slot-owner guard_slot_owner.rs E0451" \
             "guard-flight-owner guard_flight_owner.rs E0451" \
             "guard-fixed-owner guard_fixed_owner.rs E0451" \
             "guard-startup-fixed-owner guard_startup_fixed_owner.rs E0451" \
             "guard-directory-fixed-owner guard_directory_fixed_owner.rs E0451" \
             "guard-main-fixed-owner guard_main_fixed_owner.rs E0451" \
             "guard-socket-new guard_socket_new.rs E0624" \
             "guard-socket-raw-write guard_socket_raw_write.rs E0599"; do
  set -- $guard
  if output=$(cargo check --offline --locked -j 2 --features "$1" 2>&1); then
    echo "$1: unguarded (it compiled)"
    status=1
  elif grep -q "$3" <<<"$output" && grep -q "$2" <<<"$output"; then
    echo "$1: guarded"
  else
    echo "$1: unguarded (another error)"
    tail -c 5000 <<<"$output"
    status=1
  fi
done
exit $status
