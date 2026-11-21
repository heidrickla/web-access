#!/usr/bin/env bash
# Compiles each permit construction outside its owner and requires the compiler to refuse it.
set -u
status=0
for guard in "guard-fixed-permit guard_fixed_permit.rs E0423" \
             "guard-slot guard_slot.rs E0061" \
             "guard-flight-permit guard_flight_permit.rs E0061"; do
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
