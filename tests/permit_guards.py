"""Compile each permit construction outside its owner and require a visibility error."""

import os
import subprocess
import sys

GUARDS = (
    ("guard-fixed-permit", "guard_fixed_permit.rs", "E0423"),
    ("guard-slot", "guard_slot.rs", "E0061"),
    ("guard-flight-permit", "guard_flight_permit.rs", "E0061"),
)


def main():
    passed = True
    for feature, source, diagnostic in GUARDS:
        result = subprocess.run(
            ["cargo", "check", "--offline", "--locked", "-j", "2", "--features", feature],
            capture_output=True,
            text=True,
            env={**os.environ, "CARGO_BUILD_JOBS": "2"},
        )
        output = result.stdout + result.stderr
        guarded = result.returncode != 0 and diagnostic in output and source in output
        print(f"{feature}: {'guarded' if guarded else 'unguarded'}", flush=True)
        if not guarded:
            print(output[-5000:])
            passed = False
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
