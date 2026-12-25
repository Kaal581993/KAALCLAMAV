# Contributing to KAALCLAMAV

Thank you for helping make **KAALCLAMAV** faster, safer, and cross-platform!

## Code Style & Hardening Rules

- Core engine and platform adapters are written in **C17** (`-std=c17 -Wall -Wextra -Wpedantic -Wformat=2 -Wshadow -Wstrict-prototypes`).
- Format C/C++ files with `.clang-format` (`clang-format -i ...`).
- Never suppress errors silently; unavailable privileges or kernel interfaces must emit a structured `KC_GAP` diagnostic rather than claiming a clean host.
- All file operations on untrusted paths must guard against symlinks (`O_NOFOLLOW`) and TOCTOU races (`fstat` before/after).

## Running Tests & Sanitizers

```sh
cmake -B build -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build build -j
ctest --test-dir build --output-on-failure

# Run AddressSanitizer + UndefinedBehaviorSanitizer
make sanitize
```

## Contributing New Rules or Platform Adapters

- **YARA Rules**: Add `.yar` files under `rules/` with `meta` (`category`, `severity`, `description`) and avoid overly broad strings that trigger false positives on benign developer tools.
- **NDJSON IOCs**: Append verified, country-agnostic indicators to `rules/default_iocs.ndjson`.
- **Platform Adapters**: Implement the `include/kaal_platform.h` interface under `src/platform/<os>/`.
