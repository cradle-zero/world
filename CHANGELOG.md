# Changelog

All notable changes to the `cradle-zero/world` validator and Construct rules are recorded in this file.

## Unreleased

### Added / Changed

- **`cz-validate` (Construct ABI v1):** Exported global names are now capped at `64` UTF-8 bytes (`MAX_EXPORT_GLOBAL_NAME_BYTES`). Modules whose global export names exceed `64` bytes are rejected at static validation time so Construct state serialization bounds are enforced consistently before submission. Host calls in `cz_v1` remain unchanged.
