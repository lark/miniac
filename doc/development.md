# Development

## Build and test

```sh
cargo check
cargo test
cargo build --release
```

The release profile is tuned for binary size (`opt-level = "z"`, LTO,
`codegen-units = 1`, `panic = "abort"`, stripped symbols).

## Layout

| Path | Contents |
|---|---|
| `src/` | CAPWAP core, session handling, persistence, web plane |
| `src/vendor/` | RFC/H3C/TP-Link/Ruijie/Huawei framing, profiles and private elements |
| `src/web/` | Axum routes and embedded frontend |
| `doc/` | Protocol notes, settings coverage and certificate documentation |
