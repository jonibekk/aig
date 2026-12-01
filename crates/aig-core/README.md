# aig-core

The detection engine of [aig](https://github.com/jonibekk/aig): finds personal, financial and development secrets in text and in request bodies (JSON, forms, protobuf, Connect/gRPC, Gemini WebChannel) and replaces them with stable tags.

```rust
use aig_core::guard::{Guard, Stats};

let guard = Guard::new(b"your-hmac-key".to_vec());
let mut stats = Stats::new();
let masked = guard.redact_str("call +998 90 123 45 67", &mut stats);
assert!(masked.unwrap().starts_with("call [PHONE_"));
```

Most people want the `aig` command instead: `cargo install aig-cli`, then `aig install`. See the [main README](https://github.com/jonibekk/aig).

Licensed under AGPL-3.0-only.
