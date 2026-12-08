# idevance-sem-protocol

Canonical Rust wire models for the Idevance Platform–SEM execution protocol.

This crate is the service-owned contract boundary for the Platform ↔ SEM integration. It contains protocol data types and serialization models only; it does not provide an HTTP client, transport, persistence, or execution runtime.

The supported client SDK is maintained in the [Idevance/ai-pm](https://github.com/Idevance/ai-pm) Cargo workspace as `idevance-sem-sdk`.

## Usage

```toml
[dependencies]
idevance-sem-protocol = "0.1.0"
```

## Ownership

- Canonical source: [Idevance/sem](https://github.com/Idevance/sem)
- API/client integration: [Idevance/ai-pm](https://github.com/Idevance/ai-pm)
- License: MIT
