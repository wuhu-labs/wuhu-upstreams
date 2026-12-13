# wuhu-upstreams

Pinned upstream build recipes and prebuilt dependencies for Wuhu. Each folder is one upstream: a build script, its pin and a `PROVENANCE.md`; its workflow builds the artifacts, and a tag `<upstream>/<version>` releases them with the exact upstream source.

- [`tailcat/`](tailcat): static archives of libtailcat, the C ABI of tailscale/tailcat, for Apple platforms and x86_64 Linux.
- [`iroh/`](iroh): `wuhu_iroh`, Wuhu's C ABI over iroh and its embedded relay; built and tested here, shipped inside loro-upstreams' `rust-ffi` library.
- [`net/`](net): `wuhu_net`, Wuhu's C ABI over hyper, rustls and tungstenite (HTTP client and server, WebSockets, byte streams, listeners, UDP); built and tested here, shipped inside loro-upstreams' `rust-ffi` library.
- [`crypto/`](crypto): `wuhu_crypto`, Wuhu's C ABI over ring, p256, sha2 and rcgen (SHA-256, HMAC-SHA256, Ed25519, ECDSA over P-256, random bytes, TLS identities); built and tested here, shipped inside loro-upstreams' `rust-ffi` library.
