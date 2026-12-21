# OZMARO01 read-only resource provider

Optional standalone Rust adapter over `ozmapack-boot` (`deflate` enabled). It
opens an OZMARO01 image using a trusted header SHA-256 pin supplied by the
host, resolves a name/representation at the current or requested pinned
generation, then copies bounded byte ranges from verified decoded blocks.

The `Device` implementation is responsible for stable, exact positional reads
and host authorization. This adapter grants no authority itself. It exposes no
write, mutation, or execution operations. Header, index, block bounds and
integrity failures are returned as errors; callers must discard output on a
failed range operation. Scratch and block buffers are caller-owned and at most
64 KiB; large ranges are processed incrementally. The `Origin` adapter implements
OzmaFS `ReadOnlyObjectOrigin` with an explicit host mapping of content digests
to resource, representation and generation. Use `fetch_verified_object` for
the final digest check. Its whole-object limit is 16 MiB. Larger resources
use `PinnedResource::read_range`. This optional adapter does not register a
daemon service. It accepts raw, inline and zlib blocks.

Place ozma-sdk at revision `da8cbaaf1759a17d14671a5160adaf14777b2728`
next to this OzmaOS checkout. From OzmaOS run:

```sh
cargo test --locked --manifest-path sdk/ozmaro01/Cargo.toml
cargo run --locked --manifest-path sdk/ozmaro01/Cargo.toml --example read -- IMAGE HEADER_PIN RESOURCE_ID CONTENT_SHA256
```
