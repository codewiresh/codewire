# Fuzzing

`fuzz/` holds [cargo-fuzz](https://rust-fuzz.github.io/book/cargo-fuzz.html)
targets for the parsers that read bytes Codewire does not control.

| Target | Parser | Input comes from |
|---|---|---|
| `cli_arguments` | `cw run`/`cw exec` command boundary | the local caller's argument vector |
| `disco_message` | `codewire_tailnet::disco::Message::parse` | a peer, after the disco box opens |
| `udp_relay_packet` | `codewire_tailnet::udp_relay::decode_packet` | any host that can reach the UDP relay |
| `netstack_ipv4_tcp` | `codewire_netstack::parse_canonical_ipv4_tcp_packet`, `parse_initial_ipv4_tcp_syn`, `build_ipv4_tcp_refusal` | the guest |
| `netstack_dns_question` | `codewire_netstack::parse_ipv4_dns_question`, `build_ipv4_dns_response` | the guest |
| `ext4_scrub_tool_output` | `codewire_ext4_scrub`'s `dumpe2fs` and `debugfs` output parsers: `free_ranges`, `used_inodes`, `block_count`, `block_size`, `parse_extent` | a crafted filesystem on a restored Block volume, through e2fsprogs |
| `network_session_frame` | `codewire_network_session`'s `encoded_network_frame_len`, `NetworkSession::decode_frame`/`decode_packet`, and the hosted hello parsers `decode_prefix`, `body_len`, `decode_body`, `decode_answer` | the guest, before anything about its stream is trusted |
| `egress_front_door` | `codewire_egress_front_door`'s TLS ClientHello SNI parser (`read_client_hello`) and HTTP/1.1 & HTTP/2 host-binding/upgrade router (`route`) | the guest, on raw TCP before TLS and decrypted HTTP before credential injection |
| `credential_bridge_ingress` | `codewire_credential_bridge`'s HTTP request classifiers (`classify_http_request`, `classify_intercepted_request`) and `FrontDoorRouter` protobuf envelope/session router | the guest environment's HTTP requests and front-door bridge frames |
| `credential_bridge_stream_control` | `codewire_credential_bridge::upgraded_stream::StreamControl` (`deliver`, `credit`, `close`, `abort`) | upgraded WebSocket and streaming byte-channel frames across the credential bridge |
| `daemon_proto_wire_framing` | `codewire_daemon_proto` protobuf envelopes, SSH-agent codec, projection inventory, mesh-connect, attested binding token, browser/origin parsers | guest workloads and host/platform peers |
| `metal_cwufd02_chunk` | `codewire_metal_worker::uffd::ChunkManifest`, `validate_uffd_regions`, `uffd_packed::{unpack_nonzero_pages, decompress_zstd_bounded, decrypt_r2_chunk_v2}` | persisted snapshot storage, peer workers, and VMM handovers |
| `ram_blob_cwram02` | `codewire_local_vmm::pod_runtime::ram_blob::{RamBlobHeader, decrypt_ram_stream, RamBlobUploadGrant, validate_presigned_url}` | object storage and hibernate/checkpoint handoff inputs |

Each target asserts that its parser or preprocessor never panics, plus a
property of what it accepts, written in the target's header comment. The CLI
target preprocesses arguments without parsing or executing a command, loading
configuration or reading credentials.

## How it runs

`.github/workflows/fuzz.yml` runs every target for ten minutes a day on the
public GitHub mirror, and on manual dispatch. It keeps each target's corpus in
the GitHub Actions cache between runs. A crash fails the job and uploads the
crashing input as the `fuzz-artifacts-<target>` artifact. The private mirror
skips the job, and Forgejo CI does not build the targets: they need a nightly
toolchain.

`fuzz/Cargo.toml` is its own workspace, so the root workspace's builds and
checks never see it. The job copies the root `Cargo.lock` to
`fuzz/Cargo.lock` first, so every crate the targets share with Codewire
resolves to `main`'s version; only `libfuzzer-sys` and `arbitrary` are added.
`fuzz/Cargo.lock` is not committed.

## Run a target locally

```sh
rustup toolchain install nightly-2026-10-23 --profile minimal
cargo +nightly-2026-10-23 install cargo-fuzz --locked --version 0.13.2
cp Cargo.lock fuzz/Cargo.lock
cd fuzz
cargo +nightly-2026-10-23 fuzz run -O disco_message -- -max_total_time=60
```

To reproduce a crash from the job, download its artifact and pass the input
file: `cargo +nightly-2026-10-23 fuzz run -O <target> <file>`. Fix the parser,
then add the input as a regression test in the parser's crate.

## Add a target

Add `fuzz/fuzz_targets/<name>.rs` and a `[[bin]]` entry in `fuzz/Cargo.toml`,
and add `<name>` to the workflow's matrix; `scripts/ci/tests/test-fuzz-workflow.py`
fails until the two lists match. Fuzz a parser of untrusted input, and state in
the header comment where its input comes from and what the target asserts.
