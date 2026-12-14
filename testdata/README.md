# Test vectors

From noiseshell_go `main`, commit `28e2379af0cfec9d142043c06efeb580bfe0b678570d4fe4ad7c7b89584f9a18`.
`handshake.json`, `keyfile_vectors.json`, `channel.json` and `filemode_vectors.json` are copied unchanged; the first two were
last changed there by `1a77de491ccc` (2026-12-09), which only moved them. `frames.json` is printed
there.

| File | Source | Read by |
|---|---|---|
| `handshake.json` | `noise/testdata/handshake.json` | `Tests/Vectors.lean`: the two `XX` transcripts message for message, their handshake hashes, `k1`, `k2` and stream keys; the `pqXX` entry's static public keys from their 96-byte seeds and its prologue |
| `keyfile_vectors.json` | `keyfile/testdata/vectors.json` | `Tests/Vectors.lean`: the `x25519` and `MLKEM768-X25519` key files byte for byte from their private key, salt and nonce, their fingerprints, and opening them |
| `frames.json` | printed by `interop/go/framevectors` (Go's `frame.Marshal`, `channel.EncodeRequest` and `noise.HelloPayloads`; a copy of noiseshell_rust's) run in that checkout; the same bytes as noiseshell_rust's `testdata/frames.json` | `Tests/Vectors.lean`: every frame kind, every session request body and two hellos encode as Go's and decode back |
| `channel.json` | `testdata/interop/channel.json`, copied unchanged (last changed there by `004cf834e8e6`, 2026-12-10); the same bytes as noiseshell_rust's `testdata/interop/channel.json` | `Tests/ChannelVectors.lean`: 17 of its 19 frame sequences replayed against `Mux.Core`; the two `serve_session` ones are not replayed yet |
| `filemode_vectors.json` | `filemode/testdata/vectors.json`, copied unchanged (last changed there by `f7b63a6`, 2026-12-09); the same bytes as noiseshell_rust's `testdata/filemode_vectors.json` | `Tests/FileModeVectors.lean`: all 13 file mode frames (the hello, requests, replies with attributes and entries, an error and the empty success) rebuilt byte for byte from Go's values, and decoded back |

`interop/vectors.sh <noiseshell_go checkout>` compares these files with the checkout's, running
`interop/go/framevectors` there for `frames.json`.
`Tests/Vectors.lean` also checks the fixed vectors the spec prints (the hello, frame and request
body encodings of sections 2 and 4, the stream key of section 3, the protocol strings of
`protocol/instance_test.go`) and the HChaCha20 and XChaCha20-Poly1305 vectors of
draft-irtf-cfrg-xchacha-03.
