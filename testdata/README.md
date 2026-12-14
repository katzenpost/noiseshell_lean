# Test vectors

Copied unchanged from noiseshell_go `main`, commit
`28e2379af0cfec9d142043c06efeb580bfe0b678570d4fe4ad7c7b89584f9a18`. Both files were last changed
there by `1a77de491ccc` (2026-12-09), which only moved them.

| File | Source | Read by |
|---|---|---|
| `handshake.json` | `noise/testdata/handshake.json` | `Tests/Vectors.lean`: the two `XX` transcripts message for message, their handshake hashes, `k1`, `k2` and stream keys; the `pqXX` entry's static public keys from their 96-byte seeds and its prologue |
| `keyfile_vectors.json` | `keyfile/testdata/vectors.json` | `Tests/Vectors.lean`: the `x25519` and `MLKEM768-X25519` key files byte for byte from their private key, salt and nonce, their fingerprints, and opening them |

`interop/vectors.sh <noiseshell_go checkout>` compares these files with the checkout's.
`Tests/Vectors.lean` also checks the fixed vectors the spec prints (the hello, frame and request
body encodings of sections 2 and 4, the stream key of section 3, the protocol strings of
`protocol/instance_test.go`) and the HChaCha20 and XChaCha20-Poly1305 vectors of
draft-irtf-cfrg-xchacha-03.
