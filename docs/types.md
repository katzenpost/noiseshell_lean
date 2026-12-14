# Laws in types

The protocol's rules are in its types, so a program that breaks one does not compile:

- `Msg s` is a message side `s` sends; each side seals only its own and decodes only its peer's.
  Every field is bounded by its type (`Bytes16`, `Chunk`), so `Msg.codec` and `Frame.codec`
  carry their round trip with no condition on the message.
- `Handshake s n` is a handshake after `n` messages; writing or reading needs a proof that it is
  that side's turn. The peer's key is checked when it arrives and kept as an `Accepted` key, and
  only a finished `Established` handshake gives the `Sender` and `Receiver` that seal messages.
- `Server.Action p q` and `Client.Action p q` exist only for legal transitions between phases.
- Keys, seeds and pins are vectors of their schemes' sizes.

`Tests/Rejects.lean` holds programs that must not compile, with their errors, and
`Tests/Axioms.lean` the axioms of the main results; building the tests checks both.
`scripts/check-axioms.sh` (`make axioms`) checks that no theorem in a `Noisesh` module depends on
an axiom beyond Lean's own.

These laws are about this implementation's earlier protocol, which `noisesh` and `noiseshd` no
longer speak; its modules stay, with their tests, until QUIC is on the spec too. The spec's
layers (noiseshell_go's
[docs/spec](https://github.com/katzenpost/noiseshell_go/blob/main/docs/spec/README.md)) will get
theirs.
