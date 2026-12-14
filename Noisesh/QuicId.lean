/-
SPDX-FileCopyrightText: Copyright (C) 2026 David Stainton
SPDX-License-Identifier: AGPL-3.0-only
-/

import Noisesh.Keys
import LeanTLS.X509
import LeanTLS.KeySchedule

/-! # A host's QUIC identity

QUIC's TLS handshake authenticates the server with ML-DSA-65. The signing key seed is derived from
the host key seed, so one key file holds both identities:
`ξ = BLAKE2s(key = host seed, "huh/1 quic mldsa65")`. Clients pin the SHA-256 of the key's
SubjectPublicKeyInfo, which stays the same as the certificate is reissued. -/

namespace Noisesh.QuicId

open Cryptlib.Util.Bytes (ofVector)

def signingSeed (hostSeed : Seed) : Vector UInt8 32 :=
  Cryptlib.Primitives.Hash.Blake2s.hashKeyed (ofVector hostSeed) "huh/1 quic mldsa65".toUTF8

def publicKey (hostSeed : Seed) : ByteArray :=
  match LeanTLS.Handshake.Scheme.mldsa65.authKey (signingSeed hostSeed) with
  | .mldsa65 key => key
  | .ed25519 key => ofVector key

def pin (hostSeed : Seed) : Pin :=
  LeanTLS.KeySchedule.H.hash (LeanTLS.X509.mldsa65Spki (publicKey hostSeed))

end Noisesh.QuicId
