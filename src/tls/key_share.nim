## Routines for different key-share algorithms
##
## Copyright (C) 2026 Trayambak Rai (xtrayambak@disroot.org)
import pkg/tls/types

func x25519*(publicKey: array[32, uint8]): KeyShareEntry =
  var entry: KeyShareEntry
  entry.group = NamedGroup.X25519
  entry.keyExchange = newSeq[uint8](32)
  copyMem(entry.keyExchange[0].addr, publicKey[0].unsafeAddr, 32)

  ensureMove(entry)
