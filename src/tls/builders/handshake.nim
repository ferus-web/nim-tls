## Routines to handle the handshake header
##
## Copyright (C) 2026 Trayambak Rai (xtrayambak@disroot.org)
import pkg/tls/[buffer, types]

func prepareHandshake*(buffer: var Buffer, kind: HandshakeKind): Index =
  buffer.writeU8(cast[uint8](kind))

  let pos = buffer.len
  buffer.writeU24(u24(0))

  pos

func finalizeHandshake*(buffer: var Buffer, at: Index, length: uint24) =
  buffer.writeU24At(at, length)
