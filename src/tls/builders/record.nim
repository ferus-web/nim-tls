## Routines to emit the TLS record for framing
##
## Copyright (C) 2026 Trayambak Rai (xtrayambak@disroot.org)
import pkg/tls/[buffer, types]

func prepareRecord*(
    buffer: var Buffer, kind: ContentKind, legacyRecordVersion: ProtocolVersion
): Index =
  buffer.writeU8(cast[uint8](kind))
  buffer.writeU16(cast[uint16](legacyRecordVersion))

  let pos = buffer.len
  buffer.writeU16(0'u16)

  pos

func finalizeRecord*(buffer: var Buffer, at: Index) =
  let fragmentSize = cast[uint64](buffer.len) - (cast[uint64](at) + 2'u64)
  buffer.writeU16At(at, cast[uint16](fragmentSize))
