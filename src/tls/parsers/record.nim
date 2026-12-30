## Routine to parse TLS records
##
## Copyright (C) 2026 Trayambak Rai (xtrayambak@disroot.org)
import pkg/tls/[buffer, types]
import pkg/[results, shakar]

func parseRecord*(buffer: var Buffer): Result[Record, string] =
  if cast[uint64](buffer.len) < 5'u64:
    return err("Buffer must have 5 bytes to parse Record")

  let
    contentKindOpt = buffer.readU8()
    legacyRecordVersionOpt = buffer.readU16()
    fragmentSizeOpt = buffer.readU16()

  if !contentKindOpt:
    return err("Cannot decode content-type for Record parsing")

  if !legacyRecordVersionOpt:
    return err("Cannot decode legacy-record-version for Record parsing")

  if !fragmentSizeOpt:
    return err("Cannot decode fragment-size for Record parsing")

  let
    contentKind = &contentKindOpt
    legacyRecordVersion = &legacyRecordVersionOpt
    fragmentSize = &fragmentSizeOpt

  if cast[ContentKind](contentKind) notin {
    ContentKind.Invalid, ContentKind.ChangeCipherSpec, ContentKind.Alert,
    ContentKind.Handshake, ContentKind.ApplicationData,
  }:
    return err("")

  ok(
    Record(
      kind: ContentKind(contentKind),
      legacyRecordVersion: cast[ProtocolVersion](legacyRecordVersion),
      fragmentSize: fragmentSize,
    )
  )
