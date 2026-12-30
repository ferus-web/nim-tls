## Routines to construct `Extension`(s)
##
## Copyright (C) 2026 Trayambak Rai (xtrayambak@disroot.org)
import pkg/tls/types

func supportedVersions*(versions: openArray[TLSVersion]): Extension =
  assert(
    versions.len < cast[int64](uint8.high),
    "Cannot have more than 256 supported TLS versions!",
  )

  let versionsSize = sizeof(uint16) * versions.len
  var data = newSeqOfCap[uint8](sizeof(uint8) + versionsSize)
  data &= cast[uint8](versionsSize)

  for ver in versions:
    let ver = cast[uint16](ver)

    data &= cast[uint8](ver shr 8'u16)
    data &= cast[uint8](ver and 0xFF'u16)

  Extension(kind: ExtensionKind.SupportedVersions, data: ensureMove(data))

func signatureAlgorithms*(schemes: openArray[SignatureScheme]): Extension =
  assert(
    schemes.len < cast[int64](uint16.high),
    "Cannot have more than 65536 signature schemes!",
  )

  let schemesSize = sizeof(uint16) * schemes.len
  var data = newSeqOfCap[uint8](sizeof(uint16) + schemesSize)
  data &= cast[uint8](cast[uint16](schemesSize) shr 8'u16)
  data &= cast[uint8](cast[uint16](schemesSize) and 0xFF'u16)

  for scheme in schemes:
    let scheme = cast[uint16](scheme)

    data &= cast[uint8](scheme shr 8'u16)
    data &= cast[uint8](scheme and 0xFF'u16)

  Extension(kind: ExtensionKind.SignatureAlgorithms, data: ensureMove(data))

func supportedGroups*(groups: openArray[NamedGroup]): Extension =
  assert(
    groups.len < cast[int64](uint16.high), "Cannot have more than 65536 named groups!"
  )

  let groupsSize = sizeof(uint16) * groups.len
  var data = newSeqOfCap[uint8](sizeof(uint16) + groupsSize)
  data &= cast[uint8](cast[uint16](groupsSize) shr 8'u16)
  data &= cast[uint8](cast[uint16](groupsSize) and 0xFF'u16)

  for group in groups:
    let group = cast[uint16](group)

    data &= cast[uint8](group shr 8'u16)
    data &= cast[uint8](group and 0xFF'u16)

  Extension(kind: ExtensionKind.SupportedGroups, data: ensureMove(data))

func keyShare*(entries: openArray[KeyShareEntry]): Extension =
  assert(
    entries.len < cast[int64](uint16.high),
    "Cannot have more than 65536 key share entries!",
  )

  var data = newSeq[uint8](sizeof(uint16)) # TODO: Maybe prealloc a little per entry?
  for entry in entries:
    assert(entry.keyExchange.len < cast[int64](uint16.high))
    let
      group = cast[uint16](entry.group)
      keySize = cast[uint16](entry.keyExchange.len)

    data &= cast[uint8](group shr 8'u16)
    data &= cast[uint8](group and 0xFF'u16)

    data &= cast[uint8](keySize shr 8'u16)
    data &= cast[uint8](keySize and 0xFF'u16)

    data &= entry.keyExchange

  let entriesSize = data.len - sizeof(uint16)
  assert(entriesSize < cast[int64](uint16.high))

  data[0] = cast[uint8](cast[uint16](entriesSize) shr 8'u16)
  data[1] = cast[uint8](cast[uint16](entriesSize) and 0xFF'u16)

  Extension(kind: ExtensionKind.KeyShare, data: ensureMove(data))
