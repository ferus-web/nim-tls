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
