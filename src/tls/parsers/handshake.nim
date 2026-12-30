## Routines to parse the handshake header
##
## Copyright (C) 2026 Trayambak Rai (xtrayambak@disroot.org)
import pkg/tls/[buffer, types]
import pkg/[results, shakar]

func parseHandshake*(buffer: var Buffer): Result[Handshake, string] =
  let
    kindOpt = buffer.readU8()
    sizeOpt = buffer.readU24()

  if !kindOpt:
    return err("Cannot decode handshake-type from Handshake struct")

  if !sizeOpt:
    return err("Cannot decode size from Handshake struct")

  ok(Handshake(kind: HandshakeKind(&kindOpt), size: &sizeOpt))
