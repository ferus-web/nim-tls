## Routines to parse a ServerHello
##
## Copyright (C) 2026 Trayambak Rai (xtrayambak@disroot.org)
import pkg/tls/[buffer, types]
import pkg/[shakar, results]

func parseServerHello*(buffer: var Buffer): Result[ServerHello, string] =
  var random: Random

  let
    legacyVersionOpt = buffer.readU16()
    randomOpt = buffer.read(random, 32)
    legacySessionIdEcho = buffer.readPrefixedWithSize(uint8, uint8)
    cipherSuite = buffer.readU16()
    legacyCompressionMethod = buffer.readU8()

  debugecho legacyVersionOpt
  debugecho randomopt
  debugecho legacySessionIdEcho
  debugecho ciphersuite
  debugecho legacycompressionmethod

  assert off
