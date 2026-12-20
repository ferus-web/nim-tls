## ClientHello builder routines
##
## Copyright (C) 2026 Trayambak Rai (xtrayambak@disroot.org)
# scientists reveal the hi
import pkg/tls/[buffer, types]
import pkg/results

func newClientHelloParams*(
    legacyVersion: ProtocolVersion = cast[ProtocolVersion](0x0303), ## default: 0x0303 (TLS v1.2)
    random: Random,
    legacySessionId: seq[uint8],
    cipherSuites: seq[CipherSuite],
    legacyCompressionMethods: seq[uint8],
    extensions: seq[Extension],
): Result[ClientHello, string] {.inline, raises: [].} =
  # TODO: Validation

  ok(
    ClientHello(
      legacyVersion: legacyVersion,
      random: random,
      legacySessionId: legacySessionId,
      cipherSuites: cipherSuites,
      legacyCompressionMethods: legacyCompressionMethods,
      extensions: extensions,
    )
  )

func buildClientHello*(
    buffer: var Buffer, params: ClientHello
): Result[uint32, string] =
  ## https://www.rfc-editor.org/info/rfc9846/#section-4.2.2

  let start = cast[uint32](buffer.len)

  buffer.writeU16(cast[uint16](params.legacyVersion))
  buffer.write(params.random)
  buffer.writePrefixedWithSize(uint8, params.legacySessionId)

  buffer.writeU16(cast[uint16](params.cipherSuites.len * sizeof(CipherSuite)))
  for suite in params.cipherSuites:
    buffer.write(suite)

  buffer.writePrefixedWithSize(uint8, params.legacyCompressionMethods)

  let
    extensionsLenIndex = buffer.reserve(cast[uint64](sizeof(uint16)))
    extStart = buffer.len

  for extension in params.extensions:
    buffer.writeU16(cast[uint16](extension.kind))
    buffer.writeU16(cast[uint16](extension.data.len))
    buffer.write(extension.data)

  buffer.writeU16At(
    extensionsLenIndex, cast[uint16](cast[uint64](buffer.len) - cast[uint64](extStart))
  )

  ok(cast[uint32](buffer.len) - start)
