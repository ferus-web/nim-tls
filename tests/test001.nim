import std/net
import pkg/flatty/hexprint
import pkg/tls, pkg/tls/builders/[handshake, client_hello, record]
import pkg/shakar

proc arc4random_buf(buf: ptr uint8, n: uint64) {.importc, header: "<stdlib.h>".}
  # NOTE: This isn't portable. As far as I'm aware only Bionic/glibc/BSDs have this and not Windows.

var b: Buffer
let rec = b.prepareRecord(ContentKind.Handshake, ProtocolVersion(0x0301))
let p = b.prepareHandshake(HandshakeKind.ClientHello)

var r: Random
arc4random_buf(r[0].addr, 32)

let params = &newClientHelloParams(
  random = move(r),
  legacySessionId = @[],
  cipherSuites = @[AES128_GCM_SHA256, Chacha20_Poly1305_SHA256],
  legacyCompressionMethods = @[0'u8],
  extensions = @[
    Extension(
      kind: ExtensionKind.SupportedVersions,
      data: @[0x02'u8, 0x03'u8, 0x04'u8] #[ len=2; 0x0304 (TLS v1.3) ]#
      ,
    )
  ],
)

let length = &b.buildClientHello(params)
b.finalizeHandshake(p, u24(length))

b.finalizeRecord(rec)

echo hexPrint(cast[string](b))

let sock = newSocket(AF_INET, SOCK_STREAM)
sock.connect("localhost", Port(4433))

sock.send(cast[string](b))
