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

var pub: array[32, uint8]
arc4random_buf(pub[0].addr, 32)

let params = &newClientHelloParams(
  random = move(r),
  legacySessionId = @[],
  cipherSuites = @[AES128_GCM_SHA256, Chacha20_Poly1305_SHA256],
  legacyCompressionMethods = @[0'u8],
  extensions = @[
    supportedVersions([TLSVersion.TLS1_3]),
    signatureAlgorithms(
      [
        SignatureScheme.ED25519, SignatureScheme.RSA_PSS_RSAE_SHA256,
        SignatureScheme.ECDSA_SECP256R1_SHA256,
      ]
    ),
    supportedGroups([NamedGroup.X25519, NamedGroup.SEC_P256_R1]),
    keyShare([x25519(publicKey = pub)]),
  ],
)

let length = &b.buildClientHello(params)
b.finalizeHandshake(p, u24(length))

b.finalizeRecord(rec)

echo hexPrint(cast[string](b))

let sock = newSocket(AF_INET, SOCK_STREAM)
sock.connect("localhost", Port(4433))
sock.send(cast[string](b))
