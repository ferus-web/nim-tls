## Types for different routines
##
## Copyright (C) 2026 Trayambak Rai (xtrayambak@disroot.org)
import pkg/tls/buffer

type
  ## Handshake Protocol structs
  ## https://www.rfc-editor.org/info/rfc9846/#section-4
  HandshakeKind* {.pure, size: sizeof(uint8).} = enum
    ClientHello = 1
    ServerHello = 2
    NewSessionTicket = 4
    EndOfEarlyData = 5
    EncryptedExtensions = 8
    Certificate = 11
    CertificateRequest = 13
    CertificateVerify = 15
    Finished = 20
    KeyUpdate = 24
    MessageHash = 254

  Handshake* = object
    kind*: HandshakeKind
    size*: uint24

type
  ## Extensions structs
  ## https://www.rfc-editor.org/info/rfc9846/#section-4.3
  ExtensionKind* {.pure, size: sizeof(uint16).} = enum
    ServerName = 0
    StatusRequest = 5
    SupportedGroups = 10
    SignatureAlgorithms = 13
    UseSrtp = 14
    Heartbeat = 15
    ApplicationLayerProtocolNegotiation = 16
    ClientCertificateType = 19
    ServerCertificateType = 20
    Padding = 21
    CompressCertificate = 27
    RecordSizeLimit = 28
    DelegatedCredential = 34
    SupportedEktCiphers = 39
    PreSharedKey = 41
    EarlyData = 42
    SupportedVersions = 43
    Cookie = 44
    PskKeyExchangeModes = 45
    CertificateAuthorities = 47
    OidFilters = 48
    PostHandshakeAuth = 49
    SignatureAlgorithmsCert = 50
    KeyShare = 51
    TransparencyInfo = 52
    ExternalIdHash = 55
    ExternalSessionId = 56
    QuicTransportParameters = 57
    TicketRequest = 58
    EchOuterExtensions = 64768
    EncryptedClientHello = 65037

  Extension* = object
    kind*: ExtensionKind
    data*: seq[uint8]

type
  ## Client Hello structs
  ## https://www.rfc-editor.org/info/rfc9846/#section-4.2.2
  ProtocolVersion* = distinct uint16 ## `uint16 ProtocolVersion;`

  Random* = array[32, uint8] ## `opaque Random[32];`

  CipherSuite* = array[2, uint8]
    ## `uint8 CipherSuite[2];`
    ## Cryptographic suite selector

  ClientHello* = object
    legacyVersion*: ProtocolVersion ## default: 0x0303 (TLS v1.2)
    random*: Random
    legacySessionId*: seq[uint8]
    cipherSuites*: seq[CipherSuite]
    legacyCompressionMethods*: seq[uint8]
    extensions*: seq[Extension]

type
  ## Record layer
  ## https://www.rfc-editor.org/info/rfc9846/#section-5.1
  ContentKind* {.pure, size: sizeof(uint8).} = enum
    Invalid = 0
    ChangeCipherSpec = 20
    Alert = 21
    Handshake = 22
    ApplicationData = 23

  Record* = object
    kind*: ContentKind
    legacyRecordVersion*: ProtocolVersion
    fragmentSize*: uint16

type
  ## Signature Algorithm Extension
  ## https://www.rfc-editor.org/info/rfc9846/#appendix-B.3.1.3
  SignatureScheme* {.pure, size: sizeof(uint16).} = enum
    RSA_PKCS1_SHA256 = 0x0401
    RSA_PKCS1_SHA384 = 0x0501
    RSA_PKCS1_SHA512 = 0x0601
    ECDSA_SECP256R1_SHA256 = 0x0403
    ECDSA_SECP384R1_SHA384 = 0x0503
    ECDSA_SECP512R1_SHA512 = 0x0603
    RSA_PSS_RSAE_SHA256 = 0x0804
    RSA_PSS_RSAE_SHA384 = 0x0805
    RSA_PSS_RSAE_SHA512 = 0x0806
    ED25519 = 0x0807
    ED448 = 0x0808
    RSA_PSS_PSS_SHA256 = 0x0809
    RSA_PSS_PSS_SHA384 = 0x080a
    RSA_PSS_PSS_SHA512 = 0x080b
    RSA_PKCS1_SHA1 = 0x0201
    ECDSA_SHA1 = 0x0203 # TODO: Reserved codepoints

  ## Supported Groups Extension
  ## https://www.rfc-editor.org/info/rfc9846/#appendix-B.3.1.4
  NamedGroup* {.pure, size: sizeof(uint16).} = enum
    Reserved = 0x0
    SEC_P256_R1 = 0x0017
    SEC_P384_R1 = 0x0018
    SEC_P521_R1 = 0x0019
    X25519 = 0x001D
    X448 = 0x001E
    FFDHE_2048 = 0x0100
    FFDHE_3072 = 0x0101
    FFDHE_4096 = 0x0102
    FFDHE_6144 = 0x0103
    FFDHE_8192 = 0x0104 # TODO: Reserved/obsolete ranges

type
  ## Key Share
  ## https://www.rfc-editor.org/info/rfc9846/#section-4.3.8
  KeyShareEntry* = object
    group*: NamedGroup
    keyExchange*: seq[uint8]

type
  ## Server Hello structs
  ## https://www.rfc-editor.org/info/rfc9846/#section-4.2.3
  ServerHello* = object
    legacyVersion*: ProtocolVersion ## default: 0x0303 (TLS v1.2)
    random*: Random
    legacySessionIdEcho*: seq[uint8]
    cipherSuite*: seq[CipherSuite]
    legacyCompressionMethod*: uint8
    extensions*: seq[Extension]

const
  ## Cipher Suites
  ## https://www.rfc-editor.org/info/rfc9846/#appendix-B.4
  AES128_GCM_SHA256*: CipherSuite = [0x13'u8, 0x01'u8]
  AES256_GCM_SHA256*: CipherSuite = [0x13'u8, 0x02'u8]
  Chacha20_Poly1305_SHA256*: CipherSuite = [0x13'u8, 0x03'u8]
  AES128_CCM_SHA256*: CipherSuite = [0x13'u8, 0x04'u8]
  AES128_CCM_8_SHA256*: CipherSuite = [0x13'u8, 0x05'u8]

type
  # extras
  TLSVersion* {.pure, size: sizeof(uint16).} = enum
    TLS1_0 = 0x0301
    TLS1_1 = 0x0302
    TLS1_2 = 0x0303
    TLS1_3 = 0x0304
