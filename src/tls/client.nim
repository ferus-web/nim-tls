## TLS client I/O interface implementation
##
## Copyright (C) 2026 Trayambak Rai (xtrayambak@disroot.org)
import std/[deques, options]
import
  pkg/tls/[buffer, types],
  pkg/tls/builders/[handshake, client_hello, record],
  pkg/tls/parsers/[record, server_hello, handshake]
import pkg/shakar

type
  TLSError* = object

  TLSActionKind* {.pure, size: sizeof(uint8).} = enum
    None = 0
    WriteBytes

  TLSAction* = object
    case kind*: TLSActionKind
    of TLSActionKind.WriteBytes:
      writeBuffer*: Buffer
    of TLSActionKind.None:
      discard

  ClientState {.pure, size: sizeof(uint8).} = enum
    Initialized
    WaitServerHello

  Client* = object
    buffer*: Buffer
    feedingBuffer*: Buffer

    actions*: Deque[TLSAction]
    state: ClientState

    handshakeRecord: Record
    handshakeData: Handshake

{.push inline, raises: [].}
func write(buffer: sink Buffer): TLSAction =
  TLSAction(kind: TLSActionKind.WriteBytes, writeBuffer: buffer)
{.pop.}

func newTLSClient*(): Client =
  Client()

func hello*(client: var Client, params: types.ClientHello) =
  let
    recordSize = client.buffer.prepareRecord(
      ContentKind.Handshake, ProtocolVersion(TLSVersion.TLS1_0)
    )
    handshakeSize = client.buffer.prepareHandshake(HandshakeKind.ClientHello)
    helloLength = &client.buffer.buildClientHello(params)

  client.buffer.finalizeHandshake(handshakeSize, u24(helloLength))
  client.buffer.finalizeRecord(recordSize)

  client.actions.addFirst(write(move(client.buffer)))
    # TODO: Make Client be able to reuse buffers later

func poll*(client: var Client): Option[TLSAction] =
  if client.actions.len < 1:
    return none(TLSAction)

  some(client.actions.popFirst())

func enterHandshakeState(client: var Client, hdr: Record) =
  assert(client.state == ClientState.Initialized)
  assert(hdr.kind == ContentKind.Handshake)

  client.state = ClientState.WaitServerHello
  client.handshakeRecord = hdr

func finishHandshake(client: var Client) =
  let
    handshake = parseHandshake(client.feedingBuffer)
    serverHello = parseServerHello(client.feedingBuffer)

func feed*(client: var Client, data: sink string) =
  client.feedingBuffer.write(cast[seq[uint8]](data))

  case client.state
  of ClientState.WaitServerHello:
    debugEcho client.feedingBuffer.remaining
    # If we've received enough bytes to parse the fragment, go on and do so.
    if client.feedingBuffer.remaining >=
        cast[uint64](client.handshakeRecord.fragmentSize):
      client.finishHandshake()
    return
  else:
    discard

  while cast[uint64](client.feedingBuffer.len) >= 5'u64:
    let header = client.feedingBuffer.parseRecord()
    if !header:
      return # TODO: TLSError

    let hdr = &header
    case hdr.kind
    of ContentKind.Invalid:
      return # TODO: TLSError
    of ContentKind.Handshake:
      client.enterHandshakeState(hdr)
      break
    else:
      break
