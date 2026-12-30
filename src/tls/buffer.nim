## `Buffer` routines implementation
##
## Copyright (C) 2026 Trayambak Rai (xtrayambak@disroot.org)
import std/options
import pkg/shakar

type
  uint24* = distinct uint32
  int24* = distinct int32

  Buffer* = object
    data*: seq[uint8]
    pos*: uint64

  Index* = distinct uint64

# Basic helpers for this module so I don't pull my hair out
func `<`*(x, y: Index): bool {.borrow.}
func `+`(x: Index, y: uint64): Index {.inline.} =
  cast[Index](cast[uint64](x) + y)

func `<`*(x: Index, y: uint64): bool {.inline.} =
  cast[uint64](x) < y

func u24*(v: uint32): uint24 {.inline.} =
  assert(v <= 0xFFFFFF'u32, "uint24 overflow")
  cast[uint24](v)

func i24*(v: int32): int24 {.inline.} =
  assert(v >= -0x800000'i32 and v <= 0x7FFFFF'i32, "int24 over/under-flow")
  cast[int24](v)

func remaining*(buffer: Buffer): uint64 {.inline.} =
  # assert(buffer.pos <= cast[uint64](buffer.data.len))
  cast[uint64](buffer.data.len) - buffer.pos

template len*(buffer: Buffer): Index =
  cast[Index](buffer.remaining)

func setLen*(buffer: var Buffer, newlen: Natural) {.inline.} =
  buffer.data.setLen(newlen)

template `[]`*(buffer: Buffer, i: Index): uint8 =
  buffer.data[cast[uint64](i)]

func `[]=`*(buffer: var Buffer, i: Index, v: uint8) {.inline.} =
  buffer.data[cast[uint64](i)] = v

func add*(buffer: var Buffer, v: uint8) {.inline.} =
  buffer.data.add(v)

func toBuffer*(data: sink string | openArray[uint8]): Buffer =
  Buffer(data: cast[seq[uint8]](ensureMove(data)), pos: 0'u64)

template reserve(n: SomeUnsignedInt | static int) {.dirty.} =
  let
    pos {.inject.} = cast[Index](buffer.data.len)
    nv = cast[Index](n)

  buffer.setLen(cast[uint64](pos) + cast[uint64](nv))

{.push discardable, inline.}
func writeU8*(buffer: var Buffer, v: uint8): Index =
  reserve(sizeof(uint8))

  buffer[pos] = v

  buffer.len

func writeU16*(buffer: var Buffer, v: uint16): Index =
  reserve(sizeof(uint16))

  buffer[pos] = cast[uint8](0xFF'u16 and (v shr 8))
  buffer[pos + 1] = cast[uint8](0xFF'u16 and v)

  buffer.len

func writeU24*(buffer: var Buffer, v: uint24): Index =
  reserve(3)

  buffer[pos] = cast[uint8](0xFF'u32 and (cast[uint32](v) shr 16'u32))
  buffer[pos + 1] = cast[uint8](0xFF'u32 and (cast[uint32](v) shr 8'u32))
  buffer[pos + 2] = cast[uint8](0xFF'u32 and cast[uint32](v))

  buffer.len

func writeU32*(buffer: var Buffer, v: uint32): Index =
  reserve(sizeof(uint32))

  buffer[pos] = cast[uint8](0xFF'u32 and (v shr 24'u32))
  buffer[pos + 1] = cast[uint8](0xFF'u32 and (v shr 16'u32))
  buffer[pos + 2] = cast[uint8](0xFF'u32 and (v shr 8'u32))
  buffer[pos + 3] = cast[uint8](0xFF'u32 and v)

  buffer.len

func writeU64*(buffer: var Buffer, v: uint64): Index =
  reserve(sizeof(uint64))

  buffer[pos] = cast[uint8](0xFF'u64 and (v shr 56'u64))
  buffer[pos + 1] = cast[uint8](0xFF'u64 and (v shr 48'u64))
  buffer[pos + 2] = cast[uint8](0xFF'u64 and (v shr 40'u64))
  buffer[pos + 3] = cast[uint8](0xFF'u64 and (v shr 32'u64))
  buffer[pos + 4] = cast[uint8](0xFF'u64 and (v shr 24'u64))
  buffer[pos + 5] = cast[uint8](0xFF'u64 and (v shr 16'u64))
  buffer[pos + 6] = cast[uint8](0xFF'u64 and (v shr 8'u64))
  buffer[pos + 7] = cast[uint8](v)

  buffer.len

func writeI8*(buffer: var Buffer, v: int8): Index =
  reserve(sizeof(int8))

  buffer[pos] = cast[uint8](v)
  buffer.len

func writeI16*(buffer: var Buffer, v: int16): Index =
  writeU16(buffer, cast[uint16](v))

func writeI24*(buffer: var Buffer, v: int24): Index =
  writeU24(buffer, u24(cast[uint32](v) and 0xFFFFFF'u32))

func writeI32*(buffer: var Buffer, v: int32): Index =
  writeU32(buffer, cast[uint32](v))

func writeI64*(buffer: var Buffer, v: int64): Index =
  writeU64(buffer, cast[uint64](v))

func reserve*(buffer: var Buffer, n: uint64): Index =
  let start = buffer.len
  reserve(n)

  start

func write*(buffer: var Buffer, source: sink openArray[uint8]): Index =
  let size = cast[uint64](source.len)
  reserve(size)

  if source.len > 0:
    copyMem(buffer[pos].addr, source[0].unsafeAddr, size)

  buffer.len

func writePrefixedWithSize*[T: SomeUnsignedInt, V: SomeInteger](
    buffer: var Buffer, _: typedesc[T], source: seq[V]
): Index =
  let byteLen = cast[uint64](source.len * sizeof(V))

  when T is uint8:
    buffer.writeU8(cast[uint8](byteLen))
  elif T is uint16:
    buffer.writeU16(cast[uint16](byteLen))
  else:
    {.error: "Buffer::writePrefixedWithSize() cannot handle " & $T.}

  if byteLen > 0:
    when sizeof(V) == 1:
      reserve(byteLen)
      copyMem(buffer[pos].addr, source[0].unsafeAddr, byteLen)
    else:
      for e in source:
        when sizeof(V) == 2:
          buffer.writeU16(cast[uint16](e))
        elif sizeof(V) == 4:
          buffer.writeU32(cast[uint32](e))
        elif sizeof(V) == 8:
          buffer.writeU64(cast[uint64](e))
        else:
          {.
            error: "Unsupported element size for Buffer::writePrefixedWithSize(): " & $T
          .}

  buffer.len

func writeU24At*(buffer: var Buffer, at: Index, v: uint24) =
  assert(cast[uint64](buffer.len) >= (cast[uint64](at) + 3'u64))

  buffer[at] = cast[uint8](0xFF'u32 and (cast[uint32](v) shr 16'u32))
  buffer[at + 1] = cast[uint8](0xFF'u32 and (cast[uint32](v) shr 8'u32))
  buffer[at + 2] = cast[uint8](0xFF'u32 and cast[uint32](v))

func writeU16At*(buffer: var Buffer, at: Index, v: uint16) =
  assert(cast[uint64](buffer.len) >= (cast[uint64](at) + 2'u64))

  buffer[at] = cast[uint8](0xFF'u16 and (v shr 8))
  buffer[at + 1] = cast[uint8](0xFF'u16 and v)

func readU8*(buffer: var Buffer): Option[uint8] =
  if buffer.remaining < 1:
    return

  let v = some(buffer.data[buffer.pos])
  inc buffer.pos

  v

func readU16*(buffer: var Buffer): Option[uint16] =
  if buffer.remaining < 2:
    return

  let v = some(
    (cast[uint16](buffer.data[buffer.pos]) shl 8'u16) or
      cast[uint16](buffer.data[buffer.pos + 1])
  )
  buffer.pos += 2

  v

func readU24*(buffer: var Buffer): Option[uint24] =
  if buffer.remaining < 3:
    return

  let v = some(
    u24(
      (cast[uint32](buffer.data[buffer.pos]) shl 16'u32) or
        (cast[uint32](buffer.data[buffer.pos + 1]) shl 8'u32) or
        cast[uint32](buffer.data[buffer.pos + 2])
    )
  )
  buffer.pos += 3

  v

func readU32*(buffer: var Buffer): Option[uint32] =
  if buffer.remaining < 4:
    return

  let v = some(
    (cast[uint32](buffer.data[buffer.pos]) shl 24'u32) or
      (cast[uint32](buffer.data[buffer.pos + 1]) shl 16'u32) or
      (cast[uint32](buffer.data[buffer.pos + 2]) shl 8'u32) or
      cast[uint32](buffer.data[buffer.pos + 3])
  )
  buffer.pos += 4

  v

func readU64*(buffer: var Buffer): Option[uint64] =
  if buffer.remaining < 8:
    return

  let v = some(
    (cast[uint64](buffer.data[buffer.pos]) shl 56'u64) or
      (cast[uint64](buffer.data[buffer.pos + 1]) shl 48'u64) or
      (cast[uint64](buffer.data[buffer.pos + 2]) shl 40'u64) or
      (cast[uint64](buffer.data[buffer.pos + 3]) shl 32'u64) or
      (cast[uint64](buffer.data[buffer.pos + 4]) shl 24'u64) or
      (cast[uint64](buffer.data[buffer.pos + 5]) shl 16'u64) or
      (cast[uint64](buffer.data[buffer.pos + 6]) shl 8'u64) or
      cast[uint64](buffer.data[buffer.pos + 7])
  )
  buffer.pos += 8

  v

func readI8*(buffer: var Buffer): Option[int8] =
  if buffer.remaining < 1:
    return

  let v = some(cast[int8](buffer.data[buffer.pos]))
  inc buffer.pos

  v

func readI16*(buffer: var Buffer): Option[int16] =
  let u = buffer.readU16()
  if !u:
    return

  some(cast[int16](&u))

func readI24*(buffer: var Buffer): Option[int24] =
  let u = buffer.readU24()
  if !u:
    return

  some(i24((cast[int32](&u) shl 8'i32) shr 8'i32))

func readI32*(buffer: var Buffer): Option[int32] =
  let u = buffer.readU32()
  if !u:
    return

  some(cast[int32](&u))

func readI64*(buffer: var Buffer): Option[int64] =
  let u = buffer.readU64()
  if !u:
    return

  some(cast[int64](&u))

func read*(buffer: var Buffer, dest: var openArray[uint8], count: uint64): bool =
  if buffer.remaining < count:
    return false

  copyMem(dest[0].addr, buffer.data[buffer.pos].addr, count)
  buffer.pos += count
  true

{.pop.}

func readPrefixedWithSize*[S: SomeOrdinal = uint8, V: SomeInteger](
    buffer: var Buffer, _: typedesc[S], _: typedesc[V]
): Option[seq[V]] =
  if buffer.remaining < cast[uint64](sizeof(S)):
    # If we don't even have enough space to potentially read the size-prefix, abort.
    return

  # Then, read the size-prefix depending on what S is.
  let sizeOpt =
    when S is uint8:
      buffer.readU8()
    elif S is uint16:
      buffer.readU16()
    elif S is uint32:
      buffer.readU32()
    elif S is uint64:
      buffer.readU64()
    else:
      none(uint8)

  if !sizeOpt:
    # If the size-prefix could not be read, abort.
    return

  # Let size be the size-prefix.
  let size = cast[uint64](&sizeOpt)
  if buffer.remaining < size:
    # If we do not have remaining bytes equivalent to, or greater than size, then abort.
    return

  # Let dest be the destination buffer. Its preallocated size can be the size-prefix divided by the number of bytes occupied by one member of the expected type.
  # Let i be 0, stopping at size - 1.
  var dest = newSeqUninitialized[V](size div cast[uint64](sizeof(V)))

  for i in 0 ..< size:
    let element =
      when V is uint8:
        buffer.readU8()
      elif V is uint16:
        buffer.readU16()
      elif V is uint32:
        buffer.readU32()
      elif V is uint64:
        buffer.readU64()
      else:
        none(uint8)

    if !element:
      return

    dest[i] = &element

  # Return dest.
  some(ensureMove(dest))
