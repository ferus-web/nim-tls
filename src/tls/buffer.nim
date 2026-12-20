## `Buffer` routines implementation
##
## Copyright (C) 2026 Trayambak Rai (xtrayambak@disroot.org)

type
  uint24* = distinct uint32
  int24* = distinct int32

  Buffer* = distinct seq[uint8]
  Index* = distinct uint64

# Basic helpers for this module so I don't pull my hair out
func `<`*(x, y: Index): bool {.borrow.}
func `+`(x: Index, y: uint64): Index {.inline.} =
  cast[Index](cast[uint64](x) + y)

func u24*(v: uint32): uint24 {.inline.} =
  assert(v <= 0xFFFFFF'u32, "uint24 overflow")
  cast[uint24](v)

func i24*(v: int32): int24 {.inline.} =
  assert(v >= -0x800000'i32 and v <= 0x7FFFFF'i32, "int24 over/under-flow")
  cast[int24](v)

template len*(buffer: Buffer): Index =
  cast[Index](len(cast[seq[uint8]](buffer)))

func setLen*(buffer: var Buffer, newlen: Natural) {.borrow.}

template `[]`*(buffer: Buffer, i: Index): uint8 =
  seq[uint8](buffer)[uint64(i)]

func `[]=`*(buffer: var Buffer, i: Index, v: uint8) {.inline.} =
  seq[uint8](buffer)[uint64(i)] = v

template reserve(n: SomeUnsignedInt | static int) {.dirty.} =
  let
    pos {.inject.} = buffer.len()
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

{.pop.}
