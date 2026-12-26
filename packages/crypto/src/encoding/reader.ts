// Sequential reader for transaction bytes that came from outside.
//
// Stricter than the plain varint/varstr decoders: a length must use its
// shortest encoding and must fit a safe integer. A transaction that exists on
// a chain is always encoded this way, so anything else is not one.

import { decodeVarint, encodeVarint } from './varint.js';

/** Reads forward only; every method throws `RangeError` past the end. */
export class ByteReader {
  private at = 0;

  constructor(private readonly bytes: Uint8Array) {}

  /** Position of the next unread byte. */
  get offset(): number {
    return this.at;
  }

  /** How many bytes are left. */
  get remaining(): number {
    return this.bytes.length - this.at;
  }

  /** The next `n` bytes, as a view into the source. */
  take(n: number): Uint8Array {
    const end = this.at + n;
    if (end > this.bytes.length) {
      throw new RangeError(`truncated: need ${n} bytes at offset ${this.at}, have ${this.remaining}`);
    }
    const out = this.bytes.subarray(this.at, end);
    this.at = end;
    return out;
  }

  u8(): number {
    return this.take(1)[0]!;
  }

  u64le(): bigint {
    const b = this.take(8);
    return new DataView(b.buffer, b.byteOffset, 8).getBigUint64(0, true);
  }

  /** A variable-length integer in its shortest encoding. */
  varint(): bigint {
    const { value, bytesRead } = decodeVarint(this.bytes, this.at);
    if (encodeVarint(value).length !== bytesRead) {
      throw new RangeError(`varint at offset ${this.at} is not in its shortest encoding`);
    }
    this.at += bytesRead;
    return value;
  }

  /** A varint used as a count, a length or an index. */
  count(): number {
    const value = this.varint();
    if (value > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new RangeError(`count ${value} exceeds the safe integer range`);
    }
    return Number(value);
  }

  /** Length-prefixed bytes, as a view into the source. */
  varstr(): Uint8Array {
    return this.take(this.count());
  }

  /** Assert that everything has been read. */
  end(): void {
    if (this.remaining !== 0) {
      throw new RangeError(`${this.remaining} trailing bytes at offset ${this.at}`);
    }
  }
}
