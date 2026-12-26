// What a transaction really spends — read from the raw funding transactions.
//
// A signature covers the outpoints it spends but not their amounts, so an
// amount reported by a server proves nothing: understate it, and the
// difference silently becomes the fee. The txid, however, IS the hash of the
// funding transaction. Hashing its raw bytes and comparing with the outpoint
// makes the outputs read from those bytes as trustworthy as the outpoint.
//
// This reader is separate from `deserialize`, which is the exact inverse of
// `serialize` and knows only the types a wallet builds. Coins also come from
// conversions, stakes and refunds, so every type with outputs is read here —
// and only as far as needed: scripts and signatures are skipped, and an
// unusual output next to ours is no reason to refuse the transaction.

import { ByteReader } from './encoding/reader.js';
import { toHex } from './encoding/hex.js';
import { hash256 } from './hashes.js';
import {
  SpendCheckError,
  requireExactFee,
  requireSpendProof,
  type SpendProof,
} from './spendCheck.js';
import {
  TOKEN_HASH_BYTES,
  TOKEN_TXO_TYPE_TRANSFER,
  TX_TYPE_STANDARD,
  TX_TYPE_TOKENS,
  type Transaction,
} from './transaction.js';

// Types a wallet never builds but does receive coins from.
const TX_TYPE_STAKE = 2;
const TX_TYPE_COINBASE = 3;
const TX_TYPE_SLASHING = 5;
const TX_TYPE_DOWNGRADE = 7;
const TX_TYPE_TOKENS_CLAWBACK = 9;

/** Token output `data` tag for permissions: `0x02 + bit mask`. */
const TOKEN_TXO_TYPE_PERMISSIONS = 0x02;
const TOKEN_PERMISSION_MINT = 0x01;

/** prev_hash(32) + timeslot(4) + digest(32), ahead of each stake. */
const STAKE_PROOF_HEAD_BYTES = 68;
/** value(8) + length of the scripthash(1). */
const STAKE_PREVOUT_BYTES = 9;

/** The token content of an output. */
export interface SpentToken {
  /** 32-byte token id. */
  readonly id: Uint8Array;
  /** Amount in atomic token units; 0 for a permission output. */
  readonly amount: bigint;
  /** Permission bit mask; 0 for a transfer output. */
  readonly permissions: number;
}

/** An output as its own transaction defines it. */
export interface SpentOutput {
  /** Atomic units. */
  readonly value: bigint;
  readonly scripthash: Uint8Array;
  /** Empty when the output carries none. */
  readonly data: Uint8Array;
  /** Set when spending the output moves tokens or token permissions. */
  readonly token?: SpentToken;
}

/**
 * Read one output from the raw transaction that created it, after checking
 * that the bytes hash to `txid`. Use it instead of the amounts a server
 * reports. Throws `SpendCheckError`.
 */
export function readSpentOutput(raw: Uint8Array, txid: Uint8Array, vout: number): SpentOutput {
  const actual = hash256(raw);
  if (toHex(actual) !== toHex(txid)) {
    throw new SpendCheckError(
      'txid_mismatch',
      `The raw transaction hashes to ${toHex(actual)}, not to ${toHex(txid)}`,
    );
  }
  return spentOutput(parseFunding(raw), txid, vout);
}

/**
 * Check a transaction against the funding of ALL its inputs. Passes only if
 *
 *  - every input's funding transaction is there and has that output;
 *  - inputs − outputs is exactly `proof.fee`;
 *  - no tokens and no token permissions are lost.
 *
 * `signTransaction` and `signReclaimInput` call it themselves. Call it
 * directly before signing a digest from `sighash` with `signWithAlgorithm`.
 * Throws `SpendCheckError`.
 */
export function assertSpend(tx: Transaction, proof: SpendProof): void {
  requireSpendProof(proof);
  const rawByTxid = new Map(proof.funding.map((raw) => [toHex(hash256(raw)), raw]));
  const parsed = new Map<string, FundingTx>();

  const spent = tx.inputs.map((input, i) => {
    const id = toHex(input.txid);
    const raw = rawByTxid.get(id);
    if (raw === undefined) {
      throw new SpendCheckError('funding_missing', `Input ${i}: no funding transaction ${id}`);
    }
    let funding = parsed.get(id);
    if (funding === undefined) {
      funding = parseFunding(raw);
      parsed.set(id, funding);
    }
    return spentOutput(funding, input.txid, input.vout);
  });

  requireExactFee(spent, tx.outputs, proof.fee);
  assertTokensKept(tx, spent);
}

// ─── Tokens ──────────────────────────────────────────────────────────

/**
 * The network lets a transaction burn tokens: spend a token output anywhere
 * but in a transfer of that token, or send on less than came in, and the rest
 * is gone. A server that hides the token content of a coin would cause exactly
 * that, so losing any of it is refused.
 */
function assertTokensKept(tx: Transaction, spent: readonly SpentOutput[]): void {
  const own =
    tx.txType === TX_TYPE_TOKENS && tx.tokenHash?.length === TOKEN_HASH_BYTES
      ? toHex(tx.tokenHash)
      : undefined;
  let amountIn = 0n;
  let permissionsIn = 0;
  spent.forEach(({ token }, i) => {
    if (token === undefined) return;
    if (toHex(token.id) !== own) {
      throw new SpendCheckError(
        'token_mismatch',
        `Input ${i} holds token ${toHex(token.id)}, which this transaction would burn`,
      );
    }
    amountIn += token.amount;
    permissionsIn |= token.permissions;
  });
  if (own === undefined) return; // a standard transaction, or a token creation

  let amountOut = 0n;
  let permissionsOut = 0;
  for (const output of tx.outputs) {
    const { amount, permissions } = tokenContent(output.data);
    amountOut += amount;
    permissionsOut |= permissions;
  }
  if (amountOut < amountIn) {
    throw new SpendCheckError('token_mismatch', `The transfer would burn ${amountIn - amountOut} token units`);
  }
  if (amountOut > amountIn && (permissionsIn & TOKEN_PERMISSION_MINT) === 0) {
    throw new SpendCheckError(
      'token_mismatch',
      `The transfer sends ${amountOut} token units, but its inputs hold ${amountIn}`,
    );
  }
  if ((permissionsIn & ~permissionsOut) !== 0) {
    throw new SpendCheckError('token_mismatch', 'The transfer would drop a token permission held by its inputs');
  }
}

/** Amount and permissions in a token output's `data`. Decimals, symbol and
 *  name (the other tags) are worth nothing to the holder. */
function tokenContent(data: Uint8Array | undefined): { amount: bigint; permissions: number } {
  if (data !== undefined && data[0] === TOKEN_TXO_TYPE_TRANSFER && data.length === 9) {
    return { amount: new DataView(data.buffer, data.byteOffset, 9).getBigUint64(1, true), permissions: 0 };
  }
  if (data !== undefined && data[0] === TOKEN_TXO_TYPE_PERMISSIONS && data.length >= 2) {
    return { amount: 0n, permissions: data[1]! };
  }
  return { amount: 0n, permissions: 0 };
}

// ─── Reading a funding transaction ───────────────────────────────────

interface WireOutput {
  readonly value: bigint;
  readonly scripthash: Uint8Array;
  readonly data: Uint8Array;
}

interface FundingTx {
  readonly outputs: readonly WireOutput[];
  /** Token transactions only; empty when this one created the token. */
  readonly tokenHash?: Uint8Array;
}

function spentOutput(funding: FundingTx, txid: Uint8Array, vout: number): SpentOutput {
  const output = funding.outputs[vout];
  if (output === undefined) {
    throw new SpendCheckError('output_missing', `Transaction ${toHex(txid)} has no output ${vout}`);
  }
  // Copies: the parsed views would keep pointing into the caller's buffer.
  const { value } = output;
  const scripthash = output.scripthash.slice();
  const data = output.data.slice();
  // Outside token transactions `data` has other meanings.
  if (funding.tokenHash === undefined) return { value, scripthash, data };
  const { amount, permissions } = tokenContent(data);
  if (amount === 0n && permissions === 0) return { value, scripthash, data };
  // A token is named after the transaction that created it.
  const id = (funding.tokenHash.length === 0 ? txid : funding.tokenHash).slice();
  return { value, scripthash, data, token: { id, amount, permissions } };
}

/** Lay out a funding transaction. The caller has checked its hash. */
function parseFunding(raw: Uint8Array): FundingTx {
  try {
    const r = new ByteReader(raw);
    const funding = readByType(r);
    r.end();
    return funding;
  } catch (cause) {
    if (cause instanceof SpendCheckError) throw cause;
    throw new SpendCheckError(
      'malformed',
      `Malformed funding transaction: ${cause instanceof Error ? cause.message : String(cause)}`,
      { cause },
    );
  }
}

/**
 * `<type> <payload?> <inputs> <outputs> <payload?>` — only the payloads differ
 * between the types.
 */
function readByType(r: ByteReader): FundingTx {
  const txType = r.u8();
  switch (txType) {
    case TX_TYPE_STANDARD:
    case TX_TYPE_STAKE:
      return readBody(r);

    case TX_TYPE_COINBASE: {
      const body = readBody(r);
      r.varint(); // upgrade level
      // The proof of the Bitcoin payment.
      r.varint(); // block height
      r.take(32); // block hash
      r.varint(); // transaction number
      r.varint(); // output number
      r.varstr(); // transaction
      r.varstr(); // merkle path
      return body;
    }

    case TX_TYPE_TOKENS:
    case TX_TYPE_TOKENS_CLAWBACK: {
      const tokenHash = r.varstr();
      const creates = txType === TX_TYPE_TOKENS && tokenHash.length === 0;
      if (!creates && tokenHash.length !== TOKEN_HASH_BYTES) {
        throw new RangeError(`token id of ${tokenHash.length} bytes`);
      }
      return { ...readBody(r), tokenHash };
    }

    case TX_TYPE_SLASHING:
      return readSlashing(r);

    case TX_TYPE_DOWNGRADE:
      r.take(32); // freeze txid
      r.varint(); // freeze output number
      r.take(32); // Bitcoin txid
      r.varint(); // Bitcoin output number
      r.take(8); // Bitcoin amount
      r.varstr(); // Bitcoin script
      return readBody(r);

    default:
      // Burn and upgrade-stop transactions have no outputs at all.
      throw new SpendCheckError('unsupported_type', `Cannot spend from a transaction of type ${txType}`);
  }
}

interface WireInput {
  /** `<txid>:<vout>`. */
  readonly outpoint: string;
  /** Neither signatures nor a redeem script. */
  readonly bare: boolean;
}

function readBody(r: ByteReader): FundingTx {
  readInputs(r);
  return { outputs: readOutputs(r) };
}

function readInputs(r: ByteReader): WireInput[] {
  return readList(r, () => {
    const outpoint = `${toHex(r.take(32))}:${r.count()}`;
    const signatures = readList(r, () => r.varstr());
    const redeemScript = r.varstr();
    return { outpoint, bare: signatures.length === 0 && redeemScript.length === 0 };
  });
}

function readOutputs(r: ByteReader): WireOutput[] {
  return readList(r, () => ({ value: r.u64le(), scripthash: r.varstr(), data: r.varstr() }));
}

/** A counted list. The count is not trusted: a false one runs out of bytes. */
function readList<T>(r: ByteReader, readItem: () => T): T[] {
  const items: T[] = [];
  for (let left = r.count(); left > 0; left--) items.push(readItem());
  return items;
}

/**
 * A slashing transaction refunds the coins that two conflicting stakes both
 * spent. After the two stakes come 9 bytes for each stake input that is NOT
 * refunded, and nothing states how many those are: the network leaves out some
 * service coins, which this package does not know. Transactions made before
 * that field existed have none of it.
 *
 * The number of refunded inputs settles everything that follows, so try each
 * one and accept the only layout that fits to the last byte.
 */
function readSlashing(r: ByteReader): FundingTx {
  const first = readStakeInputs(r);
  const second = readStakeInputs(r);
  const firstSet = new Set(first);
  const shared = new Set(second.filter((outpoint) => firstSet.has(outpoint)));
  const tail = r.take(r.remaining);

  const fits: FundingTx[] = [];
  for (let refunded = 1; refunded <= shared.size; refunded++) {
    const stated = STAKE_PREVOUT_BYTES * (first.length + second.length - 2 * refunded);
    for (const skip of new Set([stated, 0])) {
      const fit = tryRefund(tail, skip, refunded, shared);
      if (fit !== undefined) fits.push(fit);
    }
  }
  if (fits.length !== 1) {
    throw new RangeError(`slashing payload fits ${fits.length} layouts`);
  }
  return fits[0]!;
}

/** Outpoints spent by a stake inside a slashing payload. */
function readStakeInputs(r: ByteReader): string[] {
  r.take(STAKE_PROOF_HEAD_BYTES);
  const stake = new ByteReader(r.varstr());
  const txType = stake.u8();
  if (txType !== TX_TYPE_STAKE) throw new RangeError(`slashing evidence of type ${txType}`);
  const inputs = readInputs(stake);
  readOutputs(stake);
  stake.end();
  return inputs.map((input) => input.outpoint);
}

function tryRefund(
  tail: Uint8Array,
  skip: number,
  refunded: number,
  shared: ReadonlySet<string>,
): FundingTx | undefined {
  try {
    const body = tail.subarray(skip);
    // The count comes first, so a wrong guess is dropped before the full read.
    if (new ByteReader(body).count() !== refunded) return undefined;

    const r = new ByteReader(body);
    const inputs = readInputs(r);
    const outputs = readOutputs(r);
    r.end();
    return inputs.every((input) => input.bare && shared.has(input.outpoint)) ? { outputs } : undefined;
  } catch (cause) {
    if (cause instanceof RangeError) return undefined;
    throw cause;
  }
}
