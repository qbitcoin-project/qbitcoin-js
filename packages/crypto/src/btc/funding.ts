// What a Bitcoin spend really spends — read from the raw funding transactions.
//
// The same problem as in ../funding.ts: a legacy P2PKH signature does not
// cover the input amounts (only segwit signatures do), so an explorer that
// understates one turns the difference into a miner fee.
//
// The funding transaction itself is usually segwit. Its txid leaves the
// witness data out, so that part is cut away before hashing.

import { ByteReader } from '../encoding/reader.js';
import { toHex } from '../encoding/hex.js';
import { hash256 } from '../hashes.js';
import { SpendCheckError } from '../spendCheck.js';
import type { BtcOutPoint, BtcTxOutput } from './tx.js';

/** A parsed funding transaction, identified by its own bytes. */
export interface BtcFundingTx {
  /** Display order. */
  readonly txid: string;
  readonly outputs: readonly BtcTxOutput[];
}

/**
 * Read one output from the raw transaction that created it, after checking
 * that the bytes hash to `outpoint.txid` (display order). Use it instead of
 * the amounts an explorer reports. Throws `SpendCheckError`.
 */
export function readBtcSpentOutput(
  raw: Uint8Array,
  outpoint: BtcOutPoint,
): BtcTxOutput {
  const funding = parseBtcFunding(raw);
  if (funding.txid !== outpoint.txid.toLowerCase()) {
    throw new SpendCheckError(
      'txid_mismatch',
      `The raw transaction hashes to ${funding.txid}, not to ${outpoint.txid}`,
    );
  }
  return btcOutputAt(funding, outpoint.vout);
}

/** The output `vout` of a parsed funding transaction. */
export function btcOutputAt(funding: BtcFundingTx, vout: number): BtcTxOutput {
  const output = funding.outputs[vout];
  if (output === undefined) {
    throw new SpendCheckError('output_missing', `Transaction ${funding.txid} has no output ${vout}`);
  }
  return { value: output.value, scriptPubKey: output.scriptPubKey.slice() };
}

/** Lay out a raw transaction, legacy or segwit, and compute its txid. */
export function parseBtcFunding(raw: Uint8Array): BtcFundingTx {
  try {
    const r = new ByteReader(raw);
    const version = r.take(4);
    // Segwit puts 00 01 where a legacy transaction has its input count, and
    // zero inputs are impossible there.
    const segwit = raw[4] === 0 && raw[5] === 1;
    if (segwit) r.take(2);

    const from = r.offset;
    const inputCount = r.count();
    if (inputCount === 0) throw new RangeError('no inputs');
    for (let i = 0; i < inputCount; i++) {
      r.take(36); // outpoint
      r.varstr(); // scriptSig
      r.take(4); // sequence
    }
    const outputs: BtcTxOutput[] = [];
    for (let left = r.count(); left > 0; left--) {
      outputs.push({ value: r.u64le(), scriptPubKey: r.varstr() });
    }
    const to = r.offset;

    if (segwit) {
      for (let i = 0; i < inputCount; i++) {
        for (let left = r.count(); left > 0; left--) r.varstr();
      }
    }
    const locktime = r.take(4);
    r.end();

    const stripped = new Uint8Array(8 + to - from);
    stripped.set(version, 0);
    stripped.set(raw.subarray(from, to), 4);
    stripped.set(locktime, 4 + to - from);
    return { txid: toHex(hash256(stripped).reverse()), outputs };
  } catch (cause) {
    throw new SpendCheckError(
      'malformed',
      `Malformed Bitcoin funding transaction: ${cause instanceof Error ? cause.message : String(cause)}`,
      { cause },
    );
  }
}
