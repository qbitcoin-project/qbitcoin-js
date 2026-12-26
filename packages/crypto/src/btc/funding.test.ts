import { describe, expect, it } from 'vitest';
import { fromHex, toHex } from '../encoding/hex.js';
import { bytes, le, segwitTx, vi, vs } from '../funding.fixtures.js';
import { BTC_COINBASE, BTC_LEGACY, BTC_SEGWIT } from '../funding.vectors.js';
import { getPublicKey } from '../secp256k1.js';
import { SpendCheckError, type SpendCheckCode } from '../spendCheck.js';
import { readBtcSpentOutput } from './funding.js';
import {
  btcTxid,
  scriptBtcP2pkhForPubkey,
  serializeBtcTx,
  signBtcP2pkhSpend,
  signBtcP2pkhUnchecked,
  type BtcTransaction,
} from './tx.js';

function refusal(run: () => unknown): SpendCheckCode {
  try {
    run();
  } catch (error) {
    if (error instanceof SpendCheckError) return error.code;
    throw error;
  }
  throw new Error('expected a refusal');
}

const VECTORS = [
  ['legacy', BTC_LEGACY],
  ['segwit', BTC_SEGWIT],
  ['segwit coinbase', BTC_COINBASE],
] as const;

describe('readBtcSpentOutput', () => {
  it.each(VECTORS)('reads every output of a real %s transaction', (_name, { hex, txid, outputs }) => {
    outputs.forEach(([value, script], vout) => {
      const spent = readBtcSpentOutput(fromHex(hex), { txid, vout });
      expect(spent.value).toBe(value);
      expect(toHex(spent.scriptPubKey)).toBe(script);
    });
    expect(refusal(() => readBtcSpentOutput(fromHex(hex), { txid, vout: outputs.length }))).toBe('output_missing');
  });

  it('accepts a txid in capitals', () => {
    const { hex, txid, outputs } = BTC_SEGWIT;
    expect(readBtcSpentOutput(fromHex(hex), { txid: txid.toUpperCase(), vout: 0 }).value).toBe(outputs[0]![0]);
  });

  it.each(VECTORS)('never reads another amount from a changed %s transaction', (_name, { hex, txid, outputs }) => {
    const raw = fromHex(hex);
    let passed = 0;
    for (let i = 0; i < raw.length; i++) {
      const tampered = raw.slice();
      tampered[i]! ^= 1;
      try {
        // The txid does not cover witness data, so a change there may pass —
        // with the true outputs.
        expect(readBtcSpentOutput(tampered, { txid, vout: 0 }).value).toBe(outputs[0]![0]);
        passed++;
      } catch (error) {
        expect(error).toBeInstanceOf(SpendCheckError);
      }
    }
    if (_name === 'legacy') expect(passed).toBe(0);
  });

  it.each(VECTORS)('refuses a %s transaction cut short or with a byte left over', (_name, { hex, txid }) => {
    const raw = fromHex(hex);
    for (let n = 0; n < raw.length; n++) {
      expect(['malformed', 'txid_mismatch']).toContain(
        refusal(() => readBtcSpentOutput(raw.subarray(0, n), { txid, vout: 0 })),
      );
    }
    expect(refusal(() => readBtcSpentOutput(fromHex(`${hex}00`), { txid, vout: 0 }))).toBe('malformed');
  });

  it('refuses a transaction without inputs', () => {
    expect(refusal(() => readBtcSpentOutput(bytes('01000000' + '00' + '00' + '00000000'), { txid: '', vout: 0 }))).toBe('malformed');
  });
});

describe('signBtcP2pkhSpend — the spend check', () => {
  const PRIV = Uint8Array.from({ length: 32 }, (_, i) => i + 1);
  const LOCK = toHex(scriptBtcP2pkhForPubkey(getPublicKey(PRIV)));
  const PAY = [{ value: 99_999_292n, scriptPubKey: fromHex(`a914${'56'.repeat(20)}87`) }];

  /** A deposit to the key: from a segwit wallet, and from a legacy one. */
  const deposit = segwitTx([[7_000n, `0014${'44'.repeat(20)}`], [100_000_000n, LOCK]]);
  const older = (() => {
    const raw = bytes(
      '01000000' + '01' + '6d'.repeat(32) + le(0, 4) + vs('51') + 'ffffffff' + vi(1) + le(40_000, 8) + vs(LOCK) + '00000000',
    );
    const tx: BtcTransaction = {
      version: 1,
      inputs: [{ prevout: { txid: '6d'.repeat(32), vout: 0 }, scriptSig: fromHex('51'), sequence: 0xffffffff }],
      outputs: [{ value: 40_000n, scriptPubKey: fromHex(LOCK) }],
      locktime: 0,
    };
    expect(toHex(serializeBtcTx(tx))).toBe(toHex(raw));
    return { raw, txid: btcTxid(tx) };
  })();
  const spend = {
    prevouts: [{ txid: deposit.txid, vout: 1 }],
    outputs: PAY,
    funding: [deposit.raw],
    fee: 708n,
  };

  it('signs exactly as before when the proof holds', () => {
    const signed = signBtcP2pkhSpend(spend, PRIV);
    expect(toHex(serializeBtcTx(signed))).toBe(
      toHex(serializeBtcTx(signBtcP2pkhUnchecked({ prevouts: spend.prevouts, outputs: PAY }, PRIV))),
    );
  });

  it('adds up segwit and legacy deposits, given in any order', () => {
    const both = {
      ...spend,
      prevouts: [{ txid: older.txid, vout: 0 }, { txid: deposit.txid.toUpperCase(), vout: 1 }],
      fee: 40_708n,
    };
    expect(signBtcP2pkhSpend({ ...both, funding: [deposit.raw, older.raw] }, PRIV).inputs).toHaveLength(2);
    expect(refusal(() => signBtcP2pkhSpend({ ...both, funding: [older.raw] }, PRIV))).toBe('funding_missing');
  });

  it('refuses when an explorer understated the deposit', () => {
    // Reported as 1,000,000 satoshi: the plan pays 999,292 and shows a fee of 708.
    const planned = { ...spend, outputs: [{ ...PAY[0]!, value: 999_292n }] };
    expect(() => signBtcP2pkhSpend(planned, PRIV)).toThrow(/fee of 99000708, not the approved 708/);
  });

  it('refuses a fee that is off by one, either way, or negative', () => {
    for (const fee of [707n, 709n]) expect(refusal(() => signBtcP2pkhSpend({ ...spend, fee }, PRIV))).toBe('fee_mismatch');
    const more = [{ ...PAY[0]!, value: 100_000_001n }];
    expect(refusal(() => signBtcP2pkhSpend({ ...spend, outputs: more, fee: -1n }, PRIV))).toBe('fee_mismatch');
  });

  it('refuses an output of somebody else, or one that is not there', () => {
    const at = (vout: number) => () => signBtcP2pkhSpend({ ...spend, prevouts: [{ txid: deposit.txid, vout }] }, PRIV);
    expect(refusal(at(0))).toBe('wrong_lock');
    expect(refusal(at(2))).toBe('output_missing');
    expect(refusal(at(2 ** 32 + 1))).toBe('output_missing');
  });

  it('refuses funding that does not parse', () => {
    expect(refusal(() => signBtcP2pkhSpend({ ...spend, funding: [deposit.raw.subarray(1)] }, PRIV))).toBe('malformed');
  });

  it('refuses empty inputs or outputs', () => {
    expect(() => signBtcP2pkhSpend({ ...spend, prevouts: [] }, PRIV)).toThrow(/no inputs/);
    expect(() => signBtcP2pkhSpend({ ...spend, outputs: [] }, PRIV)).toThrow(/no outputs/);
  });

  it('refuses a call written for 1.x instead of signing', () => {
    const old = signBtcP2pkhSpend as unknown as (...args: unknown[]) => BtcTransaction;
    expect(() => old({ prevouts: spend.prevouts, outputs: PAY }, PRIV)).toThrow(/spend proof is required/);
  });
});
