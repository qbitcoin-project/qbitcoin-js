import { describe, expect, it } from 'vitest';
import { fromHex, toHex } from './encoding/hex.js';
import { assertSpend, readSpentOutput } from './funding.js';
import {
  bareInput,
  body,
  bytes,
  permissionData,
  sha256d,
  signedInput,
  slashingTx,
  standardTx,
  tokenTx,
  transferData,
  vs,
  type Coin,
  type OutputShape,
} from './funding.fixtures.js';
import { LIVE_COINBASE, LIVE_DOWNGRADE, LIVE_STAKE, LIVE_STANDARD } from './funding.vectors.js';
import { SpendCheckError, type SpendCheckCode } from './spendCheck.js';
import {
  TX_TYPE_STANDARD,
  TX_TYPE_TOKENS,
  serialize,
  type Transaction,
} from './transaction.js';

/** The code a call is refused with; fails the test if it is not refused. */
function refusal(run: () => unknown): SpendCheckCode {
  try {
    run();
  } catch (error) {
    if (error instanceof SpendCheckError) return error.code;
    throw error;
  }
  throw new Error('expected a refusal');
}

const read = (raw: Uint8Array, vout = 0) => readSpentOutput(raw, sha256d(raw), vout);

const TOKEN = 'ab'.repeat(32);
const OTHER_TOKEN = 'cd'.repeat(32);
const HASH20 = '22'.repeat(20);

describe('readSpentOutput — real transactions', () => {
  it.each([
    ['payment', LIVE_STANDARD],
    ['stake', LIVE_STAKE],
    ['coinbase', LIVE_COINBASE],
    ['downgrade', LIVE_DOWNGRADE],
  ])('reads a live %s', (_name, vector) => {
    const spent = readSpentOutput(fromHex(vector.hex), fromHex(vector.txid), 0);
    expect(spent.value).toBe(vector.value);
    expect(spent.scripthash).toHaveLength(20);
    expect(spent.token).toBeUndefined();
  });

  it('refuses any single changed byte, wherever it is', () => {
    for (const vector of [LIVE_STANDARD, LIVE_STAKE, LIVE_COINBASE, LIVE_DOWNGRADE]) {
      const txid = fromHex(vector.txid);
      const raw = fromHex(vector.hex);
      for (let i = 0; i < raw.length; i++) {
        const tampered = raw.slice();
        tampered[i]! ^= 1;
        expect(refusal(() => readSpentOutput(tampered, txid, 0))).toBe('txid_mismatch');
      }
    }
  });
});

describe('readSpentOutput — transaction types', () => {
  const outputs: OutputShape[] = [{ value: 5 }, { value: 123_456_789_012n, scripthash: HASH20 }];
  const layouts: ReadonlyArray<readonly [string, string]> = [
    ['01 standard', `01${body(outputs)}`],
    ['02 stake', `02${body(outputs)}`],
    ['03 coinbase', `03${body(outputs)}` + '01' + 'fe79350200' + 'b1'.repeat(32) + '02' + '00' + vs('aabb') + vs('')],
    ['04 token', `04${vs(TOKEN)}${body(outputs)}`],
    ['07 downgrade', `07${'f1'.repeat(32)}03${'b2'.repeat(32)}01${'00'.repeat(8)}${vs('76a9')}${body(outputs)}`],
    ['09 clawback', `09${vs(TOKEN)}${body(outputs)}`],
  ];

  it.each(layouts)('reads type %s', (_name, hex) => {
    const spent = read(bytes(hex), 1);
    expect(spent.value).toBe(123_456_789_012n);
    expect(toHex(spent.scripthash)).toBe(HASH20);
    expect(spent.data).toHaveLength(0);
  });

  it.each(layouts)('refuses type %s cut short or with bytes left over', (_name, hex) => {
    const raw = bytes(hex);
    for (let n = 0; n < raw.length; n++) {
      expect(refusal(() => read(raw.subarray(0, n)))).toBe('malformed');
    }
    expect(refusal(() => read(bytes(`${hex}00`)))).toBe('malformed');
  });

  it.each(['00', '06', '08', '0a', 'ff'])('refuses type %s: nothing to spend, or unknown', (type) => {
    expect(refusal(() => read(bytes(type + body(outputs))))).toBe('unsupported_type');
  });

  it('refuses an output that is not there', () => {
    const raw = standardTx(outputs);
    for (const vout of [2, -1, 0.5, Number.NaN, 2 ** 32]) {
      expect(refusal(() => read(raw, vout))).toBe('output_missing');
    }
  });

  it('refuses the wrong transaction', () => {
    expect(refusal(() => readSpentOutput(standardTx(outputs), new Uint8Array(32), 0))).toBe('txid_mismatch');
  });

  it('refuses a length that is not in its shortest encoding', () => {
    // One input, written as fd 01 00: another text of the same transaction.
    const hex = `01${body(outputs)}`;
    expect(refusal(() => read(bytes(`01fd0100${hex.slice(4)}`)))).toBe('malformed');
  });

  it('refuses a count far beyond the data at once', () => {
    expect(refusal(() => read(bytes('01ffffffffffffffffff')))).toBe('malformed');
    expect(refusal(() => read(bytes('01ffffffffffffff1f00')))).toBe('malformed');
  });

  it('is not put off by an unusual output next to ours', () => {
    // The network accepts scripthashes of other lengths. A payer could add one
    // to make the whole transaction unreadable, and the coin unspendable.
    const raw = standardTx([{ value: 1, scripthash: '' }, { value: 7, scripthash: HASH20 }, { value: 2, scripthash: 'ee' }]);
    expect(read(raw, 1).value).toBe(7n);
  });

  it('returns copies, not views into the raw bytes', () => {
    const raw = standardTx([{ value: 9, scripthash: HASH20, data: 'beef' }]);
    const spent = read(raw);
    raw.fill(0);
    expect(toHex(spent.scripthash)).toBe(HASH20);
    expect(toHex(spent.data)).toBe('beef');
  });
});

describe('readSpentOutput — slashing', () => {
  const coin = (n: number): Coin => ({ txid: n.toString(16).padStart(2, '0').repeat(32), vout: n % 3 });
  const coins = (from: number, count: number): Coin[] => Array.from({ length: count }, (_, i) => coin(from + i));
  const outputs = [{ value: 388_506_207 }];

  it('reads a refund when both stakes spend the same coins', () => {
    expect(read(slashingTx({ refunded: coins(1, 4), outputs })).value).toBe(388_506_207n);
  });

  // Up to three refunded coins, two exempt ones and three of each stake alone.
  const shapes = [1, 2, 3].flatMap((refunded) =>
    [0, 1, 2].flatMap((exempt) =>
      [0, 1, 3].flatMap((left) =>
        [0, 2].flatMap((right) =>
          [false, true].map((old) => ({
            refunded: coins(0x10, refunded),
            exempt: coins(0x20, exempt),
            own: [coins(0x30, left), coins(0x40, right)] as const,
            old,
          })),
        ),
      ),
    ),
  );

  it('finds the refund whatever else the stakes spend, in the present and the earlier form', () => {
    expect(shapes).toHaveLength(108);
    for (const shape of shapes) expect(read(slashingTx({ ...shape, outputs })).value).toBe(388_506_207n);
  });

  it('refuses a refund of coins the stakes do not share', () => {
    const own = [coins(0x30, 1), coins(0x40, 1)] as const;
    const swap = (): string => bareInput(coin(0x30));
    expect(refusal(() => read(slashingTx({ refunded: coins(1, 1), own, outputs, input: swap })))).toBe('malformed');
  });

  it('refuses a refunded coin that carries a signature', () => {
    expect(refusal(() => read(slashingTx({ refunded: coins(1, 2), outputs, input: signedInput })))).toBe('malformed');
  });

  it('refuses evidence that is not a stake', () => {
    expect(refusal(() => read(slashingTx({ refunded: coins(1, 1), outputs, stakeType: '01' })))).toBe('malformed');
  });

  it('refuses bytes that fit two layouts instead of choosing one', () => {
    // Eight coins belong to one stake only, so the present form has 72 bytes
    // ahead of the refund and the earlier form none. This payload reads both
    // ways: `outer` starts at 0, and hides `inner` in its output data at 72.
    const refunded = [coin(1)];
    const own = [coins(0x30, 4), coins(0x40, 4)] as const;
    const refund = refunded.map(bareInput);
    const inner = body([{ value: 1_000_000 }], refund);
    const outer = body([{ value: 1, scripthash: 'ee'.repeat(25), data: inner }], refund);
    expect(outer.length - inner.length).toBe(72 * 2);

    const old = Buffer.from(slashingTx({ refunded, own, outputs, old: true })).toString('hex');
    const evidence = old.slice(0, -body(outputs, refund).length);
    expect(refusal(() => read(bytes(evidence + outer)))).toBe('malformed');
    // Either reading alone is fine.
    expect(read(bytes(evidence + '00'.repeat(72) + inner)).value).toBe(1_000_000n);
    expect(read(bytes(evidence + body([{ value: 1, scripthash: 'ee'.repeat(24), data: inner }], refund))).value).toBe(1n);
  });
});

describe('readSpentOutput — tokens', () => {
  it('names a token after the transaction that created it', () => {
    const raw = tokenTx([{ data: transferData(1000) }]);
    expect(toHex(read(raw).token!.id)).toBe(toHex(sha256d(raw)));
  });

  it('reads amounts and permissions of an existing token', () => {
    const raw = tokenTx([{ value: 3, data: transferData(2n ** 64n - 1n) }, { data: permissionData(3) }], TOKEN);
    expect(read(raw, 0)).toMatchObject({ value: 3n, token: { amount: 2n ** 64n - 1n, permissions: 0 } });
    expect(read(raw, 1).token).toMatchObject({ amount: 0n, permissions: 3 });
    expect(toHex(read(raw, 0).token!.id)).toBe(TOKEN);
  });

  it('reads what a clawback leaves and returns', () => {
    const raw = tokenTx([{ value: 30, data: transferData(600) }, { value: 8 }], TOKEN, '09');
    expect(read(raw, 0).token).toMatchObject({ amount: 600n });
    expect(read(raw, 1).token).toBeUndefined();
  });

  it('sees no token where there is none', () => {
    const plain = [
      { value: 5 }, // change
      { data: transferData(0) },
      { data: permissionData(0) },
      { data: '0306' }, // decimals
      { data: '04024142' }, // symbol
    ];
    const raw = tokenTx(plain, TOKEN);
    plain.forEach((_, vout) => expect(read(raw, vout).token).toBeUndefined());
    // The same bytes outside a token transaction mean something else.
    expect(read(standardTx([{ data: transferData(5) }])).token).toBeUndefined();
  });

  it('refuses a token id of the wrong length', () => {
    expect(refusal(() => read(tokenTx([{ value: 1 }], 'abcd')))).toBe('malformed');
    expect(refusal(() => read(tokenTx([{ value: 1 }], '', '09')))).toBe('malformed');
  });
});

describe('assertSpend', () => {
  /** Spend output `vout` (0 by default) of each funding transaction. */
  const spend = (
    funding: readonly Uint8Array[],
    outputs: ReadonlyArray<{ value: bigint; data?: string }>,
    tokenId?: string,
  ): Transaction => ({
    txType: tokenId === undefined ? TX_TYPE_STANDARD : TX_TYPE_TOKENS,
    ...(tokenId === undefined ? {} : { tokenHash: fromHex(tokenId) }),
    inputs: funding.map((raw) => ({ txid: sha256d(raw), vout: 0 })),
    outputs: outputs.map(({ value, data }) => ({
      value,
      scripthash: fromHex(HASH20),
      ...(data === undefined ? {} : { data: fromHex(data) }),
    })),
  });

  describe('fee', () => {
    const coin = standardTx([{ value: 100_000_000 }]);

    it('accepts exactly the approved fee', () => {
      expect(() => assertSpend(spend([coin], [{ value: 99_999_792n }]), { funding: [coin], fee: 208n })).not.toThrow();
    });

    it('refuses a fee that is off by one, either way', () => {
      const tx = spend([coin], [{ value: 99_999_792n }]);
      for (const fee of [207n, 209n]) {
        expect(refusal(() => assertSpend(tx, { funding: [coin], fee }))).toBe('fee_mismatch');
      }
    });

    it('refuses a coin that a server understated', () => {
      // Reported as 1,000,000, so the wallet planned 999,792 + a fee of 208.
      const tx = spend([coin], [{ value: 999_792n }]);
      expect(() => assertSpend(tx, { funding: [coin], fee: 208n })).toThrow(/fee of 99000208, not the approved 208/);
    });

    it('refuses to spend more than the inputs hold', () => {
      const tx = spend([coin], [{ value: 100_000_001n }]);
      for (const fee of [0n, -1n]) {
        expect(refusal(() => assertSpend(tx, { funding: [coin], fee }))).toBe('fee_mismatch');
      }
    });

    it('sums above the safe integer range exactly', () => {
      const big = standardTx([{ value: 2n ** 63n + 1n }]);
      const bigger = standardTx([{ value: 2n ** 63n + 3n }]);
      const tx = spend([big, bigger], [{ value: 2n ** 63n }, { value: 2n ** 63n }]);
      expect(() => assertSpend(tx, { funding: [big, bigger], fee: 4n })).not.toThrow();
      expect(refusal(() => assertSpend(tx, { funding: [big, bigger], fee: 5n }))).toBe('fee_mismatch');
    });
  });

  describe('funding', () => {
    const a = standardTx([{ value: 10 }, { value: 20 }]);
    const b = standardTx([{ value: 300 }]);

    it('takes the transactions in any order, once each, and ignores extra ones', () => {
      const tx: Transaction = {
        ...spend([a, b], [{ value: 329n }]),
        inputs: [
          { txid: sha256d(a), vout: 1 },
          { txid: sha256d(b), vout: 0 },
          { txid: sha256d(a), vout: 0 },
        ],
      };
      expect(() => assertSpend(tx, { funding: [standardTx([{ value: 1 }]), b, a], fee: 1n })).not.toThrow();
    });

    it('needs one for every input, also those signed elsewhere', () => {
      const tx = spend([a, b], [{ value: 309n }]);
      expect(refusal(() => assertSpend(tx, { funding: [a], fee: 1n }))).toBe('funding_missing');
      expect(refusal(() => assertSpend(tx, { funding: [], fee: 1n }))).toBe('funding_missing');
    });

    it('refuses an altered transaction: its hash belongs to nobody', () => {
      const cheaper = standardTx([{ value: 299 }]);
      expect(refusal(() => assertSpend(spend([b], [{ value: 299n }]), { funding: [cheaper], fee: 0n }))).toBe('funding_missing');
    });

    it('works with funding this package serialized', () => {
      const raw = serialize({
        txType: TX_TYPE_STANDARD,
        inputs: [{ txid: new Uint8Array(32), vout: 0, siglist: [], redeemScript: new Uint8Array(0) }],
        outputs: [{ value: 50n, scripthash: fromHex(HASH20) }],
      });
      expect(() => assertSpend(spend([raw], [{ value: 49n }]), { funding: [raw], fee: 1n })).not.toThrow();
    });
  });

  describe('tokens', () => {
    const native = standardTx([{ value: 1000 }]);
    const held = tokenTx([{ data: transferData(500) }], TOKEN);
    const minter = tokenTx([{ data: permissionData(1) }], TOKEN);
    const admin = tokenTx([{ data: permissionData(3) }], TOKEN);
    const foreign = tokenTx([{ data: transferData(1) }], OTHER_TOKEN);
    const check = (funding: Uint8Array[], data: string[], tokenId: string | undefined = TOKEN) => () =>
      assertSpend(spend(funding, data.map((d) => ({ value: 0n, data: d })), tokenId), {
        funding,
        fee: funding.includes(native) ? 1000n : 0n,
      });

    it('accepts a transfer that keeps every unit', () => {
      expect(check([held, native], [transferData(200), transferData(300)])).not.toThrow();
    });

    it('refuses a transfer that loses or invents units', () => {
      expect(refusal(check([held, native], [transferData(499)]))).toBe('token_mismatch');
      expect(refusal(check([held, native], [transferData(501)]))).toBe('token_mismatch');
    });

    it('refuses to burn a hidden token in a standard transaction', () => {
      const tx = spend([held, native], [{ value: 990n }]);
      expect(refusal(() => assertSpend(tx, { funding: [held, native], fee: 10n }))).toBe('token_mismatch');
    });

    it('refuses to burn permissions in a standard transaction', () => {
      const tx = spend([minter, native], [{ value: 990n }]);
      expect(refusal(() => assertSpend(tx, { funding: [minter, native], fee: 10n }))).toBe('token_mismatch');
    });

    it('refuses to burn another token', () => {
      expect(refusal(check([held, foreign], [transferData(500)]))).toBe('token_mismatch');
      expect(refusal(check([held, foreign], [transferData(501)]))).toBe('token_mismatch');
    });

    it('refuses to burn a token while creating one', () => {
      expect(refusal(check([held], [transferData(500)], ''))).toBe('token_mismatch');
    });

    it('lets a creation issue what it likes', () => {
      expect(check([native], [transferData(1_000_000), permissionData(3)], '')).not.toThrow();
    });

    it('lets the mint permission issue more, but not lose any', () => {
      expect(check([held, minter], [transferData(9000), permissionData(1)])).not.toThrow();
      expect(refusal(check([held, minter], [transferData(400), permissionData(1)]))).toBe('token_mismatch');
    });

    it('refuses to drop a permission, but lets it be split', () => {
      expect(refusal(check([held, minter], [transferData(500)]))).toBe('token_mismatch');
      expect(refusal(check([admin], [permissionData(1)]))).toBe('token_mismatch');
      expect(check([admin], [permissionData(1), permissionData(2)])).not.toThrow();
    });

    it('does not let the clawback permission mint', () => {
      const clawer = tokenTx([{ data: permissionData(2) }], TOKEN);
      expect(refusal(check([held, clawer], [transferData(501), permissionData(2)]))).toBe('token_mismatch');
    });
  });

  it('tells an untyped caller what is missing', () => {
    const coin = standardTx([{ value: 1 }]);
    const tx = spend([coin], [{ value: 1n }]);
    for (const bad of [undefined, null, 1, {}, { funding: [coin] }, { funding: [coin], fee: 0 }, { fee: 0n }]) {
      expect(() => assertSpend(tx, bad as never)).toThrow(/spend proof is required/);
    }
    const hex = Buffer.from(coin).toString('hex');
    expect(() => assertSpend(tx, { funding: [hex as never], fee: 0n })).toThrow(/raw bytes/);
  });
});
