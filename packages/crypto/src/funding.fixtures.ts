// Raw funding transactions for tests, written out as hex by hand-made helpers
// that share no code with the package: a mistake in the package's encoders or
// readers must not cancel itself out here.

import { createHash } from 'node:crypto';

export const le = (value: bigint | number, bytes: number): string =>
  Buffer.from(
    Array.from({ length: bytes }, (_, i) => Number((BigInt(value) >> BigInt(8 * i)) & 0xffn)),
  ).toString('hex');

export const vi = (n: number): string =>
  n < 0xfd ? le(n, 1) : n <= 0xffff ? `fd${le(n, 2)}` : `fe${le(n, 4)}`;

export const vs = (hex: string): string => vi(hex.length / 2) + hex;

const list = (items: readonly string[]): string => vi(items.length) + items.join('');

export const bytes = (hex: string): Uint8Array => Uint8Array.from(Buffer.from(hex, 'hex'));

export const sha256d = (raw: Uint8Array): Uint8Array =>
  Uint8Array.from(createHash('sha256').update(createHash('sha256').update(raw).digest()).digest());

// ─── Native ──────────────────────────────────────────────────────────

export interface Coin {
  readonly txid: string;
  readonly vout: number;
}

/** An input with a signature and a redeem script. */
export const signedInput = ({ txid, vout }: Coin): string =>
  txid + vi(vout) + list([vs('0101aabb')]) + vs('51');

/** An input spent without either. */
export const bareInput = ({ txid, vout }: Coin): string => txid + vi(vout) + '0000';

export interface OutputShape {
  readonly value?: bigint | number;
  readonly scripthash?: string;
  readonly data?: string;
}

const output = ({ value = 0, scripthash = '11'.repeat(20), data = '' }: OutputShape): string =>
  le(value, 8) + vs(scripthash) + vs(data);

const DEFAULT_INPUT = signedInput({ txid: 'c0'.repeat(32), vout: 0 });

export const body = (outputs: readonly OutputShape[], inputs: readonly string[] = [DEFAULT_INPUT]): string =>
  list(inputs) + list(outputs.map(output));

export const standardTx = (outputs: readonly OutputShape[]): Uint8Array => bytes(`01${body(outputs)}`);

/** A transaction of a token; without `tokenId`, the one that creates it. */
export const tokenTx = (outputs: readonly OutputShape[], tokenId = '', type = '04'): Uint8Array =>
  bytes(type + vs(tokenId) + body(outputs));

export const transferData = (amount: bigint | number): string => `01${le(amount, 8)}`;
export const permissionData = (mask: number): string => `02${le(mask, 1)}`;

export interface SlashingShape {
  /** Coins both stakes spend and the transaction refunds. */
  readonly refunded: readonly Coin[];
  /** Coins both stakes spend that are not refunded. */
  readonly exempt?: readonly Coin[];
  /** Coins only one of the stakes spends. */
  readonly own?: readonly [readonly Coin[], readonly Coin[]];
  readonly outputs: readonly OutputShape[];
  /** The form used before unrefunded coins were stated. */
  readonly old?: boolean;
  /** Overrides how the refunded coins are written. */
  readonly input?: (coin: Coin) => string;
  readonly stakeType?: string;
}

export function slashingTx(shape: SlashingShape): Uint8Array {
  const { refunded, exempt = [], own = [[], []], outputs, old = false, input = bareInput, stakeType = '02' } = shape;
  const stakes = own.map((coins) => [...refunded, ...exempt, ...coins]);
  const evidence = stakes.map(
    (coins, i) =>
      `a${i}`.repeat(32) + '6a7b1c2d' + `d${i}`.repeat(32) +
      vs(stakeType + body([{ value: 999 }], coins.map(signedInput))),
  );
  const stated = stakes.flatMap((coins) => coins.slice(refunded.length).map(() => le(700, 8) + le(20, 1)));
  return bytes(`05${evidence.join('')}${old ? '' : stated.join('')}${body(outputs, refunded.map(input))}`);
}

// ─── Bitcoin ─────────────────────────────────────────────────────────

/** A segwit transaction paying `outputs`, as `[satoshi, scriptPubKey]`. */
export function segwitTx(outputs: ReadonlyArray<readonly [bigint, string]>): { raw: Uint8Array; txid: string } {
  const head = '02000000';
  const core =
    list(['7e'.repeat(32) + le(4, 4) + vs('') + 'fdffffff']) +
    list(outputs.map(([value, script]) => le(value, 8) + vs(script)));
  const locktime = le(850_000, 4);
  const witness = list([vs('30'.repeat(71)), vs('02'.repeat(33))]);
  return {
    raw: bytes(`${head}0001${core}${witness}${locktime}`),
    txid: Buffer.from(sha256d(bytes(head + core + locktime)).reverse()).toString('hex'),
  };
}
