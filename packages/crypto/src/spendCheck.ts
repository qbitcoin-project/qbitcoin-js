// Shared by the native and the Bitcoin spend checks (funding.ts, btc/funding.ts).

/**
 * Why a spend was refused:
 *
 *  - `funding_missing`:  no raw transaction was given for an input;
 *  - `txid_mismatch`:    the raw transaction is not the one that was asked for;
 *  - `malformed`:        its bytes do not parse;
 *  - `unsupported_type`: its type has no outputs to spend, or is not known;
 *  - `output_missing`:   it has no output with that index;
 *  - `wrong_lock`:       the output is not locked to the signing key;
 *  - `fee_mismatch`:     inputs − outputs is not the approved fee;
 *  - `token_mismatch`:   tokens or token permissions would be lost.
 */
export type SpendCheckCode =
  | 'funding_missing'
  | 'txid_mismatch'
  | 'malformed'
  | 'unsupported_type'
  | 'output_missing'
  | 'wrong_lock'
  | 'fee_mismatch'
  | 'token_mismatch';

/** A spend that must not be signed. Branch on `code`. */
export class SpendCheckError extends Error {
  readonly code: SpendCheckCode;

  constructor(code: SpendCheckCode, message: string, options?: { readonly cause?: unknown }) {
    super(message, options);
    this.name = 'SpendCheckError';
    this.code = code;
  }
}

/**
 * What a signature does not cover but the signer has to know: where the money
 * comes from and how much of it becomes the fee.
 */
export interface SpendProof {
  /**
   * The raw transaction behind EVERY input, signed here or not, in any order.
   * Each one is identified by its own hash, so a wrong one cannot pass for
   * another. One transaction that funds several inputs is given once.
   */
  readonly funding: readonly Uint8Array[];
  /** The exact fee the user approved, in atomic units — not a recomputed one. */
  readonly fee: bigint;
}

/** Guard for callers without types, e.g. code written for 1.x. */
export function requireSpendProof(proof: SpendProof): void {
  const p = proof as Partial<SpendProof> | null | undefined;
  if (typeof p !== 'object' || p === null || !Array.isArray(p.funding) || typeof p.fee !== 'bigint') {
    throw new TypeError('A spend proof is required: { funding: Uint8Array[], fee: bigint }');
  }
  if (!p.funding.every((raw) => raw instanceof Uint8Array)) {
    throw new TypeError('Spend proof: every funding transaction must be raw bytes (Uint8Array)');
  }
}

/** Refuse unless inputs − outputs is exactly the approved fee. */
export function requireExactFee(
  inputs: ReadonlyArray<{ readonly value: bigint }>,
  outputs: ReadonlyArray<{ readonly value: bigint }>,
  approved: bigint,
): void {
  const sum = (items: ReadonlyArray<{ readonly value: bigint }>): bigint =>
    items.reduce((total, item) => total + item.value, 0n);
  const fee = sum(inputs) - sum(outputs);
  if (fee < 0n) {
    throw new SpendCheckError('fee_mismatch', `The outputs exceed the inputs by ${-fee}`);
  }
  if (fee !== approved) {
    throw new SpendCheckError('fee_mismatch', `This transaction pays a fee of ${fee}, not the approved ${approved}`);
  }
}
