/**
 * `siwx` Solana (`solana`) namespace profile — SIWS layout plus the off-chain message v1 envelope
 * (sRFC 38).
 */

import { equalBytes } from "@noble/curves/utils.js";
import { base58 } from "@scure/base";

import type { AccountId } from "../core/account.ts";
import { createAccountId } from "../core/account.ts";
import { SiwxError, fieldError, syntaxError } from "../core/error.ts";
import { MAX_MESSAGE_BYTES } from "../core/limits.ts";
import type { Message } from "../core/message.ts";
import type { Namespace } from "../core/namespace.ts";
import { settle } from "../core/namespace.ts";
import { utf8Encode } from "../core/utf8.ts";
import { addressBytes, b58, canonicalPoint, validateAddress } from "./address.ts";
import { verifyEddsa } from "./ed25519.ts";
import { format as formatSiws, parseBytes as parseSiws } from "./siws.ts";

export { validateAddress } from "./address.ts";
export * as siws from "./siws.ts";

const NAMESPACE = "solana";
const CHAIN_NAME = "Solana";
const OFFCHAIN_DOMAIN = new Uint8Array([0xff, ...utf8Encode("solana offchain")]);

/**
 * CAIP-2 reference for a Solana `chainId`.
 *
 * Cluster aliases `mainnet|testnet|devnet|localnet` (optionally `solana:`-prefixed) map to the
 * cluster genesis hash, truncated to CAIP-2's 32-char reference limit; `localnet` maps to
 * `localnet`. A well-formed CAIP-2 genesis-hash reference — base58, at most 32 chars — is also
 * accepted verbatim.
 */
function chainReference(chainId: string): string {
  const base = chainId.startsWith("solana:") ? chainId.slice(7) : chainId;
  switch (base) {
    case "mainnet":
      return "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp";
    case "testnet":
      return "4uhcVJyU9pJkvQyS88uRDiswHXSCkY3z";
    case "devnet":
      return "EtWTRABZaYq6iMfeYKouRu166VU2xqa1";
    case "localnet":
      return "localnet";
    default:
      break;
  }
  let valid = base.length > 0 && base.length <= 32;
  if (valid) {
    try {
      base58.decode(base);
    } catch {
      valid = false;
    }
  }
  if (!valid) {
    throw fieldError("chainId", "unknown Solana cluster or malformed CAIP-2 reference");
  }
  return base;
}

type Envelope = {
  signer: Uint8Array;
  content: Uint8Array;
};

function invalidEnvelope(): SiwxError {
  return syntaxError("InvalidEnvelope");
}

/** Decode the v1 envelope at the start of `signed`. */
function decodeEnvelope(signed: Uint8Array): Envelope {
  if (signed.length < 18) {
    throw invalidEnvelope();
  }
  const version = signed[16] ?? 0;
  if (version !== 1) {
    throw new SiwxError({ code: "Unsupported", reason: "off-chain message version" });
  }
  const count = signed[17] ?? 0;
  // SIWS 1.1 requires exactly one signer.
  if (count !== 1) {
    throw invalidEnvelope();
  }
  const signers = signed.subarray(18, 50);
  if (signers.length !== 32) {
    throw invalidEnvelope();
  }
  const content = signed.subarray(50);
  if (content.length === 0) {
    throw invalidEnvelope();
  }
  return { signer: signers.subarray(0, 32), content };
}

/**
 * Wrap `text` in the off-chain message v1 envelope for `signer` (validated as an SIWS address).
 *
 * @throws {SiwxError} `InvalidField` `address`.
 */
export function offchainMessage(text: string, signer: string): Uint8Array {
  const signerBytes = addressBytes(signer);
  canonicalPoint(signerBytes);
  const textBytes = utf8Encode(text);
  const out = new Uint8Array(18 + 32 + textBytes.length);
  out.set(OFFCHAIN_DOMAIN, 0);
  out[16] = 1;
  out[17] = 1;
  out.set(signerBytes, 18);
  out.set(textBytes, 50);
  return out;
}

function svmAccount(message: Message): AccountId {
  validateAddress(message.address);
  return createAccountId(NAMESPACE, chainReference(message.chainId), message.address);
}

/** Create the Solana namespace profile. */
export function svm(): Namespace {
  return {
    namespace: NAMESPACE,
    label: CHAIN_NAME,
    account: svmAccount,
    format(message: Message): string {
      svmAccount(message);
      return formatSiws(message);
    },
    parse(signed: Uint8Array): Message {
      if (signed.length > MAX_MESSAGE_BYTES) {
        throw new SiwxError({
          code: "MessageTooLarge",
          length: signed.length,
          max: MAX_MESSAGE_BYTES,
        });
      }
      if (
        signed.length >= OFFCHAIN_DOMAIN.length &&
        equalBytes(signed.subarray(0, OFFCHAIN_DOMAIN.length), OFFCHAIN_DOMAIN)
      ) {
        const env = decodeEnvelope(signed);
        const message = parseSiws(env.content);
        const expected = addressBytes(message.address);
        if (!equalBytes(env.signer, expected)) {
          throw new SiwxError({
            code: "Mismatch",
            field: "address",
            expected: message.address,
            actual: b58(env.signer),
          });
        }
        return message;
      }
      return parseSiws(signed);
    },
    verify: async (message: Message, signed: Uint8Array, signature: Uint8Array) =>
      settle(() => verifyEddsa(message, signed, signature)),
  };
}
