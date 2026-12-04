/** The receipt of the call that runs now (spec 1.3, §12.1), set by the SDK's wrapper around the
 * tool function in the same process; `requireReceipt` reads it. Its own module so the wrapper and
 * the tool side share it without importing each other. Node only. */
import { AsyncLocalStorage } from "node:async_hooks";
import { createHash } from "node:crypto";
import { canonicalBytes } from "./jcs.js";

/** What a tool is handed with its arguments (§12.1). */
export interface CheckReceiptPass {
  check_receipt: Record<string, any>;
  check_receipt_sig: string;
  service_key_id: string;
  args_salt: string;
  disclosed_salt: string | null;
}

export const currentReceipt = new AsyncLocalStorage<CheckReceiptPass | null>();

/** `sha256(args_salt || JCS(arguments))` (§12.1). */
export function argsHash(argsSalt: string, args: unknown): string {
  if (typeof argsSalt !== "string" || !/^[0-9a-f]{32}$/.test(argsSalt))
    throw new Error("args_salt must be 32 lowercase hex characters");
  return createHash("sha256").update(Buffer.from(argsSalt, "hex")).update(canonicalBytes(args)).digest("hex");
}
