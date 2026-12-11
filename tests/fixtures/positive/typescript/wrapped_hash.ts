import crypto from "crypto";

export function digestForCache(input: string): string {
  return crypto.createHash("sha256").update(input).digest("hex");
}
