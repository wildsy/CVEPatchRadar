import crypto from "crypto";

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const TOTP_PERIOD_SEC = 30;
const TOTP_DIGITS = 6;

export function base32Encode(buf: Buffer): string {
  let bits = 0;
  let value = 0;
  let out = "";
  for (let i = 0; i < buf.length; i++) {
    value = (value << 8) | buf[i];
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return out;
}

export function base32Decode(input: string): Buffer {
  const clean = input.toUpperCase().replace(/[^A-Z2-7]/g, "");
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (let i = 0; i < clean.length; i++) {
    const idx = BASE32_ALPHABET.indexOf(clean[i]);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

/** Generate a 160-bit CSPRNG Base32 TOTP secret (RFC 6238). */
export function generateTotpSecret(): string {
  return base32Encode(crypto.randomBytes(20));
}

export function buildOtpAuthUri(secret: string, username: string): string {
  const issuer = "CVEPatchRadar";
  const label = encodeURIComponent(`${issuer}:${username}`);
  const params = new URLSearchParams({
    secret,
    issuer,
    algorithm: "SHA1",
    digits: String(TOTP_DIGITS),
    period: String(TOTP_PERIOD_SEC),
  });
  return `otpauth://totp/${label}?${params.toString()}`;
}

function getTotpKey(): Buffer {
  const dedicated = process.env.TOTP_ENCRYPTION_KEY?.trim();
  const seed = dedicated || `${process.env.DATABASE_URL || "local"}:cvepatchradar-totp-v1`;
  return crypto.createHash("sha256").update(seed).digest();
}

/** Encrypts a TOTP secret at rest using AES-256-GCM (`iv:tag:ciphertext` hex). */
export function encryptTotpSecret(secret: string): string {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", getTotpKey(), iv);
  const enc = Buffer.concat([cipher.update(secret, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString("hex")}:${tag.toString("hex")}:${enc.toString("hex")}`;
}

export function decryptTotpSecret(payload: string): string | null {
  const parts = payload.split(":");
  if (parts.length !== 3) return null;
  const [ivHex, tagHex, encHex] = parts;
  if (!ivHex || !tagHex || !encHex) return null;
  try {
    const decipher = crypto.createDecipheriv(
      "aes-256-gcm",
      getTotpKey(),
      Buffer.from(ivHex, "hex")
    );
    decipher.setAuthTag(Buffer.from(tagHex, "hex"));
    const dec = Buffer.concat([
      decipher.update(Buffer.from(encHex, "hex")),
      decipher.final(),
    ]);
    return dec.toString("utf8");
  } catch {
    return null;
  }
}

function computeHotp(secretBase32: string, step: number): string {
  const key = base32Decode(secretBase32);
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const hmac = crypto.createHmac("sha1", key).update(counter).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  return String(code % 10 ** TOTP_DIGITS).padStart(TOTP_DIGITS, "0");
}

/**
 * Constant-time RFC 6238 TOTP verifier (±1 time step clock skew)
 * with strict replay protection (`step > lastStep`).
 */
export function verifyTotpCode(
  secretBase32: string,
  rawCode: string,
  lastStep?: number | null
): { valid: boolean; step: number | null } {
  const clean = rawCode.replace(/\s+/g, "");
  if (!/^\d{6}$/.test(clean)) {
    return { valid: false, step: null };
  }
  const currentStep = Math.floor(Date.now() / 1000 / TOTP_PERIOD_SEC);
  const inputBuf = Buffer.from(clean, "utf8");

  for (const delta of [0, -1, 1]) {
    const candidateStep = currentStep + delta;
    if (candidateStep < 0) continue;
    if (lastStep != null && candidateStep <= lastStep) continue;
    const expected = computeHotp(secretBase32, candidateStep);
    const expectedBuf = Buffer.from(expected, "utf8");
    if (
      expectedBuf.length === inputBuf.length &&
      crypto.timingSafeEqual(expectedBuf, inputBuf)
    ) {
      return { valid: true, step: candidateStep };
    }
  }
  return { valid: false, step: null };
}
