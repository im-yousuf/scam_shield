export interface DecodedImage {
  base64: string;
  mimeType: "image/png" | "image/jpeg" | "image/webp";
  width: number;
  height: number;
  bytes: number;
}

const MAX_BYTES = 4 * 1024 * 1024;
const MAX_SIDE = 6000;
const MAX_PIXELS = 12_000_000;

function pngSize(buf: Buffer): { width: number; height: number } | null {
  if (buf.length < 24) return null;
  // IHDR is always the first chunk: 8-byte signature, 4-byte length, "IHDR".
  if (buf.toString("ascii", 12, 16) !== "IHDR") return null;
  return { width: buf.readUInt32BE(16), height: buf.readUInt32BE(20) };
}

function jpegSize(buf: Buffer): { width: number; height: number } | null {
  let offset = 2;
  while (offset + 9 < buf.length) {
    if (buf[offset] !== 0xff) return null;
    const marker = buf[offset + 1];
    const length = buf.readUInt16BE(offset + 2);
    const isSof = marker >= 0xc0 && marker <= 0xcf && marker !== 0xc4 && marker !== 0xc8 && marker !== 0xcc;
    if (isSof) {
      return { height: buf.readUInt16BE(offset + 5), width: buf.readUInt16BE(offset + 7) };
    }
    offset += 2 + length;
  }
  return null;
}

function webpSize(buf: Buffer): { width: number; height: number } | null {
  const format = buf.toString("ascii", 12, 16);
  if (format === "VP8X" && buf.length >= 30) {
    return { width: buf.readUIntLE(24, 3) + 1, height: buf.readUIntLE(27, 3) + 1 };
  }
  if (format === "VP8 " && buf.length >= 30) {
    return { width: buf.readUInt16LE(26) & 0x3fff, height: buf.readUInt16LE(28) & 0x3fff };
  }
  if (format === "VP8L" && buf.length >= 25) {
    const bits = buf.readUInt32LE(21);
    return { width: (bits & 0x3fff) + 1, height: ((bits >> 14) & 0x3fff) + 1 };
  }
  return null;
}

/**
 * Parses a data URL, verifies that the declared MIME type matches the real magic bytes,
 * and bounds the decoded size and dimensions (decompression-bomb guard).
 * Returns null for anything that does not check out.
 */
export function decodeImageDataUrl(raw: string): DecodedImage | null {
  const match = /^data:(image\/(?:png|jpeg|jpg|webp));base64,([A-Za-z0-9+/=\s]+)$/.exec(raw.trim());
  if (!match) return null;

  const declared = match[1].toLowerCase();
  const base64 = match[2].replace(/\s+/g, "");
  if (!base64) return null;

  const buf = Buffer.from(base64, "base64");
  if (buf.length === 0 || buf.length > MAX_BYTES) return null;

  let mimeType: DecodedImage["mimeType"];
  let size: { width: number; height: number } | null = null;

  if (buf.length > 8 && buf.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) {
    mimeType = "image/png";
    size = pngSize(buf);
  } else if (buf.length > 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    mimeType = "image/jpeg";
    size = jpegSize(buf);
  } else if (buf.length > 16 && buf.toString("ascii", 0, 4) === "RIFF" && buf.toString("ascii", 8, 12) === "WEBP") {
    mimeType = "image/webp";
    size = webpSize(buf);
  } else {
    return null;
  }

  // The declared type must match what the bytes actually are.
  const declaredNormalized = declared === "image/jpg" ? "image/jpeg" : declared;
  if (declaredNormalized !== mimeType) return null;

  if (!size || !size.width || !size.height) return null;
  if (size.width > MAX_SIDE || size.height > MAX_SIDE) return null;
  if (size.width * size.height > MAX_PIXELS) return null;

  return { base64, mimeType, width: size.width, height: size.height, bytes: buf.length };
}
