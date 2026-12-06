import { isIP } from "node:net";

/** IPv4 ranges that must never be reachable from a user-supplied URL. */
const V4_BLOCKS: { base: number[]; bits: number; label: string }[] = [
  { base: [0, 0, 0, 0], bits: 8, label: "this-network" },
  { base: [10, 0, 0, 0], bits: 8, label: "private" },
  { base: [100, 64, 0, 0], bits: 10, label: "cgnat" },
  { base: [127, 0, 0, 0], bits: 8, label: "loopback" },
  { base: [169, 254, 0, 0], bits: 16, label: "link-local/metadata" },
  { base: [172, 16, 0, 0], bits: 12, label: "private" },
  { base: [192, 0, 0, 0], bits: 24, label: "protocol-assignment" },
  { base: [192, 0, 2, 0], bits: 24, label: "documentation" },
  { base: [192, 88, 99, 0], bits: 24, label: "relay" },
  { base: [192, 168, 0, 0], bits: 16, label: "private" },
  { base: [198, 18, 0, 0], bits: 15, label: "benchmarking" },
  { base: [198, 51, 100, 0], bits: 24, label: "documentation" },
  { base: [203, 0, 113, 0], bits: 24, label: "documentation" },
  { base: [224, 0, 0, 0], bits: 4, label: "multicast" },
  { base: [240, 0, 0, 0], bits: 4, label: "reserved" },
];

function toInt(octets: number[]): number {
  return ((octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>> 0;
}

function maskFor(bits: number): number {
  return bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
}

export function isPrivateIPv4(ip: string): boolean {
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((p) => !Number.isInteger(p) || p < 0 || p > 255)) {
    return true; // unparseable → treat as unsafe
  }
  const value = toInt(parts);
  return V4_BLOCKS.some(
    (block) => (value & maskFor(block.bits)) >>> 0 === (toInt(block.base) & maskFor(block.bits)) >>> 0,
  );
}

/** Expands an IPv6 literal into 16 bytes, handling "::" and embedded IPv4. */
function ipv6Bytes(ip: string): number[] | null {
  let value = ip.toLowerCase();
  const zone = value.indexOf("%");
  if (zone !== -1) value = value.slice(0, zone);

  let tail: number[] = [];
  if (value.includes(".")) {
    const lastColon = value.lastIndexOf(":");
    const v4 = value.slice(lastColon + 1).split(".").map(Number);
    if (v4.length !== 4 || v4.some((o) => !Number.isInteger(o) || o < 0 || o > 255)) return null;
    tail = [(v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]];
    value = value.slice(0, lastColon + 1);
    if (value.endsWith("::")) value = value.slice(0, -1);
    else if (value.endsWith(":")) value = value.slice(0, -1);
  }

  const halves = value.split("::");
  if (halves.length > 2) return null;

  const parseGroups = (segment: string): number[] | null => {
    if (!segment) return [];
    const groups = segment.split(":").map((g) => parseInt(g, 16));
    if (groups.some((g) => Number.isNaN(g) || g < 0 || g > 0xffff)) return null;
    return groups.flatMap((g) => [g >> 8, g & 0xff]);
  };

  const head = parseGroups(halves[0]);
  const rest = halves.length === 2 ? parseGroups(halves[1]) : null;
  if (!head || (halves.length === 2 && !rest)) return null;

  const headBytes = head;
  const tailBytes = halves.length === 2 ? (rest as number[]) : [];
  const filler = 16 - headBytes.length - tailBytes.length - tail.length;
  if (filler < 0) return null;

  return [...headBytes, ...new Array(filler).fill(0), ...tailBytes, ...tail];
}

export function isPrivateIPv6(ip: string): boolean {
  const bytes = ipv6Bytes(ip);
  if (!bytes) return true;

  const allZero = bytes.every((b) => b === 0);
  if (allZero) return true; // ::

  const loopback = bytes.slice(0, 15).every((b) => b === 0) && bytes[15] === 1;
  if (loopback) return true; // ::1

  // IPv4-mapped (::ffff:0:0/96) and NAT64 (64:ff9b::/96) — judge the embedded IPv4.
  const mapped =
    bytes.slice(0, 10).every((b) => b === 0) && bytes[10] === 0xff && bytes[11] === 0xff;
  if (mapped) return isPrivateIPv4(`${bytes[12]}.${bytes[13]}.${bytes[14]}.${bytes[15]}`);

  if (bytes[0] === 0x00 && bytes[1] === 0x64 && bytes[2] === 0xff && bytes[3] === 0x9b) {
    return isPrivateIPv4(`${bytes[12]}.${bytes[13]}.${bytes[14]}.${bytes[15]}`);
  }

  if ((bytes[0] & 0xfe) === 0xfc) return true; // unique local fc00::/7
  if (bytes[0] === 0xfe && (bytes[1] & 0xc0) === 0x80) return true; // link local fe80::/10
  if (bytes[0] === 0xff) return true; // multicast
  if (bytes[0] === 0x20 && bytes[1] === 0x01 && bytes[2] === 0x0d && bytes[3] === 0xb8) return true; // 2001:db8::/32

  return false;
}

export function isPrivateAddress(ip: string): boolean {
  const version = isIP(ip);
  if (version === 4) return isPrivateIPv4(ip);
  if (version === 6) return isPrivateIPv6(ip);
  return true;
}

export function isPublicAddress(ip: string): boolean {
  return !isPrivateAddress(ip);
}
