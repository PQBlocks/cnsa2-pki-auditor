'use strict';

// Minimal DER (X.690) TLV walker — reads exactly the two nested structures
// S9/S11 need: the Certificate as a TLV tree, and the SPKI AlgorithmIdentifier
// OID inside it. This is not a cryptographic primitive and does not replace
// node:crypto; it only walks lengths and tags to locate an OID.

function readLength(buf, offset) {
  const first = buf[offset];
  if (first < 0x80) return { length: first, headerLen: 1 };
  const n = first & 0x7f;
  if (n === 0 || n > 4) throw new Error('DER: unsupported length encoding');
  let length = 0;
  for (let i = 0; i < n; i += 1) length = (length << 8) | buf[offset + 1 + i];
  return { length, headerLen: 1 + n };
}

function readNode(buf, offset, end, depth) {
  if (depth > 16) throw new Error('DER: nesting too deep');
  if (offset >= end) throw new Error('DER: truncated input');
  const tag = buf[offset];
  const { length, headerLen } = readLength(buf, offset + 1);
  const headerTotal = 1 + headerLen;
  const valueStart = offset + headerTotal;
  const valueEnd = valueStart + length;
  if (valueEnd > end) throw new Error('DER: length out of bounds');

  const isConstructed = (tag & 0x20) !== 0;
  const node = { tag, constructed: isConstructed, offset, length, valueStart, valueEnd, children: [] };
  if (isConstructed) {
    let pos = valueStart;
    while (pos < valueEnd) {
      const child = readNode(buf, pos, valueEnd, depth + 1);
      node.children.push(child);
      pos = child.valueEnd;
    }
  }
  return node;
}

function oidToDots(content) {
  const dots = [];
  const first = content[0];
  dots.push(Math.floor(first / 40), first % 40);
  let value = 0;
  for (let i = 1; i < content.length; i += 1) {
    value = value * 128 + (content[i] & 0x7f);
    if ((content[i] & 0x80) === 0) {
      dots.push(value);
      value = 0;
    }
  }
  return dots.join('.');
}

// Walk Certificate → tbsCertificate → subjectPublicKeyInfo → algorithm → OID.
function findSpkiAlgorithmOid(der) {
  const root = readNode(der, 0, der.length, 0);
  if (root.tag !== 0x30) throw new Error('DER: certificate is not a SEQUENCE');
  const [tbs] = root.children;
  if (!tbs || tbs.tag !== 0x30) throw new Error('DER: missing tbsCertificate SEQUENCE');
  // tbsCertificate fields: version[0], serial, signature, issuer, validity, subject, subjectPublicKeyInfo
  const spki = tbs.children.find((c, idx) => {
    if (c.tag !== 0x30) return false;
    // The SPKI is the first SEQUENCE after the issuer/validity/subject fields
    // whose first child is itself a SEQUENCE (the AlgorithmIdentifier).
    return idx >= 6 && c.children.length >= 2 && c.children[0].tag === 0x30 && c.children[1].tag === 0x03;
  });
  if (!spki) throw new Error('DER: subjectPublicKeyInfo not found');
  const algorithm = spki.children[0];
  const oidNode = algorithm.children[0];
  if (!oidNode || oidNode.tag !== 0x06) throw new Error('DER: SPKI algorithm OID not found');
  return oidToDots(der.subarray(oidNode.valueStart, oidNode.valueEnd));
}

module.exports = { findSpkiAlgorithmOid };
