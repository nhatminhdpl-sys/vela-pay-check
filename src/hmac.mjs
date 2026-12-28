import { createHmac, timingSafeEqual } from 'node:crypto';

function decodeSecret(secret) {
  if (secret.startsWith('whsec_')) {
    return Buffer.from(secret.slice(6), 'base64');
  }
  return Buffer.from(secret, 'utf8');
}

function parseSignatureHeader(sigHeader, explicitTs) {
  const trimmed = sigHeader.trim();

  // Stripe-style: t=1766880000,v1=<hex>[,v1=<hex>]
  if (/(^|,)\s*t=/.test(trimmed) && trimmed.includes('v1=')) {
    let ts = explicitTs;
    const candidates = [];
    for (const part of trimmed.split(',')) {
      const eq = part.indexOf('=');
      if (eq === -1) continue;
      const k = part.slice(0, eq).trim();
      const v = part.slice(eq + 1).trim();
      if (k === 't' && ts === undefined) ts = v;
      if (k === 'v1' && v) candidates.push({ encoding: 'hex', sig: v });
    }
    return { format: 'stripe', ts, candidates };
  }

  // Standard Webhooks style: v1,<base64> (space-separated versions)
  if (/(^|\s)v1,[A-Za-z0-9+/=]+/.test(trimmed)) {
    const candidates = [];
    for (const token of trimmed.split(/\s+/)) {
      if (token.startsWith('v1,')) {
        candidates.push({ encoding: 'base64', sig: token.slice(3) });
      }
    }
    return { format: 'standard-webhooks', ts: explicitTs, candidates };
  }

  // Raw hex (64 chars) or base64 (44 chars) HMAC-SHA256
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    return { format: 'hex', ts: explicitTs, candidates: [{ encoding: 'hex', sig: trimmed }] };
  }
  if (/^[A-Za-z0-9+/]{43}=$/.test(trimmed)) {
    return { format: 'base64', ts: explicitTs, candidates: [{ encoding: 'base64', sig: trimmed }] };
  }

  return { format: 'unknown', ts: explicitTs, candidates: [] };
}

function safeEqual(aBuf, bBuf) {
  if (aBuf.length !== bBuf.length) return false;
  return timingSafeEqual(aBuf, bBuf);
}

export function verifyWebhookHmac({
  secret,
  payload,
  sig,
  ts,
  tolerance = 300,
  now = Math.floor(Date.now() / 1000),
  webhookId,
}) {
  if (typeof secret !== 'string' || secret.length === 0) {
    return { valid: false, reason: 'Secret must be non-empty' };
  }
  if (typeof sig !== 'string' || sig.trim().length === 0) {
    return { valid: false, reason: 'Signature header must be non-empty' };
  }
  const bodyBuf = Buffer.isBuffer(payload) ? payload : Buffer.from(String(payload), 'utf8');
  const parsed = parseSignatureHeader(sig, ts !== undefined ? String(ts) : undefined);

  if (parsed.candidates.length === 0) {
    return { valid: false, format: parsed.format, reason: 'Unrecognized HMAC signature format' };
  }

  let parsedTs = null;
  if (parsed.ts !== undefined && parsed.ts !== '') {
    if (!/^\d+$/.test(String(parsed.ts))) {
      return { valid: false, format: parsed.format, reason: 'Invalid unix timestamp' };
    }
    parsedTs = Number(parsed.ts);
    const skew = Math.abs(now - parsedTs);
    if (skew > tolerance) {
      return {
        valid: false,
        format: parsed.format,
        timestamp: parsedTs,
        skewSeconds: skew,
        toleranceSeconds: tolerance,
        reason: `Replay timestamp outside tolerance (${skew}s > ${tolerance}s)`,
      };
    }
  }

  const key = decodeSecret(secret);
  let signedBytes;
  if (parsed.format === 'stripe' && parsedTs !== null) {
    signedBytes = Buffer.concat([Buffer.from(`${parsedTs}.`, 'utf8'), bodyBuf]);
  } else if (parsed.format === 'standard-webhooks' && parsedTs !== null) {
    const prefix = webhookId ? `${webhookId}.${parsedTs}.` : `${parsedTs}.`;
    signedBytes = Buffer.concat([Buffer.from(prefix, 'utf8'), bodyBuf]);
  } else {
    signedBytes = bodyBuf;
  }

  const expectedDigest = createHmac('sha256', key).update(signedBytes).digest();
  let matched = false;
  for (const cand of parsed.candidates) {
    const candBuf = Buffer.from(cand.sig, cand.encoding);
    if (safeEqual(expectedDigest, candBuf)) {
      matched = true;
      break;
    }
  }

  return {
    valid: matched,
    format: parsed.format,
    ...(parsedTs !== null ? { timestamp: parsedTs, skewSeconds: Math.abs(now - parsedTs) } : {}),
    ...(matched ? {} : { reason: 'HMAC-SHA256 signature mismatch' }),
  };
}
