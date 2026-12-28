export function crc16CcittFalse(input) {
  let crc = 0xffff;
  for (let i = 0; i < input.length; i += 1) {
    crc ^= (input.charCodeAt(i) & 0xff) << 8;
    for (let bit = 0; bit < 8; bit += 1) {
      crc = (crc & 0x8000) !== 0 ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
    }
  }
  return crc.toString(16).toUpperCase().padStart(4, '0');
}

export function parseTlv(payload) {
  const tags = [];
  let offset = 0;
  while (offset < payload.length) {
    if (offset + 4 > payload.length) {
      return { ok: false, error: `Truncated TLV header at offset ${offset}` };
    }
    const id = payload.slice(offset, offset + 2);
    const lenStr = payload.slice(offset + 2, offset + 4);
    if (!/^\d{2}$/.test(id) || !/^\d{2}$/.test(lenStr)) {
      return { ok: false, error: `Non-numeric TLV tag or length at offset ${offset}` };
    }
    const length = Number(lenStr);
    const valueStart = offset + 4;
    const valueEnd = valueStart + length;
    if (valueEnd > payload.length) {
      return { ok: false, error: `Tag ${id} length ${length} exceeds payload bounds at offset ${offset}` };
    }
    tags.push({ id, length, value: payload.slice(valueStart, valueEnd) });
    offset = valueEnd;
  }
  return { ok: true, tags };
}

export function validateEmvco(raw) {
  if (typeof raw !== 'string' || raw.trim().length === 0) {
    return { valid: false, reason: 'EMVCo QR payload must be a non-empty string' };
  }
  const payload = raw.trim();
  const parsed = parseTlv(payload);
  if (!parsed.ok) {
    return { valid: false, reason: parsed.error };
  }

  const byId = new Map();
  for (const tag of parsed.tags) {
    byId.set(tag.id, tag.value);
  }

  if (byId.get('00') !== '01') {
    return { valid: false, reason: `Tag 00 (Payload Format Indicator) must be "01", got "${byId.get('00') ?? ''}"` };
  }

  const last = parsed.tags[parsed.tags.length - 1];
  if (!last || last.id !== '63' || last.length !== 4 || !/^[0-9A-Fa-f]{4}$/.test(last.value)) {
    return { valid: false, reason: 'Payload must end with Tag 63 (CRC-16) of length 04 hex characters' };
  }

  const providedCrc = last.value.toUpperCase();
  const bodyForCrc = payload.slice(0, -4);
  const computedCrc = crc16CcittFalse(bodyForCrc);
  const valid = providedCrc === computedCrc;

  const merchantAccounts = {};
  for (const tag of parsed.tags) {
    const idNum = Number(tag.id);
    if (idNum >= 26 && idNum <= 51) {
      const sub = parseTlv(tag.value);
      merchantAccounts[tag.id] = sub.ok
        ? Object.fromEntries(sub.tags.map((t) => [t.id, t.value]))
        : tag.value;
    }
  }

  return {
    valid,
    providedCrc,
    computedCrc,
    currency: byId.get('53') ?? null,
    amount: byId.get('54') ?? null,
    country: byId.get('58') ?? null,
    merchantAccounts,
    tagCount: parsed.tags.length,
    ...(valid ? {} : { reason: `CRC-16 mismatch: provided ${providedCrc}, computed ${computedCrc}` }),
  };
}
