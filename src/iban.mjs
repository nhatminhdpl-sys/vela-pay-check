// ISO 13616 country-specific IBAN lengths (common active jurisdictions).
export const IBAN_LENGTHS = Object.freeze({
  AD: 24, AE: 23, AL: 28, AT: 20, AZ: 28, BA: 20, BE: 16, BG: 22,
  BH: 22, BR: 29, BY: 28, CH: 21, CR: 22, CY: 28, CZ: 24, DE: 22,
  DK: 18, DO: 28, EE: 20, EG: 29, ES: 24, FI: 18, FO: 18, FR: 27,
  GB: 22, GE: 22, GI: 23, GL: 18, GR: 27, GT: 28, HR: 21, HU: 28,
  IE: 22, IL: 23, IQ: 23, IS: 26, IT: 27, JO: 30, KW: 30, KZ: 20,
  LB: 28, LC: 32, LI: 21, LT: 20, LU: 20, LV: 21, MC: 27, MD: 24,
  ME: 22, MK: 19, MR: 27, MT: 31, MU: 30, NL: 18, NO: 15, PK: 24,
  PL: 28, PS: 29, PT: 25, QA: 29, RO: 24, RS: 22, SA: 24, SE: 24,
  SI: 19, SK: 24, SM: 27, ST: 25, SV: 28, TL: 23, TN: 24, TR: 26,
  UA: 29, VA: 22, VG: 24, XK: 20,
});

const IBAN_SYNTAX_RE = /^[A-Z]{2}\d{2}[A-Z0-9]{10,30}$/;

function expandIban(rearranged) {
  let digits = '';
  for (let i = 0; i < rearranged.length; i += 1) {
    const code = rearranged.charCodeAt(i);
    if (code >= 48 && code <= 57) {
      digits += rearranged[i];
    } else if (code >= 65 && code <= 90) {
      digits += String(code - 55); // A=10 .. Z=35
    } else {
      return null;
    }
  }
  return digits;
}

export function validateIban(raw) {
  if (typeof raw !== 'string') {
    return { valid: false, reason: 'IBAN must be a string' };
  }
  const normalized = raw.replace(/[\s-]+/g, '').toUpperCase();
  if (!IBAN_SYNTAX_RE.test(normalized)) {
    return { valid: false, normalized, reason: 'Invalid IBAN syntax' };
  }

  const country = normalized.slice(0, 2);
  const expectedLength = IBAN_LENGTHS[country];
  if (expectedLength !== undefined && normalized.length !== expectedLength) {
    return {
      valid: false,
      normalized,
      country,
      length: normalized.length,
      expectedLength,
      reason: `Invalid length for ${country}: expected ${expectedLength}, got ${normalized.length}`,
    };
  }

  const rearranged = normalized.slice(4) + normalized.slice(0, 4);
  const expanded = expandIban(rearranged);
  if (!expanded) {
    return { valid: false, normalized, country, reason: 'Non-alphanumeric character in IBAN' };
  }

  // BigInt prevents IEEE-754 precision loss on 30+ digit IBANs.
  const mod97 = BigInt(expanded) % 97n;
  const valid = mod97 === 1n;
  return {
    valid,
    normalized,
    country,
    checkDigits: normalized.slice(2, 4),
    bban: normalized.slice(4),
    length: normalized.length,
    mod97: Number(mod97),
    ...(valid ? {} : { reason: `Mod-97 remainder is ${mod97.toString()}, expected 1` }),
  };
}
