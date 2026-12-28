#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import { validateIban } from '../src/iban.mjs';
import { validateEmvco } from '../src/emvco.mjs';
import { verifyWebhookHmac } from '../src/hmac.mjs';

const USAGE = `Usage:
  vela-pay-check iban <IBAN> [--json]
  vela-pay-check emvco <QR_PAYLOAD> [--json]
  vela-pay-check hmac --secret <SECRET> --sig <HEADER> (--payload <STR> | --file <PATH>) [--ts <UNIX_SEC>] [--id <WEBHOOK_ID>] [--tolerance <SEC>] [--now <UNIX_SEC>] [--json]

Exit codes: 0 valid | 1 invalid | 2 bad args/input`;

function parseFlags(args) {
  const positionals = [];
  const flags = {};
  for (let i = 0; i < args.length; i += 1) {
    const token = args[i];
    if (token === '--json') {
      flags.json = true;
    } else if (token.startsWith('--')) {
      const key = token.slice(2);
      const val = args[i + 1];
      if (val === undefined) {
        throw new Error(`Missing value for --${key}`);
      }
      flags[key] = val;
      i += 1;
    } else {
      positionals.push(token);
    }
  }
  return { positionals, flags };
}

function emit(result, json, textLine) {
  if (json) {
    process.stdout.write(`${JSON.stringify(result)}\n`);
  } else {
    process.stdout.write(`${textLine}\n`);
  }
}

function main() {
  const [sub, ...rest] = process.argv.slice(2);
  if (!sub || sub === '--help' || sub === '-h') {
    process.stdout.write(`${USAGE}\n`);
    process.exit(sub ? 0 : 2);
  }

  let parsed;
  try {
    parsed = parseFlags(rest);
  } catch (err) {
    process.stderr.write(`Error: ${err.message}\n${USAGE}\n`);
    process.exit(2);
  }

  const { positionals, flags } = parsed;
  const json = Boolean(flags.json);

  if (sub === 'iban') {
    const input = positionals[0];
    if (!input) {
      process.stderr.write(`Error: missing <IBAN>\n${USAGE}\n`);
      process.exit(2);
    }
    const res = validateIban(input);
    const line = res.valid
      ? `VALID | Country=${res.country} | Length=${res.length} | Mod97=${res.mod97}`
      : `INVALID | ${res.reason}`;
    emit(res, json, line);
    process.exit(res.valid ? 0 : 1);
  }

  if (sub === 'emvco') {
    const input = positionals[0];
    if (!input) {
      process.stderr.write(`Error: missing <QR_PAYLOAD>\n${USAGE}\n`);
      process.exit(2);
    }
    const res = validateEmvco(input);
    const line = res.valid
      ? `VALID | CRC=${res.computedCrc} | Currency=${res.currency ?? '-'} | Amount=${res.amount ?? '-'} | Country=${res.country ?? '-'}`
      : `INVALID | ${res.reason}`;
    emit(res, json, line);
    process.exit(res.valid ? 0 : 1);
  }

  if (sub === 'hmac') {
    const { secret, sig, payload, file, ts, tolerance, now, id } = flags;
    if (!secret || !sig || (payload === undefined && file === undefined)) {
      process.stderr.write(`Error: hmac requires --secret, --sig, and (--payload or --file)\n${USAGE}\n`);
      process.exit(2);
    }
    if (payload !== undefined && file !== undefined) {
      process.stderr.write('Error: pass either --payload or --file, not both\n');
      process.exit(2);
    }

    let body;
    try {
      body = file !== undefined ? readFileSync(file) : Buffer.from(payload, 'utf8');
    } catch (err) {
      process.stderr.write(`Error reading input file: ${err.message}\n`);
      process.exit(2);
    }

    const tolNum = tolerance !== undefined ? Number(tolerance) : 300;
    const nowNum = now !== undefined ? Number(now) : undefined;
    if (!Number.isFinite(tolNum) || tolNum < 0) {
      process.stderr.write('Error: --tolerance must be a non-negative number\n');
      process.exit(2);
    }
    if (nowNum !== undefined && !Number.isFinite(nowNum)) {
      process.stderr.write('Error: --now must be a unix timestamp\n');
      process.exit(2);
    }

    const res = verifyWebhookHmac({
      secret,
      payload: body,
      sig,
      ts,
      tolerance: tolNum,
      ...(nowNum !== undefined ? { now: nowNum } : {}),
      webhookId: id,
    });
    const line = res.valid
      ? `VALID | Format=${res.format}${res.timestamp !== undefined ? ` | Timestamp=${res.timestamp}` : ''}`
      : `INVALID | ${res.reason}`;
    emit(res, json, line);
    process.exit(res.valid ? 0 : 1);
  }

  process.stderr.write(`Error: unknown subcommand "${sub}"\n${USAGE}\n`);
  process.exit(2);
}

main();
