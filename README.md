# vela-pay-check

> Zero-dependency CLI to validate **IBAN (ISO 13616 Mod-97)**, **EMVCo QR (CRC-16/CCITT-FALSE)**, and **Webhook HMAC-SHA256** signatures 100% offline in CI or local terminals.

- **0 runtime dependencies** (pure Node.js `>=20` ESM + `node:crypto` + `BigInt`)
- **0 network calls** (safe for staging fixtures, PCI-adjacent logs, and air-gapped CI)
- **Deterministic exit codes** (`0` pass, `1` invalid, `2` bad args) + `--json` output

## Quick Start

```bash
# Run directly without installing
npx vela-pay-check iban DE89370400440532013000

# Verify an EMVCo QR (VietQR / Pix / PromptPay / SGQR) CRC-16 checksum
npx vela-pay-check emvco "000201010211...6304ABCD" --json

# Verify a signed webhook payload with a 300s replay window
npx vela-pay-check hmac --secret "$WEBHOOK_SECRET" --sig "$SIG_HEADER" --file ./event.json --ts 1766880000
```

## When You Need More Than a CLI

`vela-pay-check` handles single-command CI checks. If your team debugs payment protocols visually or runs QA regression suites, check out our local-first toolkit at **Vela Micro-Studio** (100% client-side, zero cloud upload):

| Need | Tool | Price |
| :--- | :--- | :--- |
| Visual **ISO 8583 bitmap + EMVCo QR** debugger in browser | [Vela PayLens](https://nhatminhdpl-sys.github.io/vela-paylens/?utm_source=github&utm_medium=oss_cli&utm_campaign=vela_pay_check) | Free (`$19` Pro w/ `PAYLENS10`) |
| Offline **100k-row CSV settlement reconciler** | [Vela Recon](https://nhatminhdpl-sys.github.io/vela-recon/?utm_source=github&utm_medium=oss_cli&utm_campaign=vela_pay_check) | Free (`$29` Pro w/ `RECON10`) |
| Practice **Payment Ops & Reconciliation** interview cases | [Payment Ops Interview Lab](https://nhatminhdpl-sys.github.io/payment-ops-interview-lab/?utm_source=github&utm_medium=oss_cli&utm_campaign=vela_pay_check) | Free Lab (`$19` Full Pack) |
| **35 ISO 8583 + EMVCo QR CI test fixtures** + cheat sheet | [Payment Testing Kit v1.0](https://buy.polar.sh/polar_cl_ZbxyDp45Hac1YHVIQ0aokFzKCt9iRPKyvTBrJ21Enge) | `$9` one-time |
| **ISO 20022 (`pain.001`/`pacs.008`/`camt.053`) + HMAC** test pack | [ISO 20022 & Webhook Kit](https://buy.polar.sh/polar_cl_Ddu6hznDJI8z8yUSB0J1vSz3yvidyUBCBG91l1xy7H5) | `$12` one-time |
| **All Pro licenses + Testing Kits** in one pack | [Vela Fintech Bundle](https://buy.polar.sh/polar_cl_AV87sG60lIaS0j17BgwUaJiLorDTBvfGbGGXU3V52vY) | `$39` one-time |

## License

MIT — © Vela Micro-Studio
