# provenza-verify.html

The sources of Provenza's offline verifier: one HTML page that checks
Provenza evidence in the browser. What it does and how to use it:
[docs/offline-verifier.md](../../docs/offline-verifier.md).

| Path | What it is |
|---|---|
| `src/json.mjs` | JSON read and written exactly as Python's `json` does (numbers kept as written, keys in code-point order, a key given twice refused) |
| `src/crypto.mjs` | SHA-256, base64 as Python reads it, Ed25519, ML-DSA-65, passkey signatures (ES256, EdDSA, RS256) |
| `src/core.mjs`, `src/authority.mjs` | the checks of `tools/provenza_audit.py`, function by function, with the same messages |
| `src/run.mjs` | what kind of file it is, and the verdict |
| `src/ui.mjs`, `src/page.html` | the page (English and Uzbek) |
| `build.mjs` | bundles it all into `dist/provenza-verify.html` |
| `test/` | unit tests (`npm test`); `test/cli.mjs` reads files for `backend/tests/test_offline_verifier.py` |

```bash
npm ci
npm test
npm run build      # dist/provenza-verify.html - commit it with the change
```

A change to a check in `tools/provenza_audit.py` needs the same change here:
`backend/tests/test_offline_verifier.py` fails until both give the same
verdict.
