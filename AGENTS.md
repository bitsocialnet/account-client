# AGENTS.md

- This package is the only copy of the BSIP-26 client. Apps import it and never fork the derivation, the Unicode table or the wire format.
- `test/account-vectors.json` comes from the BSIP. Never edit it to make a test pass: changed output locks people out of existing accounts.
- `DEFAULT_ACCOUNT_SERVICE` decides where every app creates accounts. Changing it splits accounts between services.
- Never log, store or put in an error a password, derived secret, private key or token.
- `src/worker.ts` must stay reachable as `./worker.js` next to `index.js`, or bundlers cannot emit it.
- Run `npm run typecheck` and `npm test` before finishing. The tests run against the built `dist`.
