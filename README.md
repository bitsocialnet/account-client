# @bitsocial/account-client

The browser client for Bitsocial accounts ([BSIP-26](https://bsips.bitsocial.net/bsip-26)): one email and password that open the same Bitsocial key in every app. Seedit, Bitsocial Forum, Infinipedia, ModelSwarm, GitCommons and the Forge dashboard use it.

The password never leaves the browser. Argon2id and HKDF derive a login secret and a wrapping key from it, and the service stores only the key encrypted with the latter. Nobody can reset a forgotten password, so offer people a backup of their key.

## Use

```sh
yarn add @bitsocial/account-client
```

```ts
import { accountClient, DEFAULT_ACCOUNT_SERVICE, discoverAccountService } from '@bitsocial/account-client';

// `sign` returns the base64 Ed25519 public key and signature of a message, signed with the account key.
const { signUpOnForge, logInOnForge } = accountClient('my-app', sign);

const service = await discoverAccountService(new URL(DEFAULT_ACCOUNT_SERVICE).host);
const { authKey } = await signUpOnForge({ service, email, password, accountPrivateKey, turnstileToken });
const { privateKey } = await logInOnForge({ service, email, password });
```

- **Default service.** An account exists only at the service that created it. Apps share accounts because they all start from `DEFAULT_ACCOUNT_SERVICE`, Forge RPC. Let people choose another service, and let a build name one.
- **Sign-up check.** When discovery returns `antispam`, solve the Turnstile challenge for its `sitekey` and pass the token. The service has to allow your app's hostname.
- **Errors.** `getForgeAccountErrorCode(error)` returns a stable code. Show your own text for the codes you handle and a general message for the rest. Never show the service's text.
- **Sign-up limits.** A service can refuse a newcomer with `connection_restricted` (a VPN, proxy, Tor or datacenter address), `connection_check_unavailable` (it could not check the address; try again in a few minutes) or `address_limit` (the address already made its share of accounts). An `address_limit` error has `retryAt` when the service sent one, the Unix time in seconds when the address has room again: show `new Date(error.retryAt * 1000)` if it is there, and "try again later" if not. Do not retry any of them automatically.
- **Without a service.** An app can also let people post with a key that stays on the device. That key does not sync.

## Bundling

Argon2id uses 64 MiB, so it runs in a module worker that the package starts with `new Worker(new URL('./worker.js', import.meta.url))`. Vite 8 needs no configuration for it, in development or production. The page's security policy must allow `worker-src 'self'`, and the worker needs `'wasm-unsafe-eval'`. Inside another worker or in Node the package derives in place.

## Develop

```sh
npm install
npm run typecheck
npm test
```

`test/account-vectors.json` holds the vectors from BSIP-26. A change that breaks them locks people out of their accounts.
