# Ziarati Ask Big Jaafar Relay

Cloudflare Worker + D1 relay. No raw token is stored in this repository or in the Android app.

After this repository is published publicly on GitHub or GitLab, replace `lifecare-eg/ziarati-ask-big-jaafar-relay` below:

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/lifecare-eg/ziarati-ask-big-jaafar-relay)

## What Cloudflare creates

- A copy of this repository in the user's GitHub/GitLab account.
- A Worker and Workers Builds deployment.
- A D1 database bound as `DB`; the deploy script applies `migrations/` before `wrangler deploy`.
- Worker secrets entered on Cloudflare's setup page.

## Secrets entered during setup

Enter hashes only, never raw tokens or pairing codes:

- `AGENT_TOKEN_HASH`: SHA-256 of Jaafar the elder's agent token. The raw token stays in Muse Secure Vault/Custom Connector.
- `PAIRING_CODE_HASH`: SHA-256 of a one-time pairing code. The code itself is entered once in Ziarati; replay is blocked by a used marker in D1.

After deployment, enter the Worker HTTPS URL and one-time pairing code in Ziarati. The app receives a random device token and stores it locally; D1 stores only its hash.

Questions and answers expire after 24 hours. The Worker defensively removes phone numbers, addresses, locations, coordinates, links, and email addresses.

## Test

```sh
npm test
```
