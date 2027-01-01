<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/logo-dark.png">
    <img alt="Authio" src=".github/logo-light.png" width="220">
  </picture>
</p>

# authio/authio (PHP)

> Part of **[Authio Lobby](https://authio.com/products/lobby)** —
> Authio's drop-in passwordless authentication. Learn more at
> https://authio.com/products/lobby.

Authio PHP SDK. Verifies session JWTs against Authio's JWKS and kicks off
magic-link sign-in flows.

## What's new — 2026-05-23 WorkOS-parity sprint

The Authio API gained four new product surfaces
([`authio_proto`](https://github.com/authio-com/authio_proto)). The PHP gem verifies the new JWT shape
unchanged (`$claims['roles']`, `$claims['permissions']` on every
customer session). Reference docs:

- Embeddable widgets — [docs.authio.com/widgets/overview](https://docs.authio.com/widgets/overview)
- Synchronous Actions — [docs.authio.com/actions/overview](https://docs.authio.com/actions/overview)
- DCR / CIMD / MCP — [docs.authio.com/concepts/dynamic-client-registration](https://docs.authio.com/concepts/dynamic-client-registration)
- Roles + permissions — [docs.authio.com/concepts/roles-and-permissions](https://docs.authio.com/concepts/roles-and-permissions)

## Install

```bash
composer require authio/authio
```

## Quickstart

```php
use Authio\Authio;

$authio = new Authio([
    'api_key' => getenv('AUTHIO_SECRET_KEY'),
    'project_id' => getenv('AUTHIO_PROJECT_ID'),
]);

// In a controller / middleware:
$session = $authio->verifyToken($_COOKIE['authio_session'] ?? null);
if ($session === null) {
    header('Location: /auth/sign-in');
    exit;
}

// $session->userId  — always set
// $session->orgId   — string|null, null until the user picks an org
// $session->role    — string|null
// $session->claims  — custom T2.4 claims, merged
```

`verifyToken` needs `project_id`. Without it, `verifyToken` throws `AuthioException` with code `authio.project_id_required`, and the message names `project_id` and `AUTHIO_PROJECT_ID`. Pass `'allow_any_project' => true` only for tooling that verifies tokens for several Authio projects on purpose.

## Laravel integration

The `create-authio-app --framework=laravel` template wires a singleton via
`AppServiceProvider` and an `AuthenticateWithAuthio` middleware that uses
`$authio->verifyToken()` on the `authio_session` cookie.

## API

| Method                               | Description                                          |
| ------------------------------------ | ---------------------------------------------------- |
| `new Authio($options)`               | Construct with `project_id` and `api_key`. |
| `verifyToken(?string $token): ?Session` | Verify JWT against the cached JWKS. `null` on failure. |
| `signIn(string $email, string $redirectUrl): array` | Email a sign-in link. Needs `project_id`. |

`Session` exposes `sessionId`, `userId`, `orgId`, `role`, `expiresAt`,
`claims`, `isImpersonation`, `impersonatorEmail`.

## Requirements

- PHP 8.2+
- `ext-openssl` for EdDSA verification
- `firebase/php-jwt` 6.x (installed automatically)

## License

MIT
