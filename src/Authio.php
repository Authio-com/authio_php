<?php

declare(strict_types=1);

namespace Authio;

use GuzzleHttp\Client as HttpClient;
use GuzzleHttp\Exception\RequestException;

/**
 * Authio PHP SDK entry point.
 *
 * Pair this with the `AuthenticateWithAuthio` middleware (Laravel) or
 * any equivalent request guard. `verifyToken()` checks an access JWT
 * against Authio's cached JWKS and returns a typed `Session` or null.
 */
final class Authio
{
    /** Sent on every request; must equal `version` in composer.json. */
    public const VERSION = '0.2.1';

    private const DEFAULT_API_URL = 'https://identity.authio.com';

    private string $apiKey;
    private string $apiUrl;
    private string $publishableKey;
    private string $issuer;
    private string $audience;
    private string $projectId;
    private JwksVerifier $verifier;
    private HttpClient $http;

    /**
     * @param array{
     *   api_key?: string,
     *   api_url?: string,
     *   publishable_key?: string,
     *   issuer?: string,
     *   audience?: string,
     *   project_id?: string,
     *   allow_any_project?: bool,
     *   http_client?: HttpClient
     * } $options
     */
    public function __construct(array $options = [])
    {
        $this->apiKey = (string) ($options['api_key'] ?? '');
        // Up to 0.2.0 the default, and the README, was the management API
        // at https://api.authio.com. It did not serve the signing keys, so
        // every token was rejected.
        $apiUrl = rtrim((string) ($options['api_url'] ?? self::DEFAULT_API_URL), '/');
        $this->apiUrl = $apiUrl === 'https://api.authio.com' ? self::DEFAULT_API_URL : $apiUrl;
        $this->publishableKey = (string) ($options['publishable_key'] ?? '');
        $this->issuer = (string) ($options['issuer'] ?? $this->apiUrl);
        $this->audience = (string) ($options['audience'] ?? 'authio');
        $this->http = $options['http_client'] ?? new HttpClient(['timeout' => 30.0]);
        // Tenant binding, defaulting from the env var the docs already ask
        // for. Without it, a token minted in ANY Authio project verifies
        // here — see JwksVerifier::assertTenant.
        $this->projectId = (string) ($options['project_id'] ?? getenv('AUTHIO_PROJECT_ID') ?: '');
        $this->verifier = new JwksVerifier(
            $this->apiUrl,
            $this->issuer,
            $this->audience,
            $this->http,
            $this->projectId !== '' ? $this->projectId : null,
            ($options['allow_any_project'] ?? false) === true,
        );
    }

    /**
     * Verify an Authio access token. Returns the typed Session or null
     * when the token is missing, expired, or cryptographically invalid.
     */
    public function verifyToken(?string $token): ?Session
    {
        if ($token === null || $token === '') {
            return null;
        }
        try {
            $claims = $this->verifier->verify($token);
        } catch (AuthioException $e) {
            // Configuration errors are not an invalid token. Report them.
            if ($e->authioCode === 'authio.project_id_required') {
                throw $e;
            }

            return null;
        } catch (\Throwable) {
            return null;
        }

        $reserved = [
            'iss', 'sub', 'aud', 'exp', 'iat', 'jti', 'nbf', 'scope', 'scopes',
            'sid', 'act_org', 'act_role', 'client_id', 'token_type',
            'project_id', 'is_impersonation', 'impersonator_user_id',
            'impersonator_email', 'imp_grant_id',
        ];
        $merged = [];
        foreach ($claims as $k => $v) {
            if (!in_array($k, $reserved, true)) {
                $merged[$k] = $v;
            }
        }

        return new Session(
            sessionId: (string) ($claims['sid'] ?? ''),
            userId: (string) ($claims['sub'] ?? ''),
            orgId: !empty($claims['act_org']) ? (string) $claims['act_org'] : null,
            role: !empty($claims['act_role']) ? (string) $claims['act_role'] : null,
            expiresAt: isset($claims['exp'])
                ? gmdate('c', (int) $claims['exp'])
                : gmdate('c'),
            claims: $merged,
            isImpersonation: ($claims['is_impersonation'] ?? null) === true,
            impersonatorEmail: $claims['impersonator_email'] ?? null,
        );
    }

    /**
     * Browser sign-in helper. Kicks off the magic-link flow.
     * In Laravel templates this is invoked client-side from JS, but
     * server-side controllers can use it for test fixtures / API flows.
     *
     * @return array<string, mixed>
     */
    public function signIn(string $email, string $redirectUrl): array
    {
        if ($this->projectId === '') {
            throw new AuthioException(
                'authio.project_id_required',
                'authio: signIn needs your project id. Set AUTHIO_PROJECT_ID or pass project_id.',
                400,
            );
        }
        try {
            $res = $this->http->post($this->apiUrl . '/v1/auth/magic-link/send', [
                'headers' => [
                    'user-agent' => 'authio-php/' . self::VERSION,
                    'x-authio-project' => $this->projectId,
                ],
                'json' => [
                    'destination' => $email,
                    'redirect_uri' => $redirectUrl,
                ],
            ]);
        } catch (RequestException $e) {
            throw new AuthioException(
                'authio.sign_in_failed',
                $e->getMessage(),
                $e->getCode() ?: 500,
                $e,
            );
        }
        /** @var array<string, mixed> $data */
        $data = json_decode((string) $res->getBody(), true) ?? [];

        return $data;
    }

    public function getApiUrl(): string
    {
        return $this->apiUrl;
    }

    public function getPublishableKey(): string
    {
        return $this->publishableKey;
    }
}
