<?php

declare(strict_types=1);

namespace Authio;

use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use GuzzleHttp\Client as HttpClient;

/**
 * Verifies Authio access tokens against the cached JWKS.
 *
 * Authio's auth-core signs JWTs with EdDSA (Ed25519). The cached JWKS
 * is fetched lazily and re-fetched once per `cacheTtl` seconds.
 */
final class JwksVerifier
{
    private const CACHE_TTL = 600; // 10 minutes
    private const COOLDOWN = 30;   // 30s minimum between forced refetches

    /** @var array<string, \Firebase\JWT\Key>|null */
    private ?array $keys = null;
    private int $fetchedAt = 0;

    public function __construct(
        private readonly string $apiUrl,
        private readonly string $issuer,
        private readonly string $audience,
        private readonly HttpClient $http,
        private readonly ?string $projectId = null,
        private readonly bool $allowAnyProject = false,
    ) {
    }

    /**
     * @return array<string, mixed>
     */
    public function verify(string $token): array
    {
        // Refuse before any JWKS request. Skipping the tenant check is only
        // allowed when the caller opted out with allow_any_project.
        if (!$this->projectBound() && !$this->allowAnyProject) {
            throw new AuthioException(
                'authio.project_id_required',
                'authio: token verification needs your project id. Set AUTHIO_PROJECT_ID or pass '
                . 'project_id. Only tooling that verifies tokens for several projects should pass '
                . 'allow_any_project => true.',
                400,
            );
        }
        $keys = $this->getKeys();
        $payload = JWT::decode($token, $keys);
        $arr = (array) $payload;
        // iss/aud are REQUIRED, not "checked when present". The previous
        // isset() guards meant a token that simply omitted the claim
        // skipped the check rather than failing it — a verifier should
        // never be weakened by a claim being absent.
        if (!isset($arr['iss']) || $arr['iss'] !== $this->issuer) {
            throw new \RuntimeException('authio: token issuer mismatch');
        }
        if (!isset($arr['aud'])) {
            throw new \RuntimeException('authio: token audience mismatch');
        }
        $aud = $arr['aud'];
        $audList = is_array($aud) ? $aud : [$aud];
        if (!in_array($this->audience, $audList, true)) {
            throw new \RuntimeException('authio: token audience mismatch');
        }
        if (empty($arr['sub'])) {
            throw new \RuntimeException('authio: token missing sub');
        }
        $this->assertTenant($arr);

        return $arr;
    }

    /**
     * Tenant binding (security audit 2026-09-18).
     *
     * Signature, issuer and audience prove a token came from Authio, not
     * that it was minted for THIS customer: auth-core signs every tenant
     * with one platform key under one fixed issuer/audience, so
     * project_id is the only claim that tells two tenants apart. Sign-up
     * is self-serve, so anyone can create ceo@your-company.com in their
     * own project and present the resulting token here.
     *
     * verify() refuses to run without a project id unless allow_any_project
     * was set, so this check is only skipped on purpose.
     *
     * @param array<string, mixed> $claims
     */
    private function assertTenant(array $claims): void
    {
        if (!$this->projectBound()) {
            return;
        }

        $claimed = isset($claims['project_id']) ? (string) $claims['project_id'] : null;
        if ($claimed !== $this->projectId) {
            throw new \RuntimeException(
                'authio: token was issued for project ' . var_export($claimed, true)
                . ', not ' . var_export($this->projectId, true),
            );
        }
    }

    private function projectBound(): bool
    {
        return $this->projectId !== null && $this->projectId !== '';
    }

    /**
     * @return array<string, \Firebase\JWT\Key>
     */
    private function getKeys(): array
    {
        $now = time();
        if ($this->keys !== null && $now - $this->fetchedAt < self::CACHE_TTL) {
            return $this->keys;
        }
        if ($this->keys !== null && $now - $this->fetchedAt < self::COOLDOWN) {
            return $this->keys;
        }
        $url = $this->apiUrl . '/v1/auth/.well-known/jwks.json';
        $headers = [
            'accept' => 'application/json',
            'user-agent' => 'authio-php/' . Authio::VERSION,
        ];
        if ($this->projectId !== null && $this->projectId !== '') {
            $headers['x-authio-project'] = $this->projectId;
        }
        $res = $this->http->get($url, ['headers' => $headers]);
        $jwks = json_decode((string) $res->getBody(), true);
        if (!is_array($jwks) || empty($jwks['keys'])) {
            throw new \RuntimeException("authio: invalid JWKS at $url");
        }
        $this->keys = JWK::parseKeySet($jwks, 'EdDSA');
        $this->fetchedAt = $now;

        return $this->keys;
    }
}
