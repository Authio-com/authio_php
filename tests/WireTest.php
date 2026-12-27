<?php

declare(strict_types=1);

namespace Authio\Tests;

use Authio\Authio;
use Authio\AuthioException;
use Firebase\JWT\JWT;
use GuzzleHttp\Client as HttpClient;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;

/** What the library actually sends, and that a real token verifies. */
final class WireTest extends TestCase
{
    /** @var array<int, array{request: \Psr\Http\Message\RequestInterface}> */
    private array $sent = [];

    /** @param array<string, string> $options */
    private function client(Response $response, array $options = []): Authio
    {
        $stack = HandlerStack::create(new MockHandler([$response]));
        $stack->push(Middleware::history($this->sent));

        return new Authio($options + [
            'project_id' => 'proj_mine',
            'http_client' => new HttpClient(['handler' => $stack]),
        ]);
    }

    /** @return array{0: Response, 1: string} the key set, and a token it verifies */
    private function signed(string $projectId): array
    {
        $pair = sodium_crypto_sign_keypair();
        $x = rtrim(strtr(base64_encode(sodium_crypto_sign_publickey($pair)), '+/', '-_'), '=');
        $jwks = ['keys' => [['kty' => 'OKP', 'crv' => 'Ed25519', 'alg' => 'EdDSA', 'kid' => 'k1', 'x' => $x]]];
        $token = JWT::encode([
            'iss' => 'https://identity.authio.com',
            'aud' => 'authio',
            'sub' => 'user_1',
            'exp' => time() + 300,
            'project_id' => $projectId,
        ], base64_encode(sodium_crypto_sign_secretkey($pair)), 'EdDSA', 'k1');

        return [new Response(200, [], (string) json_encode($jwks)), $token];
    }

    public function testVerifiesARealTokenWithTheDefaults(): void
    {
        [$jwks, $token] = $this->signed('proj_mine');
        $session = $this->client($jwks)->verifyToken($token);

        self::assertSame('user_1', $session?->userId);
        $request = $this->sent[0]['request'];
        self::assertSame('https://identity.authio.com/v1/auth/.well-known/jwks.json', (string) $request->getUri());
        self::assertSame('authio-php/' . Authio::VERSION, $request->getHeaderLine('user-agent'));
        self::assertSame('proj_mine', $request->getHeaderLine('x-authio-project'));
    }

    public function testTheOldDocumentedAddressStillWorks(): void
    {
        [$jwks, $token] = $this->signed('proj_mine');
        $authio = $this->client($jwks, ['api_url' => 'https://api.authio.com/']);

        self::assertSame('user_1', $authio->verifyToken($token)?->userId);
    }

    public function testRefusesAnotherProjectsToken(): void
    {
        [$jwks, $token] = $this->signed('proj_other');

        self::assertNull($this->client($jwks)->verifyToken($token));
    }

    public function testSignInMatchesTheApi(): void
    {
        $this->client(new Response(200, [], '{}'))->signIn('a@example.test', 'https://app.example.test/callback');

        $request = $this->sent[0]['request'];
        self::assertSame('https://identity.authio.com/v1/auth/magic-link/send', (string) $request->getUri());
        self::assertSame('proj_mine', $request->getHeaderLine('x-authio-project'));
        self::assertSame(
            ['destination' => 'a@example.test', 'redirect_uri' => 'https://app.example.test/callback'],
            json_decode((string) $request->getBody(), true),
        );
    }

    public function testSignInNeedsAProject(): void
    {
        $this->expectException(AuthioException::class);
        $this->client(new Response(200), ['project_id' => ''])->signIn('a@example.test', 'https://app.example.test');
    }

    public function testVersionMatchesComposer(): void
    {
        $composer = json_decode((string) file_get_contents(__DIR__ . '/../composer.json'), true);
        self::assertSame($composer['version'], Authio::VERSION);
    }
}
