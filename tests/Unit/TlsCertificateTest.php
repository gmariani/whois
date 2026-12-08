<?php

declare(strict_types=1);

namespace Whois\Tests\Unit;

use PHPUnit\Framework\TestCase;
use Whois\Sections\TlsSection;

final class TlsCertificateTest extends TestCase
{
    /**
     * Self-signed certificate made on the fly, so no network is needed.
     *
     * @param list<string> $altNames
     */
    private static function certificate(string $commonName, array $altNames, string $extraExtensions = '', ?array $keyOptions = null): \OpenSSLCertificate
    {
        $key = openssl_pkey_new($keyOptions ?? ['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        $config = tempnam(sys_get_temp_dir(), 'ssl');
        file_put_contents($config, "[req]\ndistinguished_name=dn\n[dn]\n[ext]\nsubjectAltName=" . implode(',', array_map(fn ($n) => "DNS:{$n}", $altNames)) . "\n{$extraExtensions}");
        $csr = openssl_csr_new(['commonName' => $commonName, 'organizationName' => 'Example Ltd'], $key, ['config' => $config, 'digest_alg' => 'sha256']);
        $cert = openssl_csr_sign($csr, null, $key, 30, ['config' => $config, 'x509_extensions' => 'ext', 'digest_alg' => 'sha256'], 0x1234);
        unlink($config);
        return $cert;
    }

    public function testDescribesCertificate(): void
    {
        $info = TlsSection::describe(self::certificate('example.com', ['example.com', 'www.example.com']), 'example.com');

        self::assertSame('example.com', $info['subject']['CN']);
        self::assertSame('Example Ltd', $info['subject']['O']);
        self::assertSame(['example.com', 'www.example.com'], $info['altNames']);
        self::assertTrue($info['selfSigned']);
        self::assertFalse($info['expired']);
        self::assertTrue($info['hostnameMatches']);
        self::assertSame(3, $info['version'], 'X.509 v3 (the old code reported this wrong)');
        self::assertSame('1234', $info['serial']);
        self::assertSame('Elliptic Curve (P-256)', $info['publicKey']['type']);
        self::assertSame('EC', $info['publicKey']['algorithm']);
        self::assertSame('P-256', $info['publicKey']['curve']);
        self::assertSame(256, $info['publicKey']['bits']);
        self::assertMatchesRegularExpression('/^[0-9A-F]{64}$/', $info['fingerprints']['sha256']);
        self::assertStringStartsWith('-----BEGIN CERTIFICATE-----', $info['pem']);
    }

    public function testReadsCriticalFlags(): void
    {
        $cert = self::certificate('example.com', ['example.com'], "keyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:FALSE\n");
        $info = TlsSection::describe($cert, 'example.com');

        self::assertSame(['keyUsage', 'basicConstraints'], $info['criticalExtensions']);
        self::assertSame('CA:FALSE', $info['basicConstraints']);
        self::assertSame([], TlsSection::describe(self::certificate('example.com', ['example.com']), 'example.com')['criticalExtensions']);
    }

    public function testRsaKeyNumbersAndSignatureName(): void
    {
        $cert = self::certificate('example.com', ['example.com'], '', ['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
        $info = TlsSection::describe($cert, 'example.com');

        self::assertSame(65537, $info['publicKey']['exponent']);
        self::assertMatchesRegularExpression('/^[0-9A-F]{512}$/', $info['publicKey']['modulus']);
        self::assertNull($info['publicKey']['publicValue']);
        self::assertSame('RSA-SHA256', $info['signatureAlgorithm']);
        self::assertSame('sha256WithRSAEncryption', $info['signatureAlgorithmName']);
    }

    public function testEcPublicValueIsTheUncompressedPoint(): void
    {
        $info = TlsSection::describe(self::certificate('example.com', ['example.com']), 'example.com');

        self::assertMatchesRegularExpression('/^04[0-9A-F]{128}$/', $info['publicKey']['publicValue'], '04 || x || y, 32 bytes each');
        self::assertNull($info['publicKey']['modulus']);
    }

    public function testWildcardCoversExactlyOneLabel(): void
    {
        $cert = self::certificate('*.example.com', ['*.example.com']);

        self::assertTrue(TlsSection::describe($cert, 'www.example.com')['hostnameMatches']);
        self::assertFalse(TlsSection::describe($cert, 'example.com')['hostnameMatches']);
        self::assertFalse(TlsSection::describe($cert, 'a.b.example.com')['hostnameMatches']);
        self::assertFalse(TlsSection::describe($cert, 'www.badexample.com')['hostnameMatches']);
    }
}
