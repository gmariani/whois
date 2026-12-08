<?php

declare(strict_types=1);

namespace Whois\Tests\Unit;

use PHPUnit\Framework\TestCase;
use Whois\Tls\TlsScanner;

final class TlsScannerTest extends TestCase
{
    private const HRR_RANDOM = 'CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C';

    private static function record(int $type, string $payload, int $version = 0x0303): string
    {
        return chr($type) . pack('nn', $version, strlen($payload)) . $payload;
    }

    private static function handshake(int $type, string $body): string
    {
        return chr($type) . substr(pack('N', strlen($body)), 1) . $body;
    }

    /**
     * @param array<int,string> $extensions type => data
     */
    private static function serverHello(int $version, int $cipher, array $extensions = [], ?string $random = null): string
    {
        $ext = '';
        foreach ($extensions as $type => $data) {
            $ext .= pack('nn', $type, strlen($data)) . $data;
        }
        $body = pack('n', $version) . ($random ?? random_bytes(32)) . "\x20" . random_bytes(32) . pack('n', $cipher) . "\x00"
            . ($ext !== '' ? pack('n', strlen($ext)) . $ext : '');
        return self::handshake(2, $body);
    }

    public function testClientHelloAsksTls13ServerToPickAGroup(): void
    {
        $hello = TlsScanner::clientHello('example.com', TlsScanner::TLS13, [0x1301], [0x11EC, 0x001D]);

        self::assertSame("\x16\x03\x01", substr($hello, 0, 3), 'handshake record, TLS 1.0 record version for compatibility');
        self::assertSame(strlen($hello) - 5, unpack('n', $hello, 3)[1]);
        self::assertSame("\x01", $hello[5], 'ClientHello');
        self::assertGreaterThanOrEqual(512, strlen($hello) - 5, 'padded past the 256-511 byte range');
        self::assertStringContainsString('example.com', $hello, 'SNI');
        self::assertStringContainsString("\x00\x2B\x00\x03\x02\x03\x04", $hello, 'supported_versions: TLS 1.3 only');
        self::assertStringContainsString("\x00\x33\x00\x02\x00\x00", $hello, 'key_share with no shares');
        self::assertStringContainsString("\x00\x0A\x00\x06\x00\x04\x11\xEC\x00\x1D", $hello, 'supported_groups in our order');
    }

    public function testClientHelloForOldVersions(): void
    {
        $tls10 = TlsScanner::clientHello('example.com', TlsScanner::TLS10, [0x002F], [0x0017]);
        self::assertSame("\x03\x01", substr($tls10, 9, 2), 'client_version');
        self::assertStringNotContainsString("\x00\x0D\x00", substr($tls10, 0, 120), 'no signature_algorithms before TLS 1.2');

        $ssl3 = TlsScanner::clientHello('example.com', TlsScanner::SSL3, [0x002F], []);
        self::assertSame("\x16\x03\x00", substr($ssl3, 0, 3));
        self::assertStringNotContainsString('example.com', $ssl3, 'SSL 3.0 has no extensions');
        self::assertStringContainsString("\x00\x2F\x00\xFF", $ssl3, 'renegotiation SCSV instead');

        self::assertStringNotContainsString("\x00\x00\x00", substr(TlsScanner::clientHello('192.0.2.1', TlsScanner::TLS12, [0x002F], []), 0, 90), 'no SNI for an IP');
    }

    public function testReadsGroupFromHelloRetryRequest(): void
    {
        $hrr = self::serverHello(0x0303, 0x1302, [0x002B => "\x03\x04", 0x0033 => "\x11\xEC"], hex2bin(self::HRR_RANDOM));
        $result = TlsScanner::parseResponse(self::record(22, $hrr), false);

        self::assertSame(['accepted', 0x0304, 0x1302, 0x11EC], [$result['status'], $result['version'], $result['cipher'], $result['group']]);
    }

    public function testReadsCurveFromTls12KeyExchangeAcrossRecords(): void
    {
        $messages = self::serverHello(0x0303, 0xC02F)
            . self::handshake(11, str_repeat("\xAA", 3000)) // certificate
            . self::handshake(12, "\x03\x00\x17\x41" . str_repeat("\x04", 65));

        // Records split mid-message, as servers do with big certificates.
        $bytes = self::record(22, substr($messages, 0, 1000)) . self::record(22, substr($messages, 1000));

        self::assertNull(TlsScanner::parseResponse(substr($bytes, 0, 2000), false), 'needs more bytes');
        $result = TlsScanner::parseResponse($bytes, false);
        self::assertSame('accepted', $result['status']);
        self::assertSame(0x0303, $result['version']);
        self::assertSame(0xC02F, $result['cipher']);
        self::assertSame(0x0017, $result['group'], 'P-256');
    }

    public function testMeasuresDhePrime(): void
    {
        $prime = "\x00\xC3" . random_bytes(127); // leading zero byte, then 1024 bits (top bit set)
        $ske = pack('n', strlen($prime)) . $prime . "\x00\x01\x02";
        $bytes = self::record(22, self::serverHello(0x0303, 0x0033) . self::handshake(12, $ske));

        self::assertSame(1024, TlsScanner::parseResponse($bytes, false)['dhBits']);
    }

    public function testStaticRsaSuiteNeedsNoKeyExchange(): void
    {
        $result = TlsScanner::parseResponse(self::record(22, self::serverHello(0x0301, 0x002F)), false);

        self::assertSame(['accepted', 0x0301, 0x002F, null], [$result['status'], $result['version'], $result['cipher'], $result['group']]);
    }

    public function testReadsTls12ServerHelloFeatures(): void
    {
        $hello = self::serverHello(0x0303, 0x002F, [0xFF01 => "\x00", 0x0017 => '', 0x0010 => "\x00\x03\x02h2", 0x0005 => '']);
        $result = TlsScanner::parseResponse(self::record(22, $hello), false);

        self::assertSame([0xFF01, 0x0017, 0x0010, 0x0005], $result['extensions']);
        self::assertSame('h2', $result['alpn']);
        self::assertSame(0, $result['compression']);
    }

    public function testClientHelloOptions(): void
    {
        $plain = TlsScanner::clientHello('example.com', TlsScanner::TLS12, [0x002F], [0x0017]);
        $special = TlsScanner::clientHello('example.com', TlsScanner::TLS12, [0x002F], [0x0017], ['compression' => true, 'fallback' => true]);

        self::assertStringContainsString("\x00\x04\x00\x2F\x56\x00\x02\x01\x00", $special, 'TLS_FALLBACK_SCSV, then DEFLATE + null compression');
        self::assertStringContainsString("\x00\x02\x00\x2F\x01\x00", $plain);
        self::assertStringContainsString("\x00\x10\x00\x0E\x00\x0C\x02h2\x08http/1.1", $plain, 'ALPN');
    }

    public function testRefusals(): void
    {
        self::assertSame(['status' => 'rejected', 'alert' => 70], TlsScanner::parseResponse(self::record(21, "\x02\x46"), false), 'protocol_version alert');
        self::assertSame(['status' => 'rejected', 'alert' => null], TlsScanner::parseResponse('', true), 'connection closed');
        self::assertSame('error', TlsScanner::parseResponse("HTTP/1.1 400 Bad Request\r\n\r\n", true)['status']);
    }
}
