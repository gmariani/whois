<?php

declare(strict_types=1);

namespace Whois\Sections;

use Whois\Lookup\Context;
use Whois\Support\Ip;
use Whois\Tls\TlsScanner;
use Whois\Tls\TrustStore;

/**
 * The certificate presented on port 443, the algorithms behind it and its
 * chain, and which protocols, ciphers and key exchanges the server accepts.
 */
final class TlsSection implements Section
{
    public function build(Context $context): array
    {
        $domain = $context->domain;

        $ip = null;
        foreach (@gethostbynamel($domain) ?: [] as $candidate) {
            if (!Ip::isPublic($candidate)) {
                return ['present' => false, 'error' => 'Domain resolves to a non-public address'];
            }
            $ip ??= $candidate;
        }
        if ($ip === null) {
            return ['present' => false, 'error' => 'Domain has no IPv4 address'];
        }

        // Connect to the address we vetted, but send the domain as SNI.
        // Verification is off so expired/self-signed certificates can still be inspected.
        $context_ = stream_context_create(['ssl' => [
            'capture_peer_cert' => true,
            'capture_peer_cert_chain' => true,
            'verify_peer' => false,
            'verify_peer_name' => false,
            'SNI_enabled' => true,
            'peer_name' => $domain,
        ]]);
        $socket = @stream_socket_client("ssl://{$ip}:443", $errno, $error, 4, STREAM_CLIENT_CONNECT, $context_);
        if ($socket === false) {
            return ['present' => false, 'error' => $error ?: 'Could not connect on port 443'];
        }
        $params = stream_context_get_params($socket);
        $meta = stream_get_meta_data($socket);
        fclose($socket);

        $cert = $params['options']['ssl']['peer_certificate'] ?? null;
        if (!$cert) {
            return ['present' => false, 'error' => 'No certificate presented'];
        }

        // The CA certificates the server sent, then the root from the local
        // trust store if the server left it out (most do).
        $sent = array_slice($params['options']['ssl']['peer_certificate_chain'] ?? [], 1);
        $chain = array_map(fn ($link) => self::chainLink($link, 'server', $domain), $sent);
        $last = $sent ? end($sent) : $cert;
        $root = self::isSelfSigned($last) ? null : TrustStore::issuerOf($last);
        if ($root) {
            $chain[] = self::chainLink($root, 'trust store', $domain);
        }

        return ['present' => true, 'protocol' => $meta['crypto']['protocol'] ?? null, 'cipher' => $meta['crypto']['cipher_name'] ?? null]
            + self::describe($cert, $domain)
            + ['chain' => $chain, 'chainInfo' => self::chainInfo($cert, $sent, $root !== null), 'scan' => (new TlsScanner($ip, $domain))->scan()];
    }

    /**
     * What the server sends and what's wrong with it (as SSL Labs' "Chain issues").
     *
     * @param \OpenSSLCertificate $leaf
     * @param list<\OpenSSLCertificate> $sent CA certificates after the leaf, as sent
     * @return array{provided:int,bytes:int,issues:list<array{severity:'weak'|'notice',text:string}>}
     */
    public static function chainInfo($leaf, array $sent, bool $rootFound): array
    {
        $all = array_merge([$leaf], $sent);
        $bytes = 0;
        foreach ($all as $cert) {
            openssl_x509_export($cert, $pem);
            $bytes += strlen(base64_decode((string) preg_replace('/-----[^-]+-----|\s+/', '', $pem)));
        }

        $issues = [];
        $names = fn ($cert) => (openssl_x509_parse($cert) ?: [])['subject']['CN'] ?? 'certificate';
        foreach ($all as $i => $cert) {
            $next = $all[$i + 1] ?? null;
            if ($next !== null && openssl_x509_verify($cert, openssl_pkey_get_public($next)) !== 1) {
                $issues[] = ['severity' => 'weak', 'text' => sprintf('"%s" is not signed by the next certificate sent ("%s"): wrong order or an unrelated extra certificate', $names($cert), $names($next))];
            }
            if ($i > 0 && self::isSelfSigned($cert)) {
                $issues[] = ['severity' => 'notice', 'text' => sprintf('The root "%s" is sent; browsers already have it, so it only adds bytes', $names($cert))];
            }
            if ($i > 0 && ((openssl_x509_parse($cert) ?: [])['validTo_time_t'] ?? PHP_INT_MAX) < time()) {
                $issues[] = ['severity' => 'weak', 'text' => sprintf('"%s" has expired', $names($cert))];
            }
        }
        // The top certificate must be a root, lead to one, or be a trusted key in its own right.
        $last = end($all);
        if (!self::isSelfSigned($last) && !$rootFound && !TrustStore::hasKeyOf($last)) {
            $issues[] = ['severity' => 'weak', 'text' => $sent === []
                ? 'No intermediate certificates sent, and the issuer isn\'t a known root: the chain is probably incomplete. Some browsers and most apps will fail to connect.'
                : sprintf('"%s" doesn\'t lead to a known root: the chain may be incomplete', $names($last))];
        }

        return ['provided' => count($all), 'bytes' => $bytes, 'issues' => $issues];
    }

    /**
     * @param \OpenSSLCertificate $cert
     * @return array<string,mixed>
     */
    private static function chainLink($cert, string $source, string $domain): array
    {
        $parsed = openssl_x509_parse($cert) ?: [];
        $key = self::keyInfo($cert);
        unset($key['pem'], $key['modulus'], $key['publicValue'], $key['exponent']); // only the type matters here
        return [
            'subject' => $parsed['subject']['CN'] ?? $parsed['subject']['O'] ?? $parsed['name'] ?? null,
            'issuer' => $parsed['issuer']['CN'] ?? $parsed['issuer']['O'] ?? null,
            'validTo' => isset($parsed['validTo_time_t']) ? gmdate('c', $parsed['validTo_time_t']) : null,
            'publicKey' => $key,
            'signatureAlgorithm' => $parsed['signatureTypeSN'] ?? null,
            'selfSigned' => self::isSelfSigned($cert),
            'source' => $source,
            // A cross-signed copy of a trusted root: browsers trust its key directly.
            'trustedKey' => $source === 'server' && !self::isSelfSigned($cert) && TrustStore::hasKeyOf($cert),
            // Everything the site's own certificate shows, for the chain viewer.
            'certificate' => self::describe($cert, $domain),
        ];
    }

    /**
     * @param \OpenSSLCertificate $cert
     */
    private static function isSelfSigned($cert): bool
    {
        $info = openssl_x509_parse($cert) ?: [];
        return ($info['subject'] ?? null) == ($info['issuer'] ?? null) && openssl_x509_verify($cert, $cert) === 1;
    }

    /**
     * The certificate's public key: algorithm, curve and size.
     *
     * @param \OpenSSLCertificate $cert
     * @return array{type:string,algorithm:string,curve:string|null,bits:int|null,pem:string|null}
     */
    public static function keyInfo($cert): array
    {
        $key = openssl_pkey_get_public($cert);
        $details = $key ? (openssl_pkey_get_details($key) ?: []) : [];
        $type = $details['type'] ?? -1;
        $curve = $type === OPENSSL_KEYTYPE_EC ? ($details['ec']['curve_name'] ?? null) : null;

        $algorithm = match (true) {
            $type === OPENSSL_KEYTYPE_RSA => 'RSA',
            $type === OPENSSL_KEYTYPE_DSA => 'DSA',
            $type === OPENSSL_KEYTYPE_DH => 'DH',
            $type === OPENSSL_KEYTYPE_EC => 'EC',
            defined('OPENSSL_KEYTYPE_ED25519') && $type === OPENSSL_KEYTYPE_ED25519 => 'Ed25519',
            defined('OPENSSL_KEYTYPE_ED448') && $type === OPENSSL_KEYTYPE_ED448 => 'Ed448',
            default => 'Unknown',
        };
        $curveName = $curve === null ? null : (self::CURVES[$curve] ?? $curve);

        // The key's actual numbers, as Firefox shows them: RSA modulus and
        // exponent, or the EC point (uncompressed: 04 || x || y).
        $hex = fn (string $bin, int $bytes = 0) => strtoupper(str_pad(bin2hex($bin), 2 * $bytes, '0', STR_PAD_LEFT));
        $exponent = $modulus = $publicValue = null;
        if ($algorithm === 'RSA') {
            $exponent = (int) hexdec(bin2hex($details['rsa']['e'] ?? ''));
            $modulus = $hex($details['rsa']['n'] ?? '');
        } elseif ($algorithm === 'EC' && isset($details['ec']['x'], $details['ec']['y'])) {
            $size = intdiv(($details['bits'] ?? 0) + 7, 8); // coordinates can come back without leading zeros
            $publicValue = '04' . $hex($details['ec']['x'], $size) . $hex($details['ec']['y'], $size);
        } elseif (isset($details['ed25519']['pub_key'])) {
            $publicValue = $hex($details['ed25519']['pub_key']);
        }

        return [
            'type' => match ($algorithm) {
                'EC' => 'Elliptic Curve' . ($curveName ? " ({$curveName})" : ''),
                'DH' => 'Diffie-Hellman',
                default => $algorithm,
            },
            'algorithm' => $algorithm,
            'curve' => $curveName,
            'bits' => $details['bits'] ?? null,
            'exponent' => $exponent,
            'modulus' => $modulus,
            'publicValue' => $publicValue,
            'pem' => $details['key'] ?? null,
        ];
    }

    /** OpenSSL curve names => the names browsers and CAs use. */
    private const CURVES = [
        'prime256v1' => 'P-256',
        'secp384r1' => 'P-384',
        'secp521r1' => 'P-521',
        'secp224r1' => 'P-224',
        'prime192v1' => 'P-192',
    ];

    /**
     * @param \OpenSSLCertificate $cert
     * @return array<string,mixed>
     */
    public static function describe($cert, string $domain): array
    {
        $info = openssl_x509_parse($cert);
        openssl_x509_export($cert, $pem);
        $der = base64_decode((string) preg_replace('/-----[^-]+-----|\s+/', '', $pem));

        $altNames = [];
        foreach (explode(',', $info['extensions']['subjectAltName'] ?? '') as $name) {
            $name = trim($name);
            if (str_starts_with($name, 'DNS:')) {
                $altNames[] = strtolower(substr($name, 4));
            } elseif ($name !== '') {
                $altNames[] = $name;
            }
        }

        $validTo = (int) ($info['validTo_time_t'] ?? 0);

        return [
            'subject' => self::names($info['subject'] ?? []),
            'issuer' => self::names($info['issuer'] ?? []),
            'validFrom' => gmdate('c', (int) ($info['validFrom_time_t'] ?? 0)),
            'validTo' => gmdate('c', $validTo),
            'expired' => $validTo < time(),
            'selfSigned' => ($info['subject'] ?? null) == ($info['issuer'] ?? null),
            'hostnameMatches' => self::matchesHost($domain, $altNames, $info['subject']['CN'] ?? null),
            'altNames' => $altNames,
            'publicKey' => self::keyInfo($cert),
            'serial' => strtoupper($info['serialNumberHex'] ?? dechex((int) ($info['serialNumber'] ?? 0))),
            'signatureAlgorithm' => $info['signatureTypeSN'] ?? null,
            // Official (RFC/OID) name, e.g. sha256WithRSAEncryption
            'signatureAlgorithmName' => $info['signatureTypeLN'] ?? null,
            'version' => ($info['version'] ?? 0) + 1, // stored zero-based: 2 means X.509 v3
            'fingerprints' => [
                'sha256' => strtoupper(hash('sha256', $der)),
                'sha1' => strtoupper(hash('sha1', $der)),
                'md5' => strtoupper(hash('md5', $der)),
            ],
            'keyUsage' => $info['extensions']['keyUsage'] ?? null,
            'extendedKeyUsage' => $info['extensions']['extendedKeyUsage'] ?? null,
            'subjectKeyId' => $info['extensions']['subjectKeyIdentifier'] ?? null,
            'authorityKeyId' => isset($info['extensions']['authorityKeyIdentifier'])
                ? trim(str_replace('keyid:', '', $info['extensions']['authorityKeyIdentifier']))
                : null,
            'basicConstraints' => $info['extensions']['basicConstraints'] ?? null,
            'criticalExtensions' => self::criticalExtensions($der),
            // CA/Browser Forum policy OIDs say how the CA checked who you are.
            'validation' => match (true) {
                str_contains($policies = $info['extensions']['certificatePolicies'] ?? '', '2.23.140.1.1') => 'Extended Validation',
                str_contains($policies, '2.23.140.1.2.2') => 'Organization Validated',
                str_contains($policies, '2.23.140.1.2.3') => 'Individual Validated',
                str_contains($policies, '2.23.140.1.2.1') => 'Domain Validated',
                default => null,
            },
            // Embedded Signed Certificate Timestamps: proof it was logged publicly.
            'sctCount' => substr_count($info['extensions']['ct_precert_scts'] ?? '', 'Signed Certificate Timestamp'),
            'mustStaple' => str_contains($info['extensions']['tlsfeature'] ?? '', 'status_request'),
            'crlUrls' => self::uris($info['extensions']['crlDistributionPoints'] ?? ''),
            'ocspUrls' => self::uris($info['extensions']['authorityInfoAccess'] ?? '', 'OCSP'),
            'issuerUrls' => self::uris($info['extensions']['authorityInfoAccess'] ?? '', 'CA Issuers'),
            // base64(SHA-256(SubjectPublicKeyInfo)): the "pin" used by HPKP, SSL Labs and curl --pinnedpubkey.
            'spkiSha256' => ($spki = self::publicKeyDer($cert)) !== null ? base64_encode(hash('sha256', $spki, true)) : null,
            'pem' => $pem,
        ];
    }

    /**
     * URLs in an extension's text, e.g. "OCSP - URI:http://…" lines.
     *
     * @return list<string>
     */
    private static function uris(string $text, ?string $label = null): array
    {
        $prefix = $label === null ? '' : preg_quote($label, '/') . ' - ';
        preg_match_all("/{$prefix}URI:(\S+)/", $text, $m);
        return $m[1];
    }

    /**
     * The DER SubjectPublicKeyInfo.
     *
     * @param \OpenSSLCertificate $cert
     */
    public static function publicKeyDer($cert): ?string
    {
        $key = openssl_pkey_get_public($cert);
        $pem = $key ? (openssl_pkey_get_details($key)['key'] ?? null) : null;
        return $pem ? base64_decode((string) preg_replace('/-----[^-]+-----|\s+/', '', $pem)) : null;
    }

    /** Extension OIDs => the names openssl_x509_parse() uses for them. */
    private const EXTENSIONS = [
        '2.5.29.14' => 'subjectKeyIdentifier',
        '2.5.29.15' => 'keyUsage',
        '2.5.29.17' => 'subjectAltName',
        '2.5.29.19' => 'basicConstraints',
        '2.5.29.30' => 'nameConstraints',
        '2.5.29.31' => 'crlDistributionPoints',
        '2.5.29.32' => 'certificatePolicies',
        '2.5.29.35' => 'authorityKeyIdentifier',
        '2.5.29.37' => 'extendedKeyUsage',
        '1.3.6.1.5.5.7.1.1' => 'authorityInfoAccess',
        '1.3.6.1.5.5.7.1.24' => 'tlsfeature',
        '1.3.6.1.4.1.11129.2.4.2' => 'ct_precert_scts',
    ];

    /**
     * Extensions marked critical: clients must reject the certificate if they
     * don't understand them. openssl_x509_parse() drops this flag, so it is
     * read from the DER: Certificate > tbsCertificate > [3] > Extension
     * { extnID OID, critical BOOLEAN DEFAULT FALSE, extnValue OCTET STRING }.
     *
     * @return list<string> names as in openssl_x509_parse()'s extensions, or the OID
     */
    public static function criticalExtensions(string $der): array
    {
        $certificate = self::derChildren($der)[0] ?? null;
        $tbs = $certificate ? (self::derChildren($certificate['value'])[0] ?? null) : null;
        $critical = [];
        foreach ($tbs ? self::derChildren($tbs['value']) : [] as $field) {
            if ($field['tag'] !== 0xA3) {
                continue;
            }
            $list = self::derChildren($field['value'])[0]['value'] ?? '';
            foreach (self::derChildren($list) as $extension) {
                [$id, $flag] = self::derChildren($extension['value']) + [null, null];
                if ($id && $id['tag'] === 0x06 && $flag && $flag['tag'] === 0x01 && $flag['value'] !== "\x00") {
                    $oid = self::oid($id['value']);
                    $critical[] = self::EXTENSIONS[$oid] ?? $oid;
                }
            }
        }
        return $critical;
    }

    /**
     * The elements directly inside a DER value.
     *
     * @return list<array{tag:int,value:string}>
     */
    private static function derChildren(string $der): array
    {
        $children = [];
        $p = 0;
        $end = strlen($der);
        while ($p + 2 <= $end) {
            $tag = ord($der[$p]);
            $length = ord($der[$p + 1]);
            $p += 2;
            if ($length & 0x80) { // long form: the next n bytes hold the length
                $n = $length & 0x7F;
                if ($n < 1 || $n > 4 || $p + $n > $end) {
                    break;
                }
                $length = (int) hexdec(bin2hex(substr($der, $p, $n)));
                $p += $n;
            }
            if ($p + $length > $end) {
                break;
            }
            $children[] = ['tag' => $tag, 'value' => substr($der, $p, $length)];
            $p += $length;
        }
        return $children;
    }

    private static function oid(string $bytes): string
    {
        $parts = [];
        $value = 0;
        foreach (str_split($bytes) as $byte) {
            $value = ($value << 7) | (ord($byte) & 0x7F);
            if (!(ord($byte) & 0x80)) {
                $parts[] = $value;
                $value = 0;
            }
        }
        if ($parts === []) {
            return '';
        }
        $first = array_shift($parts);
        $head = $first < 80 ? [intdiv($first, 40), $first % 40] : [2, $first - 80];
        return implode('.', array_merge($head, $parts));
    }

    /**
     * @param array<string,string|list<string>> $dn
     * @return array<string,string>
     */
    private static function names(array $dn): array
    {
        return array_map(fn ($v) => is_array($v) ? implode(', ', $v) : (string) $v, $dn);
    }

    /**
     * @param list<string> $altNames
     */
    private static function matchesHost(string $domain, array $altNames, ?string $commonName): bool
    {
        foreach ($altNames ?: [strtolower((string) $commonName)] as $name) {
            if ($name === $domain) {
                return true;
            }
            // *.example.com covers exactly one extra label.
            if (str_starts_with($name, '*.') && substr_count($domain, '.') === substr_count($name, '.')
                && str_ends_with($domain, substr($name, 1))) {
                return true;
            }
        }
        return false;
    }
}
