<?php

declare(strict_types=1);

namespace Whois\Tls;

/**
 * The machine's CA bundle, used to find a chain's root: servers usually don't
 * send it, but its key type matters (browsers distrust roots, not just
 * intermediates, by key algorithm).
 */
final class TrustStore
{
    /** @var list<\OpenSSLCertificate>|null */
    private static ?array $roots = null;

    /**
     * The trusted certificate that signed this one, if the bundle has it.
     *
     * @param \OpenSSLCertificate $cert
     * @return \OpenSSLCertificate|null
     */
    public static function issuerOf($cert)
    {
        $issuer = (openssl_x509_parse($cert) ?: [])['issuer'] ?? null;
        if ($issuer === null) {
            return null;
        }
        foreach (self::roots() as $root) {
            // Same name, and its key really made the signature (rules out re-keyed roots).
            $subject = (openssl_x509_parse($root) ?: [])['subject'] ?? null;
            if ($subject == $issuer && openssl_x509_verify($cert, openssl_pkey_get_public($root)) === 1) {
                return $root;
            }
        }
        return null;
    }

    /**
     * @return list<\OpenSSLCertificate>
     */
    private static function roots(): array
    {
        if (self::$roots !== null) {
            return self::$roots;
        }
        $locations = openssl_get_cert_locations();
        $candidates = array_filter([
            ini_get('openssl.cafile') ?: null,
            ini_get('curl.cainfo') ?: null,
            getenv($locations['default_cert_file_env'] ?? 'SSL_CERT_FILE') ?: null,
            $locations['default_cert_file'] ?? null,
            '/etc/ssl/certs/ca-certificates.crt', // Debian/Ubuntu
            '/etc/pki/tls/certs/ca-bundle.crt', // RHEL/CentOS/AlmaLinux (most cPanel hosts)
            '/etc/ssl/cert.pem', // Alpine, macOS
        ]);

        self::$roots = [];
        foreach ($candidates as $file) {
            if (!is_readable($file)) {
                continue;
            }
            preg_match_all('/-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----/s', (string) file_get_contents($file), $pems);
            foreach ($pems[0] as $pem) {
                if ($cert = openssl_x509_read($pem)) {
                    self::$roots[] = $cert;
                }
            }
            if (self::$roots) {
                break;
            }
        }
        return self::$roots;
    }
}
