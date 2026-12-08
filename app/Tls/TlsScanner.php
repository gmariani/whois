<?php

declare(strict_types=1);

namespace Whois\Tls;

use Whois\Support\Ip;

/**
 * Finds out which protocol versions, cipher suites and key-exchange groups a
 * server accepts by sending hand-built ClientHellos and reading the server's
 * plaintext reply. No handshake is completed and no crypto is needed:
 *
 *  - TLS 1.3: the ClientHello offers groups but an empty key_share, so the
 *    server answers with a HelloRetryRequest naming the group it picked.
 *  - TLS 1.2 and older: the ServerHello names the cipher suite, and the
 *    ServerKeyExchange (still unencrypted) names the curve or DH prime size.
 *
 * PHP's own TLS stack can't be used for this: it doesn't report the key
 * exchange group, and its OpenSSL may not offer ML-KEM or old protocols.
 */
final class TlsScanner
{
    public const TLS13 = 0x0304;
    public const TLS12 = 0x0303;
    public const TLS11 = 0x0302;
    public const TLS10 = 0x0301;
    public const SSL3 = 0x0300;

    public const VERSIONS = [
        self::TLS13 => 'TLS 1.3',
        self::TLS12 => 'TLS 1.2',
        self::TLS11 => 'TLS 1.1',
        self::TLS10 => 'TLS 1.0',
        self::SSL3 => 'SSL 3.0',
    ];

    /** IANA names, so the front-end can classify a suite from its name alone. */
    public const SUITES = [
        // TLS 1.3
        0x1301 => 'TLS_AES_128_GCM_SHA256',
        0x1302 => 'TLS_AES_256_GCM_SHA384',
        0x1303 => 'TLS_CHACHA20_POLY1305_SHA256',
        // TLS 1.2, forward secret, authenticated encryption
        0xC02B => 'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256',
        0xC02F => 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256',
        0xC02C => 'TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384',
        0xC030 => 'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384',
        0xCCA9 => 'TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256',
        0xCCA8 => 'TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256',
        0x009E => 'TLS_DHE_RSA_WITH_AES_128_GCM_SHA256',
        0x009F => 'TLS_DHE_RSA_WITH_AES_256_GCM_SHA384',
        0xCCAA => 'TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256',
        // CBC mode
        0xC009 => 'TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA',
        0xC00A => 'TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA',
        0xC013 => 'TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA',
        0xC014 => 'TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA',
        0xC023 => 'TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256',
        0xC024 => 'TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384',
        0xC027 => 'TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256',
        0xC028 => 'TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384',
        0x0033 => 'TLS_DHE_RSA_WITH_AES_128_CBC_SHA',
        0x0039 => 'TLS_DHE_RSA_WITH_AES_256_CBC_SHA',
        0x0067 => 'TLS_DHE_RSA_WITH_AES_128_CBC_SHA256',
        0x006B => 'TLS_DHE_RSA_WITH_AES_256_CBC_SHA256',
        // RSA key exchange: no forward secrecy
        0x009C => 'TLS_RSA_WITH_AES_128_GCM_SHA256',
        0x009D => 'TLS_RSA_WITH_AES_256_GCM_SHA384',
        0x002F => 'TLS_RSA_WITH_AES_128_CBC_SHA',
        0x0035 => 'TLS_RSA_WITH_AES_256_CBC_SHA',
        0x003C => 'TLS_RSA_WITH_AES_128_CBC_SHA256',
        0x003D => 'TLS_RSA_WITH_AES_256_CBC_SHA256',
        0x0041 => 'TLS_RSA_WITH_CAMELLIA_128_CBC_SHA',
        0x0084 => 'TLS_RSA_WITH_CAMELLIA_256_CBC_SHA',
        // Broken: 3DES, RC4, DES, export grade, no encryption, no authentication
        0x000A => 'TLS_RSA_WITH_3DES_EDE_CBC_SHA',
        0x0016 => 'TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA',
        0xC012 => 'TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA',
        0xC008 => 'TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA',
        0x0005 => 'TLS_RSA_WITH_RC4_128_SHA',
        0x0004 => 'TLS_RSA_WITH_RC4_128_MD5',
        0xC011 => 'TLS_ECDHE_RSA_WITH_RC4_128_SHA',
        0xC007 => 'TLS_ECDHE_ECDSA_WITH_RC4_128_SHA',
        0x0009 => 'TLS_RSA_WITH_DES_CBC_SHA',
        0x0015 => 'TLS_DHE_RSA_WITH_DES_CBC_SHA',
        0x0003 => 'TLS_RSA_EXPORT_WITH_RC4_40_MD5',
        0x0006 => 'TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5',
        0x0008 => 'TLS_RSA_EXPORT_WITH_DES40_CBC_SHA',
        0x0014 => 'TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA',
        0x0001 => 'TLS_RSA_WITH_NULL_MD5',
        0x0002 => 'TLS_RSA_WITH_NULL_SHA',
        0x003B => 'TLS_RSA_WITH_NULL_SHA256',
        0xC010 => 'TLS_ECDHE_RSA_WITH_NULL_SHA',
        0xC006 => 'TLS_ECDHE_ECDSA_WITH_NULL_SHA',
        0x0018 => 'TLS_DH_anon_WITH_RC4_128_MD5',
        0x001B => 'TLS_DH_anon_WITH_3DES_EDE_CBC_SHA',
        0x0034 => 'TLS_DH_anon_WITH_AES_128_CBC_SHA',
        0x003A => 'TLS_DH_anon_WITH_AES_256_CBC_SHA',
        0x00A6 => 'TLS_DH_anon_WITH_AES_128_GCM_SHA256',
        0xC018 => 'TLS_ECDH_anon_WITH_AES_128_CBC_SHA',
        0xC019 => 'TLS_ECDH_anon_WITH_AES_256_CBC_SHA',
    ];

    /** Key-exchange groups, in the order Chrome offers them, then the rest. */
    public const GROUPS = [
        0x11EC => 'X25519MLKEM768',
        0x001D => 'X25519',
        0x0017 => 'P-256',
        0x0018 => 'P-384',
        0x11EB => 'SecP256r1MLKEM768',
        0x11ED => 'SecP384r1MLKEM1024',
        0x0201 => 'MLKEM768',
        0x0202 => 'MLKEM1024',
        0x0019 => 'P-521',
        0x001E => 'X448',
        0x6399 => 'X25519Kyber768Draft00',
        0x0100 => 'ffdhe2048',
        0x0101 => 'ffdhe3072',
        0x0102 => 'ffdhe4096',
    ];

    /** Classical curves only, for TLS 1.2 and older. */
    private const GROUPS_TLS12 = [0x001D, 0x0017, 0x0018, 0x0019];

    private const SIGNATURE_ALGORITHMS = [
        0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, // what browsers send
        0x0603, 0x0807, 0x0808, 0x0809, 0x080A, 0x080B, 0x0904, 0x0905, 0x0906, // P-521, EdDSA, RSA-PSS-PSS, ML-DSA
        0x0203, 0x0201, // SHA-1, so servers with old certificates still answer
    ];

    private const MAX_ROUNDS = 12;

    /** When the whole scan has to stop, however many probes are left. */
    private float $budgetEnds = INF;

    /**
     * @param float $timeout seconds for one round of probes
     * @param float $budget seconds for the whole scan
     */
    public function __construct(
        private readonly string $ip,
        private readonly string $host,
        private readonly int $port = 443,
        private readonly float $timeout = 6.0,
        private readonly float $budget = 15.0,
    ) {
    }

    /**
     * @return array<string,mixed>
     */
    public function scan(): array
    {
        $this->budgetEnds = microtime(true) + $this->budget;

        $tls13 = [0x1301, 0x1302, 0x1303];
        $modern = array_keys(array_filter(self::SUITES, fn ($n, $id) => $id > 0x1303 && !self::isWeak($n) && !str_contains($n, '_CBC_'), ARRAY_FILTER_USE_BOTH));
        $cbc = array_keys(array_filter(self::SUITES, fn ($n) => str_contains($n, '_CBC_') && !self::isWeak($n)));
        $weak = array_keys(array_filter(self::SUITES, fn ($n) => self::isWeak($n)));
        $legacy = array_merge($modern, $cbc, $weak);

        // Independent probes run in parallel; the two enumerations then go on
        // in rounds, each time leaving out what the server picked last.
        $first = [
            'tls13' => self::clientHello($this->host, self::TLS13, $tls13, array_keys(self::GROUPS)),
            // Best first, like a browser, but with everything so support itself is never missed.
            'tls12' => self::clientHello($this->host, self::TLS12, $legacy, self::GROUPS_TLS12),
            'weak' => self::clientHello($this->host, self::TLS12, $weak, self::GROUPS_TLS12),
            'cbc' => self::clientHello($this->host, self::TLS12, $cbc, self::GROUPS_TLS12),
            'tls11' => self::clientHello($this->host, self::TLS11, $legacy, self::GROUPS_TLS12),
            'tls10' => self::clientHello($this->host, self::TLS10, $legacy, self::GROUPS_TLS12),
            'ssl3' => self::clientHello($this->host, self::SSL3, $legacy, []),
        ];
        $results = $this->run($first);

        if (array_filter($results, fn ($r) => $r['status'] !== 'error') === []) {
            return ['error' => $results['tls13']['error'] ?? 'Could not connect on port 443'];
        }
        // Some servers handle one handshake at a time, so parallel probes queue
        // up and time out. The server is alive, so give those a second go.
        $timedOut = array_keys(array_filter($results, fn ($r) => ($r['error'] ?? null) === 'Timed out'));
        if ($timedOut) {
            $results = array_merge($results, $this->run(array_intersect_key($first, array_flip($timedOut))));
        }

        $accepted = fn (array $r, int $version) => $r['status'] === 'accepted' && $r['version'] === $version;

        // Each enumeration: offer what's left, record what the server picks, repeat.
        $found = ['groups' => [], 'weak' => []];
        $left = ['groups' => array_keys(self::GROUPS), 'weak' => $weak];
        $incomplete = [];
        $next = ['groups' => $results['tls13'], 'weak' => $results['weak']];

        for ($round = 0; $next; $round++) {
            $hellos = [];
            foreach ($next as $list => $r) {
                if ($r['status'] === 'error') {
                    $incomplete[$list] = true;
                    continue;
                }
                $picked = $list === 'groups'
                    ? ($accepted($r, self::TLS13) ? $r['group'] : null)
                    : ($r['status'] === 'accepted' ? $r['cipher'] : null);
                if ($picked === null || !in_array($picked, $left[$list], true)) {
                    continue; // refused everything left (or answered off-list): done
                }
                $found[$list][] = $list === 'groups' ? self::GROUPS[$picked] : self::SUITES[$picked];
                $left[$list] = array_values(array_diff($left[$list], [$picked]));
                if ($left[$list]) {
                    $hellos[$list] = $list === 'groups'
                        ? self::clientHello($this->host, self::TLS13, $tls13, $left[$list])
                        : self::clientHello($this->host, self::TLS12, $left[$list], self::GROUPS_TLS12);
                }
            }
            if ($hellos && ($round + 1 >= self::MAX_ROUNDS || microtime(true) >= $this->budgetEnds)) {
                $incomplete += array_fill_keys(array_keys($hellos), true);
                break;
            }
            $next = $hellos ? $this->run($hellos) : [];
        }

        $supported = fn (string $key, int $version) => $results[$key]['status'] === 'error' ? null : $accepted($results[$key], $version);

        $tls12 = $results['tls12'];
        $describe = fn (array $r) => [
            'protocol' => self::VERSIONS[$r['version']] ?? sprintf('0x%04X', $r['version']),
            'cipher' => self::SUITES[$r['cipher']] ?? sprintf('0x%04X', $r['cipher']),
            'group' => $r['group'] !== null ? (self::GROUPS[$r['group']] ?? sprintf('0x%04X', $r['group'])) : null,
            'dhBits' => $r['dhBits'] ?? null,
        ];

        return [
            'protocols' => [
                ['name' => 'TLS 1.3', 'supported' => $supported('tls13', self::TLS13)],
                ['name' => 'TLS 1.2', 'supported' => $supported('tls12', self::TLS12)],
                ['name' => 'TLS 1.1', 'supported' => $supported('tls11', self::TLS11)],
                ['name' => 'TLS 1.0', 'supported' => $supported('tls10', self::TLS10)],
                ['name' => 'SSL 3.0', 'supported' => $supported('ssl3', self::SSL3)],
            ],
            'tls13' => $accepted($results['tls13'], self::TLS13) ? $describe($results['tls13']) : null,
            'tls12' => $accepted($tls12, self::TLS12) ? $describe($tls12) : null,
            // TLS 1.3 groups in the order the server chose them when offered Chrome's list.
            'groups' => $found['groups'],
            'weakCiphers' => $found['weak'],
            // Lists that may be missing entries because a probe timed out.
            'incomplete' => array_keys($incomplete),
            'cbcCipher' => $results['cbc']['status'] === 'accepted' ? (self::SUITES[$results['cbc']['cipher']] ?? null) : null,
        ];
    }

    private static function isWeak(string $suite): bool
    {
        return (bool) preg_match('/^TLS_RSA_|_anon_|_NULL_|_EXPORT_|_RC4_|_RC2_|_DES_|_DES40_|_3DES_|_MD5$/', $suite);
    }

    /**
     * @param list<int> $ciphers
     * @param list<int> $groups
     */
    public static function clientHello(string $host, int $version, array $ciphers, array $groups): string
    {
        $tls13 = $version >= self::TLS13;
        $ext = '';
        if ($version >= self::TLS10) {
            if ($host !== '' && !Ip::isIp($host)) {
                $entry = "\x00" . pack('n', strlen($host)) . $host;
                $ext .= self::extension(0x0000, pack('n', strlen($entry)) . $entry);
            }
            if ($groups) {
                $ext .= self::extension(0x000A, pack('n', 2 * count($groups)) . pack('n*', ...$groups));
            }
            $ext .= self::extension(0x000B, "\x01\x00"); // uncompressed points
            if ($version >= self::TLS12) {
                $ext .= self::extension(0x000D, pack('n', 2 * count(self::SIGNATURE_ALGORITHMS)) . pack('n*', ...self::SIGNATURE_ALGORITHMS));
            }
            $ext .= self::extension(0x0017, ''); // extended master secret
            $ext .= self::extension(0xFF01, "\x00"); // secure renegotiation
            if ($tls13) {
                $ext .= self::extension(0x002B, "\x02\x03\x04"); // supported_versions: TLS 1.3 only
                $ext .= self::extension(0x002D, "\x01\x01"); // psk_dhe_ke
                $ext .= self::extension(0x0033, "\x00\x00"); // key_share with no shares: ask the server to pick
            }
        } else {
            $ciphers[] = 0x00FF; // SSL 3.0 has no extensions: signal secure renegotiation as a suite
        }

        $body = pack('n', $tls13 ? self::TLS12 : $version) . random_bytes(32)
            . ($tls13 ? "\x20" . random_bytes(32) : "\x00")
            . pack('n', 2 * count($ciphers)) . pack('n*', ...$ciphers)
            . "\x01\x00";
        if ($ext !== '') {
            // Some servers hang on ClientHellos of 256-511 bytes (RFC 7685): pad to 512.
            $length = 4 + strlen($body) + 2 + strlen($ext);
            if ($length < 512) {
                $ext .= self::extension(0x0015, str_repeat("\0", max(0, 512 - $length - 4)));
            }
            $body .= pack('n', strlen($ext)) . $ext;
        }

        $handshake = "\x01" . substr(pack('N', strlen($body)), 1) . $body;
        return "\x16" . pack('n', $version === self::SSL3 ? self::SSL3 : self::TLS10) . pack('n', strlen($handshake)) . $handshake;
    }

    private static function extension(int $type, string $data): string
    {
        return pack('nn', $type, strlen($data)) . $data;
    }

    /**
     * Reads the server's reply as far as it is needed.
     *
     * @return array{status:'accepted'|'rejected'|'error',version?:int,cipher?:int,group?:int|null,dhBits?:int|null,alert?:int|null,error?:string}|null
     *     null while more bytes are needed and the connection is still open
     */
    public static function parseResponse(string $bytes, bool $closed): ?array
    {
        $handshake = '';
        $hello = null;
        $pos = 0;
        while (strlen($bytes) - $pos >= 5) {
            $type = ord($bytes[$pos]);
            $length = unpack('n', $bytes, $pos + 3)[1];
            if ($type < 20 || $type > 23) {
                return ['status' => 'error', 'error' => 'Not a TLS server'];
            }
            if (strlen($bytes) - $pos - 5 < $length) {
                break;
            }
            $fragment = substr($bytes, $pos + 5, $length);
            $pos += 5 + $length;

            if ($type === 21) { // alert: the server refused what was offered
                return $hello ?? ['status' => 'rejected', 'alert' => strlen($fragment) >= 2 ? ord($fragment[1]) : null];
            }
            if ($type !== 22) {
                return $hello ?? ['status' => 'error', 'error' => 'Unexpected TLS record'];
            }

            $handshake .= $fragment;
            while (strlen($handshake) >= 4) {
                $length = unpack('N', "\0" . substr($handshake, 1, 3))[1];
                if (strlen($handshake) < 4 + $length) {
                    break;
                }
                $message = substr($handshake, 4, $length);
                $messageType = ord($handshake[0]);
                $handshake = substr($handshake, 4 + $length);

                if ($messageType === 2) {
                    $hello = self::serverHello($message);
                    if ($hello === null) {
                        return ['status' => 'error', 'error' => 'Malformed ServerHello'];
                    }
                    $name = self::SUITES[$hello['cipher']] ?? '';
                    // TLS 1.3 names the group in the ServerHello; older versions only
                    // in the ServerKeyExchange, and only for (EC)DHE suites.
                    if ($hello['version'] >= self::TLS13 || !preg_match('/^TLS_(EC)?DHE?_/', $name)) {
                        return $hello;
                    }
                } elseif ($hello !== null && $messageType === 12) {
                    return self::serverKeyExchange($hello, $message);
                } elseif ($hello !== null && $messageType === 14) { // ServerHelloDone
                    return $hello;
                }
            }
        }

        if (!$closed) {
            return null;
        }
        return $hello ?? ['status' => 'rejected', 'alert' => null];
    }

    /**
     * @return array{status:'accepted',version:int,cipher:int,group:int|null,dhBits:null}|null
     */
    private static function serverHello(string $m): ?array
    {
        if (strlen($m) < 38) {
            return null;
        }
        // A HelloRetryRequest (a ServerHello with a fixed random, RFC 8446 4.1.3) is parsed the same way: its
        // key_share holds just the group the server wants, which is all we need.
        $version = unpack('n', $m)[1];
        $p = 35 + ord($m[34]);
        if (strlen($m) < $p + 3) {
            return null;
        }
        $cipher = unpack('n', $m, $p)[1];
        $p += 3; // cipher suite + compression method

        $group = null;
        if (strlen($m) >= $p + 2) {
            $end = min(strlen($m), $p + 2 + unpack('n', $m, $p)[1]);
            $p += 2;
            while ($p + 4 <= $end) {
                ['type' => $type, 'length' => $length] = unpack('ntype/nlength', $m, $p);
                $data = substr($m, $p + 4, $length);
                $p += 4 + $length;
                if ($type === 0x002B && strlen($data) >= 2) {
                    $version = unpack('n', $data)[1];
                } elseif ($type === 0x0033 && strlen($data) >= 2) {
                    // HelloRetryRequest: just the group. ServerHello: group + key.
                    $group = unpack('n', $data)[1];
                }
            }
        }
        return ['status' => 'accepted', 'version' => $version, 'cipher' => $cipher, 'group' => $group, 'dhBits' => null];
    }

    /**
     * @param array{status:'accepted',version:int,cipher:int,group:int|null,dhBits:int|null} $hello
     * @return array{status:'accepted',version:int,cipher:int,group:int|null,dhBits:int|null}
     */
    private static function serverKeyExchange(array $hello, string $m): array
    {
        $name = self::SUITES[$hello['cipher']] ?? '';
        if (str_starts_with($name, 'TLS_ECDHE_')) {
            if (strlen($m) >= 3 && ord($m[0]) === 3) { // named_curve
                $hello['group'] = unpack('n', $m, 1)[1];
            }
        } elseif (strlen($m) >= 3) { // DHE: the prime p comes first
            $prime = ltrim(substr($m, 2, unpack('n', $m)[1]), "\0");
            if ($prime !== '') {
                $hello['dhBits'] = 8 * strlen($prime) - (8 - strlen(decbin(ord($prime[0]))));
            }
        }
        return $hello;
    }

    /**
     * Sends each ClientHello on its own connection, all at once.
     *
     * @param array<string,string> $hellos key => ClientHello
     * @return array<string,array<string,mixed>> key => parseResponse() result
     */
    private function run(array $hellos): array
    {
        $results = [];
        $open = [];
        $address = Ip::isV6($this->ip) ? "tcp://[{$this->ip}]:{$this->port}" : "tcp://{$this->ip}:{$this->port}";
        foreach ($hellos as $key => $hello) {
            $socket = @stream_socket_client($address, $errno, $error, $this->timeout, STREAM_CLIENT_CONNECT | STREAM_CLIENT_ASYNC_CONNECT);
            if ($socket === false) {
                $results[$key] = ['status' => 'error', 'error' => $error ?: 'Could not connect'];
                continue;
            }
            stream_set_blocking($socket, false);
            $open[(int) $socket] = ['key' => $key, 'socket' => $socket, 'out' => $hello, 'in' => ''];
        }

        $deadline = min(microtime(true) + $this->timeout, $this->budgetEnds);
        while ($open && ($left = $deadline - microtime(true)) > 0) {
            $read = $write = [];
            foreach ($open as $id => $c) {
                if ($c['out'] !== '') {
                    $write[$id] = $c['socket'];
                } else {
                    $read[$id] = $c['socket'];
                }
            }
            $except = null;
            if (!@stream_select($read, $write, $except, 0, (int) ($left * 1e6))) {
                break;
            }
            foreach ($write as $socket) {
                $c = &$open[(int) $socket];
                $sent = @fwrite($socket, $c['out']);
                if (!$sent) {
                    $results[$c['key']] = ['status' => 'error', 'error' => 'Could not connect'];
                    fclose($socket);
                    unset($open[(int) $socket]);
                } else {
                    $c['out'] = (string) substr($c['out'], $sent);
                }
                unset($c);
            }
            foreach ($read as $socket) {
                $c = &$open[(int) $socket];
                $chunk = @fread($socket, 16384);
                $closed = $chunk === false || $chunk === '' || feof($socket);
                $c['in'] .= (string) $chunk;
                $result = self::parseResponse($c['in'], $closed || strlen($c['in']) > 65536);
                if ($result !== null) {
                    $results[$c['key']] = $result;
                    fclose($socket);
                    unset($open[(int) $socket]);
                }
                unset($c);
            }
        }

        // Timed out. Silence is "unknown", not a refusal: slow servers would
        // otherwise look like they don't support anything.
        foreach ($open as $c) {
            $results[$c['key']] = $c['in'] === ''
                ? ['status' => 'error', 'error' => 'Timed out']
                : self::parseResponse($c['in'], true);
            fclose($c['socket']);
        }
        return $results;
    }
}
