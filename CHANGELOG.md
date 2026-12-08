# Changelog
All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [20261208]
### Added
- Security tab: new "SSL/TLS Encryption" section that rates every algorithm in the site's TLS setup and lists weak or broken ones, with the P-256 situation in mind (Chrome, Firefox and Edge distrust CA keys on ECDSA P-256 from 15 March 2027). It covers:
  - Certificate chain: key algorithm, curve, size and signature for the certificate, each intermediate and the root (looked up in the local trust store when the server doesn't send it). P-256 CA keys are flagged, as broken when the certificate expires after the distrust date.
  - Key exchange: the TLS 1.3 groups the server accepts and prefers, including post-quantum hybrid ML-KEM (X25519MLKEM768 and others), plus the TLS 1.2 curve or Diffie-Hellman size.
  - Protocols (SSL 3.0 to TLS 1.3), broken cipher suites (RC4, 3DES, DES, export, NULL, anonymous), suites without forward secrecy, and CBC suites.
  - These come from hand-built ClientHellos sent in parallel (`app/Tls/TlsScanner.php`), since PHP's TLS doesn't report the key exchange. Typical sites take about 0.2s; slow servers are capped at 15s and marked incomplete.
- Certificate details closer to Firefox's viewer: the public key shows its exponent and modulus (RSA) or public value (EC) as one line that expands on click, replacing the PEM blob; the signature algorithm reads "SHA-256 with RSA Encryption (sha256WithRSAEncryption)"; extensions marked critical get a "!" marker, and Basic Constraints is shown.
- SSL Labs-style details (still well under a second for typical sites):
  - Every cipher suite the server accepts per protocol (TLS 1.3 and 1.2), with its key exchange (ECDH group or DH size) and whether the server or client order decides; the same for key-exchange groups. TLS 1.3 CCM suites are now recognised.
  - Protocol details: TLS compression (CRIME), secure renegotiation, extended master secret, ALPN, OCSP stapling, session tickets, and downgrade protection (TLS_FALLBACK_SCSV) when TLS 1.0/1.1 are on.
  - Certificate: validation level (DV/OV/EV), embedded Certificate Transparency receipts, OCSP Must-Staple, CRL/OCSP/issuer URLs, and the public key pin (SHA-256 of the key, as in SSL Labs' "Pin SHA256").
  - Chain: certificates and bytes sent, plus issues (wrong order, sent root, expired CA, incomplete chain). Cross-signed roots whose key browsers trust directly (e.g. GTS Root R4) are recognised.
- Certificate chain viewer: a diagram from the root down to the site's certificate (with key type, expiry and any weak/broken rating); click any certificate in it to see its full details, like Firefox's per-certificate tabs. Extended Key Usages has its own section with Firefox's wording ("Server Authentication").

## [20261022]
### Fixed
- Domains whose name servers don't serve the zone (no SOA, a "lame delegation") were reported as "not delegated". The parent zone's delegation is now checked, the records the servers still return are shown, and the DNS tab explains the problem.

## [20261012]
### Changed
- Split the single `index.php` into PHP classes (`app/`), a JSON API (`api.php`) and a React front-end (`frontend/`). `npm run package` builds `dist/`, the exact set of files to upload. Each section of the results page now loads independently and in parallel.
- Registration data now comes from RDAP (registry, then registrar) located via IANA's bootstrap files; WHOIS is only used for TLDs without RDAP.
- IP network data now comes from each Regional Internet Registry's RDAP server instead of ARIN's REST API only.
- DNS queries go to the zone's authoritative servers in parallel (with TCP fallback for large answers) instead of one at a time. Replaced the abandoned `pear/net_dns2` (and its local patches) with `mikepultz/netdns2` v2.
- Geolocation tries ipinfo.io first (when `IP_INFO` is set), switches to a local DB-IP database (`app/bin/update-geoip.php`) once ipinfo's quota runs out, and uses ip-api.com only if that database isn't installed. KeyCDN was removed.
- SPF terms without a qualifier are now shown as "pass" (RFC 7208); previously they were listed as "neutral".
- Root domain detection uses the Public Suffix List (fixes `.co.uk` and similar).

### Fixed
- A WHOIS server that didn't answer was cached as "no registration data" for an hour; temporary failures are no longer cached.
- Bare IPv6 addresses were mangled by port stripping and reported as invalid domains.
- `.uk` WHOIS name-server lists picked up stray words after the block.

### Added
- New record types: HTTPS/SVCB (HTTP/3, encrypted ClientHello), TLSA/DANE for the website and for each mail server, and CDS/CDNSKEY (automated DNSSEC key updates, including the "remove DNSSEC" signal). The subdomain probe now also checks IPv6 (AAAA), MX on email-sending subdomains, and HTTPS on `www`.
- Editable lists in `app/data/` (subdomains, DKIM selectors, providers), checked by `composer test`. The subdomain probe grew from 145 to 242 names, and more DNS, email and hosting providers are recognised.
- Clean lookup URLs: `/projects/dns/google.com/` (also accepts `/https://example.com/...`). Old `?q=` links redirect.
- API protection: per-page tokens bound to the session and domain, same-origin checks, per-IP and per-token rate limits.
- SPF DNS-lookup count with warnings, expandable `include:` chains; CAA records; TLS chain and hostname check; DNSSEC status; registrar abuse contact and EPP status codes.
- Outbound requests to user-supplied domains refuse private/internal addresses.
- `app/bin/lookup.php` to run lookups from the command line.
- Tests: PHPUnit unit tests (`composer test`), live checks of the original example domains (`composer test:live`) and front-end tests (`npm test`).

## [20231205]
- Patched vendor/pear/net_dns2/Net/DNS2.php:generateError() to better handle errors
- Patched vendor/pear/net_dns2/Net/DNS2/Exception.php:__construct() to better handle errors

## [20230628]
### Added
- Revised dashboard to simplify general items
- Moved records to separate tab
- Clipboard icon to easily copy TXT record data

## [1.1.0] - 5/21/2022
### Added
- Current live version finally added to a repository.

## [1.0.0] - 1/1/2014
### Added
- Initial version was made around 2014, I didn't really version or track changes to it.
