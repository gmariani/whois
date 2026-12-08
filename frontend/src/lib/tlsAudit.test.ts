import { describe, expect, it } from 'vitest';
import type { ChainCertificate, PublicKeyInfo, TlsScan, TlsSection } from '../types';
import { auditTls, cipherRating, groupRating, keyRating, signatureRating } from './tlsAudit';

const NOW = new Date('2026-12-08T00:00:00Z');

const ec = (curve: string): PublicKeyInfo => ({ type: `Elliptic Curve (${curve})`, algorithm: 'EC', curve, bits: Number(curve.slice(2)) });
const rsa = (bits: number): PublicKeyInfo => ({ type: 'RSA', algorithm: 'RSA', curve: null, bits });
const ca = (subject: string, publicKey: PublicKeyInfo, extra: Partial<ChainCertificate> = {}): ChainCertificate => ({
    subject,
    issuer: 'Some Root',
    validTo: '2030-01-01T00:00:00Z',
    publicKey,
    signatureAlgorithm: 'ecdsa-with-SHA384',
    selfSigned: false,
    source: 'server',
    ...extra,
});

const modernScan: TlsScan = {
    protocols: [
        { name: 'TLS 1.3', supported: true },
        { name: 'TLS 1.2', supported: true },
        { name: 'TLS 1.1', supported: false },
        { name: 'TLS 1.0', supported: false },
        { name: 'SSL 3.0', supported: false },
    ],
    tls13: { protocol: 'TLS 1.3', cipher: 'TLS_AES_128_GCM_SHA256', group: 'X25519MLKEM768', dhBits: null },
    tls12: { protocol: 'TLS 1.2', cipher: 'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256', group: 'X25519', dhBits: null },
    groups: ['X25519MLKEM768', 'X25519', 'P-384'],
    weakCiphers: [],
    cbcCipher: null,
    incomplete: [],
};

const site = (overrides: Partial<TlsSection> = {}): TlsSection => ({
    present: true,
    validTo: '2027-01-01T00:00:00Z',
    publicKey: { ...ec('P-384'), pem: null },
    signatureAlgorithm: 'ecdsa-with-SHA384',
    chain: [ca('YE1', ec('P-384')), ca('ISRG Root X1', rsa(4096), { selfSigned: true, source: 'trust store', signatureAlgorithm: 'RSA-SHA256' })],
    scan: modernScan,
    ...overrides,
});

const titles = (tls: TlsSection) => auditTls(tls, NOW).map((f) => `${f.severity}: ${f.title}`);

describe('auditTls', () => {
    it('finds nothing to fix on a P-384 chain with hybrid ML-KEM', () => {
        const findings = auditTls(site(), NOW);
        expect(findings.filter((f) => f.severity === 'broken' || f.severity === 'weak')).toEqual([]);
        expect(titles(site())).toContain('good: Post-quantum key exchange: X25519MLKEM768');
    });

    it('flags a P-256 intermediate as broken when the certificate outlives Chrome\'s distrust date', () => {
        const tls = site({ validTo: '2027-06-01T00:00:00Z', chain: [ca('Sectigo DV E36', ec('P-256'))] });
        const finding = auditTls(tls, NOW).find((f) => f.area === 'Chain')!;
        expect(finding.severity).toBe('broken');
        expect(finding.title).toBe('CA "Sectigo DV E36" uses a P-256 key');
    });

    it('only warns about a P-256 intermediate when the certificate expires before the deadline', () => {
        const tls = site({ validTo: '2027-02-01T00:00:00Z', chain: [ca('WE1', ec('P-256'))] });
        expect(auditTls(tls, NOW).find((f) => f.area === 'Chain')?.severity).toBe('weak');
    });

    it('treats a P-256 CA as broken once the deadline has passed', () => {
        expect(keyRating(ec('P-256'), 'ca', new Date('2027-03-16')).severity).toBe('broken');
    });

    it('warns about a P-256 server key and P-256 key exchange without post-quantum', () => {
        const tls = site({
            publicKey: { ...ec('P-256'), pem: null },
            scan: { ...modernScan, tls13: { ...modernScan.tls13!, group: 'P-256' }, groups: ['P-256', 'X25519'] },
        });
        expect(titles(tls)).toEqual(
            expect.arrayContaining([
                'weak: Certificate key: Elliptic Curve (P-256)',
                'weak: No post-quantum key exchange',
                'weak: Prefers P-256 for key exchange',
            ]),
        );
    });

    it('does not claim "no post-quantum" when the group probe timed out', () => {
        const tls = site({ scan: { ...modernScan, tls13: { ...modernScan.tls13!, group: 'X25519' }, groups: ['X25519'], incomplete: ['groups'] } });
        expect(titles(tls)).not.toContain('weak: No post-quantum key exchange');
        expect(titles(tls)).toContain('notice: Some probes timed out');
    });

    it('reports legacy protocols, broken ciphers and weak DH (badssl-style server)', () => {
        const tls = site({
            scan: {
                protocols: [
                    { name: 'TLS 1.3', supported: false },
                    { name: 'TLS 1.2', supported: true },
                    { name: 'TLS 1.1', supported: true },
                    { name: 'TLS 1.0', supported: true },
                    { name: 'SSL 3.0', supported: true },
                ],
                tls13: null,
                tls12: { protocol: 'TLS 1.2', cipher: 'TLS_DHE_RSA_WITH_AES_128_CBC_SHA256', group: null, dhBits: 1024 },
                groups: [],
                weakCiphers: ['TLS_ECDHE_RSA_WITH_RC4_128_SHA', 'TLS_RSA_WITH_3DES_EDE_CBC_SHA', 'TLS_RSA_WITH_AES_128_CBC_SHA'],
                cbcCipher: 'TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA',
                incomplete: [],
            },
        });
        expect(titles(tls)).toEqual([
            'broken: SSL 3.0 enabled',
            'broken: 1024-bit Diffie-Hellman',
            'broken: 2 broken cipher suites accepted',
            'weak: TLS 1.0 and TLS 1.1 enabled',
            'weak: No TLS 1.3',
            'weak: 1 cipher suite without forward secrecy',
            'notice: CBC cipher suites accepted',
        ]);
    });

    it('notes when the root could not be checked', () => {
        const tls = site({ chain: [ca('GTS Root R4', ec('P-384'), { issuer: 'GlobalSign Root CA' })] });
        expect(titles(tls)).toContain('notice: Root not checked');
    });

    it('ignores the hash of a root\'s self-signature but not an intermediate\'s', () => {
        const root = ca('Old Root', rsa(2048), { selfSigned: true, signatureAlgorithm: 'RSA-SHA1' });
        expect(titles(site({ chain: [root] }))).toEqual(['good: Post-quantum key exchange: X25519MLKEM768']);
        const intermediate = ca('Old CA', rsa(2048), { signatureAlgorithm: 'RSA-SHA1' });
        expect(titles(site({ chain: [intermediate, root] }))).toContain('broken: CA "Old CA" signed with RSA-SHA1');
    });
});

describe('auditTls: protocol features and chain', () => {
    it('flags compression, missing renegotiation and downgrade protection', () => {
        const tls = site({
            scan: {
                ...modernScan,
                compression: true,
                fallbackScsv: false,
                features: { secureRenegotiation: false, extendedMasterSecret: true, ocspStapling: false, sessionTickets: false, alpn: 'h2' },
            },
        });
        expect(titles(tls)).toEqual(expect.arrayContaining(['broken: TLS compression enabled', 'weak: No secure renegotiation', 'weak: No downgrade protection']));
    });

    it('reports the weakest DH prime across all accepted suites', () => {
        const tls = site({
            scan: {
                ...modernScan,
                suites: [{ protocol: 'TLS 1.2', serverPreference: null, ciphers: [{ name: 'TLS_DHE_RSA_WITH_AES_128_GCM_SHA256', group: null, dhBits: 1024 }] }],
            },
        });
        expect(titles(tls)).toContain('broken: 1024-bit Diffie-Hellman');
    });

    it('lists chain issues and trusts cross-signed roots', () => {
        const crossSigned = ca('GTS Root R4', ec('P-384'), { issuer: 'GlobalSign Root CA', trustedKey: true });
        const tls = site({
            chain: [crossSigned],
            chainInfo: { provided: 2, bytes: 2000, issues: [{ severity: 'weak', text: 'chain may be incomplete' }] },
        });
        expect(titles(tls)).toContain('weak: Chain problem');
        expect(titles(tls)).not.toContain('notice: Root not checked');
    });

    it('notes a certificate without embedded CT', () => {
        expect(titles(site({ sctCount: 0 }))).toContain('notice: No embedded Certificate Transparency');
        expect(titles(site({ sctCount: 2 }))).not.toContain('notice: No embedded Certificate Transparency');
    });
});

describe('ratings', () => {
    it.each([
        ['TLS_AES_256_GCM_SHA384', 'good'],
        ['TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256', 'good'],
        ['TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA', 'notice'],
        ['TLS_RSA_WITH_AES_128_GCM_SHA256', 'weak'],
        ['TLS_RSA_WITH_3DES_EDE_CBC_SHA', 'broken'],
        ['TLS_DH_anon_WITH_AES_128_CBC_SHA', 'broken'],
        ['TLS_RSA_EXPORT_WITH_RC4_40_MD5', 'broken'],
        ['TLS_RSA_WITH_NULL_SHA256', 'broken'],
    ])('cipher %s is %s', (suite, severity) => {
        expect(cipherRating(suite).severity).toBe(severity);
    });

    it.each([
        ['X25519MLKEM768', 'good'],
        ['SecP256r1MLKEM768', 'good'],
        ['MLKEM1024', 'good'],
        ['X25519Kyber768Draft00', 'notice'],
        ['X25519', 'notice'],
        ['P-256', 'weak'],
        ['P-384', 'good'],
    ])('group %s is %s', (group, severity) => {
        expect(groupRating(group).severity).toBe(severity);
    });

    it('rates keys and signatures', () => {
        expect(keyRating(rsa(1024), 'server').severity).toBe('broken');
        expect(keyRating(rsa(2048), 'server').severity).toBe('good');
        expect(keyRating(ec('P-384'), 'ca').severity).toBe('good');
        expect(signatureRating('RSA-SHA1').severity).toBe('broken');
        expect(signatureRating('sha1WithRSAEncryption').severity).toBe('broken');
        expect(signatureRating('RSA-MD5').severity).toBe('broken');
        expect(signatureRating('RSA-SHA256').severity).toBe('good');
        expect(signatureRating('ecdsa-with-SHA256').severity).toBe('good');
    });
});
