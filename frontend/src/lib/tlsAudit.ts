// Rates the algorithms a site's TLS setup uses and lists what needs attention.
//
// Context (December 2026): agencies and vendors are moving off P-256 after
// reports of an undisclosed weakness (NSA advisory, 2 Dec 2026). Chrome, then
// Mozilla and Edge, will stop trusting certificate authorities with ECDSA P-256
// keys on 15 March 2027, and Google advises replacing P-256 server keys and
// adopting hybrid ML-KEM key exchange. Curve25519 (X25519/Ed25519) has been
// named in unconfirmed reports. No public paper confirms a break yet.

import type { ChainCertificate, PublicKeyInfo, TlsSection } from '../types';

export type Severity = 'broken' | 'weak' | 'notice' | 'good';

export interface Rating {
    severity: Severity;
    note: string;
}

export interface Finding extends Rating {
    area: 'Certificate' | 'Chain' | 'Protocol' | 'Key exchange' | 'Cipher' | 'Scan';
    title: string;
}

/** Chrome's distrust date for CA keys using ECDSA P-256. */
export const P256_CA_DISTRUST = new Date('2027-03-15T00:00:00Z');

const ORDER: Severity[] = ['broken', 'weak', 'notice', 'good'];
const GOOD = (note = ''): Rating => ({ severity: 'good', note });

export function keyRating(key: PublicKeyInfo | undefined, role: 'server' | 'ca', now = new Date()): Rating {
    if (!key) return { severity: 'notice', note: 'Key type unknown' };
    switch (key.algorithm) {
        case 'RSA':
            if (key.bits !== null && key.bits < 2048) return { severity: 'broken', note: `${key.bits}-bit RSA can be factored; 2048 bits is the minimum` };
            return GOOD();
        case 'DSA':
            return { severity: 'broken', note: 'DSA keys are obsolete and rejected by browsers' };
        case 'EC':
            if (key.curve === 'P-384' || key.curve === 'P-521') return GOOD();
            if (key.curve === 'P-256') {
                if (role === 'ca') {
                    return now >= P256_CA_DISTRUST
                        ? { severity: 'broken', note: 'Chrome no longer trusts CA keys on P-256 (since 15 March 2027)' }
                        : { severity: 'weak', note: 'Chrome, Firefox and Edge stop trusting CA keys on P-256 on 15 March 2027' };
                }
                return { severity: 'weak', note: 'P-256 is under suspicion; Google advises replacing P-256 server keys (P-384 or RSA)' };
            }
            return { severity: 'broken', note: `${key.curve ?? 'Unknown'} curve is too small or not supported by browsers` };
        case 'Ed25519':
            return { severity: 'notice', note: 'Curve25519 is named in unconfirmed reports about the weakness; browsers also don\'t accept Ed25519 certificates' };
        case 'Ed448':
            return { severity: 'notice', note: 'Browsers don\'t accept Ed448 certificates' };
        default:
            return { severity: 'notice', note: 'Key type unknown' };
    }
}

export function signatureRating(algorithm: string | null | undefined): Rating {
    if (!algorithm) return { severity: 'notice', note: 'Signature algorithm unknown' };
    if (/md[245]/i.test(algorithm)) return { severity: 'broken', note: 'MD5 signatures can be forged' };
    if (/sha-?1(?!\d)/i.test(algorithm)) return { severity: 'broken', note: 'SHA-1 signatures can be forged (SHAttered, 2017)' };
    return GOOD();
}

export function protocolRating(name: string): Rating {
    if (name === 'SSL 3.0') return { severity: 'broken', note: 'Broken (POODLE); never safe to enable' };
    if (name === 'TLS 1.0' || name === 'TLS 1.1') return { severity: 'weak', note: 'Deprecated (RFC 8996); browsers dropped it in 2020' };
    return GOOD();
}

const isPostQuantum = (group: string) => /MLKEM/i.test(group);

export function groupRating(group: string): Rating {
    if (/Kyber/i.test(group)) return { severity: 'notice', note: 'Pre-standard Kyber draft, being retired; X25519MLKEM768 replaces it' };
    if (isPostQuantum(group)) {
        return /^MLKEM/i.test(group)
            ? GOOD('Post-quantum (ML-KEM only, no classical part)')
            : GOOD('Post-quantum hybrid: safe even if the classical curve is broken');
    }
    if (group === 'P-256') return { severity: 'weak', note: 'Classical P-256 ECDH, the curve under suspicion' };
    if (group === 'X25519') return { severity: 'notice', note: 'Classical; Curve25519 is named in unconfirmed reports' };
    if (/^ffdhe(\d+)/.test(group)) return GOOD('Finite-field Diffie-Hellman');
    return GOOD('Classical');
}

export function dhRating(bits: number): Rating {
    if (bits < 2048) return { severity: 'broken', note: `${bits}-bit Diffie-Hellman can be broken (Logjam); use 2048+ or ECDHE` };
    return GOOD();
}

export function cipherRating(suite: string): Rating {
    if (/_NULL_/.test(suite)) return { severity: 'broken', note: 'No encryption at all' };
    if (/_anon_/.test(suite)) return { severity: 'broken', note: 'No server authentication: anyone can intercept' };
    if (/_EXPORT_/.test(suite)) return { severity: 'broken', note: '40-bit export-grade encryption (FREAK)' };
    if (/_RC4_/.test(suite)) return { severity: 'broken', note: 'RC4 is broken (RFC 7465)' };
    if (/_RC2_|_DES_|_DES40_/.test(suite)) return { severity: 'broken', note: 'DES/RC2 keys are brute-forceable' };
    if (/_3DES_/.test(suite)) return { severity: 'broken', note: '64-bit block cipher (Sweet32)' };
    if (/_MD5$/.test(suite)) return { severity: 'broken', note: 'MD5 message authentication' };
    if (/^TLS_RSA_WITH_/.test(suite)) return { severity: 'weak', note: 'RSA key exchange: no forward secrecy, so a stolen key decrypts past traffic' };
    if (/_CBC_/.test(suite)) return { severity: 'notice', note: 'CBC mode has a history of padding-oracle attacks; GCM/ChaCha20 are preferred' };
    return GOOD();
}

const severityRank = (s: Severity) => ORDER.indexOf(s);
export const worstRating = (ratings: Rating[]): Rating => ratings.reduce((a, b) => (severityRank(b.severity) < severityRank(a.severity) ? b : a), GOOD());

/** The key exchange a browser would get: TLS 1.3 if available, else TLS 1.2. */
export function preferredGroup(tls: TlsSection): string | null {
    return tls.scan?.tls13?.group ?? tls.scan?.tls12?.group ?? null;
}

/**
 * Everything worth knowing about the site's algorithms, worst first. A "good"
 * finding is only included where it answers the P-256 question directly.
 */
export function auditTls(tls: TlsSection, now = new Date()): Finding[] {
    if (!tls.present) return [];
    const findings: Finding[] = [];
    const add = (area: Finding['area'], title: string, rating: Rating) => findings.push({ area, title, ...rating });

    // --- The site's own certificate
    const leafKey = keyRating(tls.publicKey, 'server', now);
    if (leafKey.severity !== 'good') add('Certificate', `Certificate key: ${tls.publicKey?.type ?? 'unknown'}`, leafKey);
    const leafSig = signatureRating(tls.signatureAlgorithm);
    if (leafSig.severity !== 'good') add('Certificate', `Certificate signature: ${tls.signatureAlgorithm ?? 'unknown'}`, leafSig);

    // --- Certificate authorities above it
    const chain = tls.chain ?? [];
    const leafOutlivesDeadline = tls.validTo ? new Date(tls.validTo) > P256_CA_DISTRUST : false;
    for (const ca of chain) {
        const name = ca.subject ?? 'unnamed CA';
        const key = keyRating(ca.publicKey, 'ca', now);
        if (key.severity !== 'good') {
            const p256 = ca.publicKey?.algorithm === 'EC' && ca.publicKey.curve === 'P-256';
            if (p256 && key.severity === 'weak' && leafOutlivesDeadline) {
                add('Chain', `CA "${name}" uses a P-256 key`, {
                    severity: 'broken',
                    note: 'This certificate expires after 15 March 2027, when Chrome, Firefox and Edge stop trusting P-256 CAs, so visitors will see a security warning before it expires. Get a replacement from a P-384 or RSA chain.',
                });
            } else if (p256 && key.severity === 'weak') {
                add('Chain', `CA "${name}" uses a P-256 key`, { ...key, note: `${key.note}. Make sure the next renewal comes from a P-384 or RSA chain.` });
            } else {
                add('Chain', `CA "${name}": ${ca.publicKey?.type ?? 'unknown key'}`, key);
            }
        }
        // A root's signature on itself proves nothing, so its hash doesn't matter.
        const sig = ca.selfSigned ? GOOD() : signatureRating(ca.signatureAlgorithm);
        if (sig.severity !== 'good') add('Chain', `CA "${name}" signed with ${ca.signatureAlgorithm}`, sig);
    }
    const top = chain[chain.length - 1];
    if (top && !top.selfSigned && top.source !== 'trust store' && !top.trustedKey) {
        add('Chain', 'Root not checked', {
            severity: 'notice',
            note: `The server doesn't send its root and "${top.issuer ?? 'the issuer'}" isn't in the local trust store, so the root's key type is unknown`,
        });
    }

    for (const issue of tls.chainInfo?.issues ?? []) {
        add('Chain', issue.severity === 'weak' ? 'Chain problem' : 'Chain could be tidier', { severity: issue.severity, note: issue.text });
    }
    if (tls.sctCount === 0) {
        add('Certificate', 'No embedded Certificate Transparency', {
            severity: 'notice',
            note: 'Chrome and Safari require CT. The server may deliver the proof another way (TLS extension or OCSP), but most certificates embed it',
        });
    }

    // --- What the server accepts
    const scan = tls.scan;
    if (!scan || scan.error) {
        add('Scan', 'Protocols and key exchange not checked', { severity: 'notice', note: scan?.error ?? 'No scan data' });
        return sortFindings(findings);
    }

    const protocols = scan.protocols ?? [];
    const enabled = (name: string) => protocols.find((p) => p.name === name)?.supported;
    if (enabled('SSL 3.0')) add('Protocol', 'SSL 3.0 enabled', protocolRating('SSL 3.0'));
    const old = ['TLS 1.0', 'TLS 1.1'].filter((p) => enabled(p));
    if (old.length) add('Protocol', `${old.join(' and ')} enabled`, protocolRating(old[0]));
    if (enabled('TLS 1.3') === false) {
        add('Protocol', 'No TLS 1.3', { severity: 'weak', note: 'Without TLS 1.3 there is no post-quantum key exchange; connections depend entirely on classical ECDH' });
    }

    const groups = scan.groups ?? [];
    const preferred = preferredGroup(tls);
    const groupsComplete = !scan.incomplete?.includes('groups');
    const pq = groups.filter((g) => isPostQuantum(g) && !/Kyber/i.test(g));
    if (enabled('TLS 1.3')) {
        if (preferred && isPostQuantum(preferred)) {
            add('Key exchange', `Post-quantum key exchange: ${preferred}`, groupRating(preferred));
        } else if (pq.length) {
            add('Key exchange', `Supports ${pq.join(', ')} but prefers ${preferred ?? 'a classical group'}`, {
                severity: 'notice',
                note: 'Browsers that send a post-quantum key share will still get it; others fall back to classical ECDH',
            });
        } else if (groupsComplete) {
            add('Key exchange', 'No post-quantum key exchange', {
                severity: 'weak',
                note: `Connections rely only on classical ECDH (${groups.join(', ') || 'none found'}). Google urges enabling hybrid ML-KEM (X25519MLKEM768), which stays secure even if the curve is broken.`,
            });
        }
    }
    if (preferred === 'P-256') {
        add('Key exchange', 'Prefers P-256 for key exchange', { severity: 'weak', note: 'Browsers offered X25519MLKEM768 and X25519 are steered to P-256, the curve under suspicion' });
    }
    if (groups.includes('P-256') && preferred !== 'P-256' && pq.length) {
        add('Key exchange', 'Still accepts classical P-256', {
            severity: 'notice',
            note: 'Clients without ML-KEM can still negotiate P-256. Fine for compatibility; some operators are now disabling it.',
        });
    }
    const kyber = groups.find((g) => /Kyber/i.test(g));
    if (kyber) add('Key exchange', `Accepts ${kyber}`, groupRating(kyber));
    // The weakest Diffie-Hellman prime among the suites the server accepts.
    const dhSizes = [scan.tls12?.dhBits, ...(scan.suites ?? []).flatMap((p) => p.ciphers.map((c) => c.dhBits))].filter((b): b is number => !!b);
    const dh = dhSizes.length ? Math.min(...dhSizes) : null;
    if (dh) {
        const r = dhRating(dh);
        if (r.severity !== 'good') add('Key exchange', `${dh}-bit Diffie-Hellman`, r);
    }

    // --- Cipher suites
    const weak = (scan.weakCiphers ?? []).map((s) => ({ suite: s, ...cipherRating(s) }));
    const broken = weak.filter((w) => w.severity === 'broken');
    if (broken.length) {
        add('Cipher', `${broken.length} broken cipher suite${broken.length > 1 ? 's' : ''} accepted`, {
            severity: 'broken',
            note: [...new Set(broken.map((b) => b.note))].join('; '),
        });
    }
    const noFs = weak.filter((w) => w.severity === 'weak');
    if (noFs.length) {
        add('Cipher', `${noFs.length} cipher suite${noFs.length > 1 ? 's' : ''} without forward secrecy`, cipherRating(noFs[0].suite));
    }
    const browserCipher = scan.tls13?.cipher ?? scan.tls12?.cipher;
    if (browserCipher) {
        const r = cipherRating(browserCipher);
        if (r.severity === 'broken' || r.severity === 'weak') add('Cipher', `Browsers get ${browserCipher}`, r);
    }
    if (scan.cbcCipher) add('Cipher', 'CBC cipher suites accepted', cipherRating(scan.cbcCipher));

    // --- Protocol features
    if (scan.compression) add('Protocol', 'TLS compression enabled', { severity: 'broken', note: 'Compression lets an attacker recover secrets such as cookies (CRIME)' });
    if (scan.features && !scan.features.secureRenegotiation) {
        add('Protocol', 'No secure renegotiation', { severity: 'weak', note: 'Without RFC 5746, renegotiation can be used to inject data into connections' });
    }
    if (scan.fallbackScsv === false) {
        add('Protocol', 'No downgrade protection', { severity: 'weak', note: 'The server accepts connections flagged as a fallback (TLS_FALLBACK_SCSV), so an attacker can push clients down to TLS 1.0/1.1' });
    }

    if (scan.incomplete?.length) {
        add('Scan', 'Some probes timed out', { severity: 'notice', note: 'The server answered slowly, so the lists of groups or weak ciphers may be incomplete' });
    }

    return sortFindings(findings);
}

function sortFindings(findings: Finding[]): Finding[] {
    return findings.sort((a, b) => severityRank(a.severity) - severityRank(b.severity));
}

/** The worst rating across a certificate's key and signature. */
export function chainCertRating(cert: ChainCertificate, now = new Date()): Rating {
    return worstRating([keyRating(cert.publicKey, 'ca', now), cert.selfSigned ? GOOD() : signatureRating(cert.signatureAlgorithm)]);
}
