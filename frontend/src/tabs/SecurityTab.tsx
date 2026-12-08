import { useState, type ReactNode } from 'react';
import { Badge } from 'react-bootstrap';
import { TlsaList } from '../components/Dane';
import { Await, CodeBlock, Dl, Expandable, Group, Muted, SectionTitle, Tip } from '../components/ui';
import { algorithmName, digestName, dnskeyFlags, svcSummary } from '../lib/dnssec';
import { base64ToHex, colonHex, formatDate, formatDateTime, signatureLabel, timeUntil } from '../lib/format';
import {
    auditTls,
    chainCertRating,
    cipherRating,
    dhRating,
    groupRating,
    keyRating,
    P256_CA_DISTRUST,
    preferredGroup,
    protocolRating,
    signatureRating,
    worstRating,
    type Rating,
    type Severity,
} from '../lib/tlsAudit';
import type { CertificateDetails, ChainInfo, DnsSection, PublicKeyInfo, TlsScan, HttpSection, RecordOf, TlsSection } from '../types';
import type { Sections } from '../useSections';

type Row = [ReactNode, ReactNode];

export function SecurityTab({ sections, onRetry }: { sections: Sections; onRetry: (name: 'dns' | 'http' | 'tls') => void }) {
    return (
        <>
            <SectionTitle>DNS Security</SectionTitle>
            <Await state={sections.dns} label="Checking DNSSEC" onRetry={() => onRetry('dns')}>
                {(dns) => (
                    <Dnssec
                        dns={dns}
                        registryFlag={sections.registration.status === 'ready' ? sections.registration.data.record?.dnssec ?? null : null}
                    />
                )}
            </Await>

            <SectionTitle className="mt-5">HTTP Security Headers</SectionTitle>
            <Await state={sections.http} label="Fetching the website" onRetry={() => onRetry('http')}>
                {(http) => <HttpHeaders http={http} />}
            </Await>

            <SectionTitle className="mt-5">HTTPS DNS Record</SectionTitle>
            <Await state={sections.dns} label="Checking HTTPS records" onRetry={() => onRetry('dns')}>
                {(dns) => (
                    <HttpsRecords
                        records={[
                            ...dns.records.https,
                            ...(sections.subdomains.status === 'ready' ? sections.subdomains.data.records.https : []),
                        ]}
                    />
                )}
            </Await>

            <SectionTitle className="mt-5">SSL/TLS Encryption</SectionTitle>
            <Await state={sections.tls} label="Testing protocols, ciphers and key exchange" onRetry={() => onRetry('tls')}>
                {(tls) => <Encryption tls={tls} />}
            </Await>

            <SectionTitle className="mt-5">SSL/TLS Certificate</SectionTitle>
            <Await state={sections.tls} label="Connecting on port 443" onRetry={() => onRetry('tls')}>
                {(tls) => <Certificate tls={tls} />}
            </Await>
            <Await state={sections.dns} label="Checking DANE" onRetry={() => onRetry('dns')}>
                {(dns) => (
                    <Group title={<abbr title="DNS-based Authentication of Named Entities">DANE</abbr>}>
                        <Dl rows={[['Certificate pin', <TlsaList records={dns.records.tlsa} />]]} />
                    </Group>
                )}
            </Await>
        </>
    );
}

function Dnssec({ dns, registryFlag }: { dns: DnsSection; registryFlag: boolean | null }) {
    const { dnskey, ds } = dns.records;
    if (dnskey.length === 0 && ds.length === 0) {
        return (
            <Group>
                <Dl rows={[['', registryFlag ? 'The registry says this domain is signed, but no DNSSEC records were found.' : 'No DNSSEC records found']]} />
            </Group>
        );
    }

    const signed = dnskey.length > 0 && ds.length > 0;
    return (
        <>
            <Group>
                <Dl
                    rows={[
                        [
                            'Status',
                            signed ? (
                                <Badge bg="success">Signed and delegated</Badge>
                            ) : dnskey.length > 0 ? (
                                <Badge bg="warning" text="dark">
                                    Keys published but no DS record at the parent — validation won't happen
                                </Badge>
                            ) : (
                                <Badge bg="danger">DS record at the parent but no DNSKEY — validation will fail</Badge>
                            ),
                        ],
                    ]}
                />
            </Group>
            {dnskey.map((key, i) => {
                const flags = dnskeyFlags(key.flags);
                return (
                    <Group key={`k${i}`} title={flags.secureEntryPoint ? 'DNS Key (KSK)' : 'DNS Key (ZSK)'}>
                        <Dl
                            rows={[
                                ['Holds DNS Zone Key', flags.zoneKey ? 'True' : 'False'],
                                ['Secure Entry Point', flags.secureEntryPoint ? 'True' : 'False'],
                                ['Algorithm', algorithmName(key.algorithm)],
                                ['Protocol', key.protocol],
                                ['Public Key', <code className="text-break">{colonHex(base64ToHex(key.key))}</code>],
                            ]}
                        />
                    </Group>
                );
            })}
            {ds.map((record, i) => (
                <Group key={`d${i}`} title={`Delegation Signer via ${dns.dsServer ?? 'parent zone'}`}>
                    <Dl
                        rows={[
                            ['Key Tag', record.keytag],
                            ['Algorithm', algorithmName(record.algorithm)],
                            ['Digest Type', digestName(record.digesttype)],
                            ['Digest', <code className="text-break">{colonHex(record.digest)}</code>],
                        ]}
                    />
                </Group>
            ))}
            <ChildRecords dns={dns} />
        </>
    );
}

/**
 * CDS/CDNSKEY (RFC 7344/8078): the zone publishing the DS it wants the parent
 * to hold, so registries that support it can roll keys automatically.
 */
function ChildRecords({ dns }: { dns: DnsSection }) {
    const { cds, cdnskey, ds } = dns.records;
    if (cds.length === 0 && cdnskey.length === 0) {
        return (
            <Group title="Automated Key Updates">
                <Dl rows={[['CDS / CDNSKEY', <Muted>Not published (key changes must be done at the registrar by hand)</Muted>]]} />
            </Group>
        );
    }
    // "0 0 0 00" is the RFC 8078 signal to remove DNSSEC.
    const deleting = cds.some((r) => r.algorithm === 0) || cdnskey.some((r) => r.algorithm === 0);
    const key = (r: { keytag: number; digest: string }) => `${r.keytag}/${r.digest}`;
    const inSync = cds.length > 0 && cds.every((c) => ds.some((d) => key(d) === key(c)));

    return (
        <Group title="Automated Key Updates">
            <Dl
                rows={[
                    [
                        'Status',
                        deleting ? (
                            <Badge bg="warning" text="dark">
                                Asking the parent to remove DNSSEC
                            </Badge>
                        ) : inSync ? (
                            <Badge bg="success">Published and matches the registry's DS</Badge>
                        ) : (
                            <Badge bg="info">Published; the registry hasn't picked up the change yet</Badge>
                        ),
                    ],
                    ...(cds.length ? [['CDS key tags', cds.map((r) => `${r.keytag} (${digestName(r.digesttype)})`).join(', ')] as Row] : []),
                    ...(cdnskey.length ? [['CDNSKEY', cdnskey.map((r) => algorithmName(r.algorithm)).join(', ')] as Row] : []),
                ]}
            />
        </Group>
    );
}

function HttpsRecords({ records }: { records: RecordOf<'HTTPS'>[] }) {
    if (records.length === 0) {
        return (
            <Group>
                <Dl rows={[['', 'No HTTPS record (browsers discover HTTP/3 and encrypted ClientHello the slower way)']]} />
            </Group>
        );
    }
    return (
        <Group>
            <Dl
                rows={records.map((r): Row => [
                    r.host,
                    <>
                        {(svcSummary(r.params).length ? svcSummary(r.params) : ['No connection hints']).map((line) => (
                            <div key={line}>{line}</div>
                        ))}
                        {r.priority === 0 && <Muted>Alias to {r.target}</Muted>}
                    </>,
                ])}
            />
        </Group>
    );
}

const HEADER_LABELS: Record<string, ReactNode> = {
    'Content-Security-Policy': <abbr title="Content Security Policy">CSP</abbr>,
    'Content-Security-Policy-Report-Only': (
        <>
            <abbr title="Content Security Policy">CSP</abbr> Report Only
        </>
    ),
    'Strict-Transport-Security': <abbr title="HTTP Strict Transport Security">HSTS</abbr>,
    'Public-Key-Pins': <abbr title="HTTP Public Key Pinning (obsolete)">HPKP</abbr>,
    'X-Frame-Options': 'Frame Options',
    'X-Content-Type-Options': 'Content Type Options',
    'X-XSS-Protection': 'XSS Protection',
    'Referrer-Policy': 'Referrer Policy',
    'Permissions-Policy': 'Permissions Policy',
    'Cross-Origin-Opener-Policy': (
        <>
            <abbr title="Cross-Origin Opener Policy">COOP</abbr>
        </>
    ),
    'Cross-Origin-Resource-Policy': (
        <>
            <abbr title="Cross-Origin Resource Policy">CORP</abbr>
        </>
    ),
};

function HttpHeaders({ http }: { http: HttpSection }) {
    if (!http.reachable) {
        return (
            <Group>
                <Dl rows={[['', `Website unreachable: ${http.error ?? 'no response'}`]]} />
            </Group>
        );
    }
    const security = http.security ?? [];
    return (
        <>
            <Group>
                <Dl
                    rows={[
                        ['Final URL', `${http.url} (HTTP ${http.status})`],
                        ...(http.redirects?.length
                            ? [['Redirects', http.redirects.map((r, i) => <div key={i}>{`${r.status} ← ${r.url}`}</div>)] as Row]
                            : []),
                        ...security.map((h): Row => [HEADER_LABELS[h.name] ?? h.name, <span className="text-break">{h.value}</span>]),
                        ...(security.length === 0 ? [['', 'No security related headers found'] as Row] : []),
                    ]}
                />
            </Group>
            {http.headers && http.headers.length > 0 && (
                <details className="mt-2">
                    <summary className="text-body-secondary">All response headers</summary>
                    <CodeBlock>{http.headers.map((h) => `${h.name}: ${h.value}`).join('\n')}</CodeBlock>
                </details>
            )}
        </>
    );
}

const SEVERITY: Record<Severity, { bg: string; text?: 'dark'; label: string }> = {
    broken: { bg: 'danger', label: 'Broken' },
    weak: { bg: 'warning', text: 'dark', label: 'Weak' },
    notice: { bg: 'info', text: 'dark', label: 'Note' },
    good: { bg: 'success', label: 'OK' },
};

function SeverityBadge({ severity, label }: { severity: Severity; label?: string }) {
    const s = SEVERITY[severity];
    return (
        <Badge bg={s.bg} text={s.text} className="me-2">
            {label ?? s.label}
        </Badge>
    );
}

/** A value with its rating: a badge and the reason when it isn't simply fine. */
function Rated({ children, rating }: { children: ReactNode; rating: Rating }) {
    return (
        <>
            {rating.severity !== 'good' && <SeverityBadge severity={rating.severity} />}
            {children}
            {rating.note && rating.severity !== 'good' && (
                <div>
                    <Muted>{rating.note}</Muted>
                </div>
            )}
        </>
    );
}

function Encryption({ tls }: { tls: TlsSection }) {
    if (!tls.present) {
        return (
            <Group>
                <Dl rows={[['', `Not checked: no SSL/TLS certificate found${tls.error ? ` (${tls.error})` : ''}`]]} />
            </Group>
        );
    }
    const findings = auditTls(tls);
    const problems = findings.filter((f) => f.severity === 'broken' || f.severity === 'weak');
    const scan = tls.scan;
    const negotiated = scan?.tls13 ?? scan?.tls12 ?? null;
    const preferred = preferredGroup(tls);
    const chain = tls.chain ?? [];

    return (
        <>
            <Group title="Findings">
                <Dl
                    rows={[
                        [
                            'Summary',
                            problems.length === 0 ? (
                                <Badge bg="success">No weak or broken algorithms found</Badge>
                            ) : (
                                (['broken', 'weak'] as const).map((s) => {
                                    const n = findings.filter((f) => f.severity === s).length;
                                    return n ? <SeverityBadge key={s} severity={s} label={`${n} ${SEVERITY[s].label.toLowerCase()}`} /> : null;
                                })
                            ),
                        ],
                        ...findings.map((f): Row => [
                            f.area,
                            <>
                                <SeverityBadge severity={f.severity} />
                                <strong>{f.title}</strong>
                                {f.note && (
                                    <div>
                                        <Muted>{f.note}</Muted>
                                    </div>
                                )}
                            </>,
                        ]),
                    ]}
                />
            </Group>

            {negotiated && (
                <Group title="What Browsers Get">
                    <Dl
                        rows={[
                            ['Protocol', <Rated rating={protocolRating(negotiated.protocol)}>{negotiated.protocol}</Rated>],
                            ['Cipher Suite', <Rated rating={cipherRating(negotiated.cipher)}>{negotiated.cipher}</Rated>],
                            [
                                'Key Exchange',
                                negotiated.dhBits ? (
                                    <Rated rating={dhRating(negotiated.dhBits)}>{`${negotiated.dhBits}-bit Diffie-Hellman`}</Rated>
                                ) : preferred ? (
                                    <Rated rating={groupRating(preferred)}>{preferred}</Rated>
                                ) : (
                                    <Muted>RSA (no forward secrecy)</Muted>
                                ),
                            ],
                        ]}
                    />
                </Group>
            )}

            {scan?.protocols && (
                <Group title="Protocols">
                    <Dl
                        rows={scan.protocols.map((p): Row => {
                            const rating = protocolRating(p.name);
                            return [
                                p.name,
                                p.supported === null ? (
                                    <Muted>Couldn't tell (no answer)</Muted>
                                ) : p.supported ? (
                                    <Rated rating={rating}>Enabled</Rated>
                                ) : (
                                    <Muted>Disabled</Muted>
                                ),
                            ];
                        })}
                    />
                </Group>
            )}

            {scan && !scan.error && (
                <Group title="Key Exchange Groups">
                    <Dl
                        rows={[
                            [
                                <>
                                    TLS 1.3
                                    <PreferenceNote preference={scan.groupsServerPreference} />
                                </>,
                                scan.groups?.length ? (
                                    scan.groups.map((g) => (
                                        <div key={g}>
                                            <Rated rating={groupRating(g)}>
                                                {g}
                                                {g === scan.tls13?.group && <Muted> (preferred)</Muted>}
                                            </Rated>
                                        </div>
                                    ))
                                ) : (
                                    <Muted>{scan.protocols?.find((p) => p.name === 'TLS 1.3')?.supported ? 'None found' : 'TLS 1.3 not supported'}</Muted>
                                ),
                            ],
                            ...(scan.tls12
                                ? [
                                      [
                                          'TLS 1.2',
                                          scan.tls12.dhBits ? (
                                              <Rated rating={dhRating(scan.tls12.dhBits)}>{`${scan.tls12.dhBits}-bit Diffie-Hellman`}</Rated>
                                          ) : scan.tls12.group ? (
                                              <Rated rating={groupRating(scan.tls12.group)}>{scan.tls12.group}</Rated>
                                          ) : (
                                              <Muted>RSA key exchange (no forward secrecy)</Muted>
                                          ),
                                      ] as Row,
                                  ]
                                : []),
                        ]}
                    />
                </Group>
            )}

            {scan && !scan.error && <CipherSuites scan={scan} />}

            {scan && !scan.error && <ProtocolDetails scan={scan} />}

            <Group title="Certificate Algorithms">
                <Dl
                    rows={[
                        [
                            tls.subject?.CN ?? 'Certificate',
                            <CertAlgorithms
                                keyType={tls.publicKey?.type}
                                signature={tls.signatureAlgorithm}
                                rating={worstRating([keyRating(tls.publicKey, 'server'), signatureRating(tls.signatureAlgorithm)])}
                            />,
                        ],
                        ...chain.map((ca): Row => [
                            <>
                                {ca.subject ?? 'CA'}
                                <div>
                                    <Muted>{ca.selfSigned || ca.source === 'trust store' ? 'Root' : 'Intermediate'}{ca.source === 'trust store' ? ' (from trust store)' : ''}</Muted>
                                </div>
                            </>,
                            <CertAlgorithms keyType={ca.publicKey?.type} signature={ca.selfSigned ? null : ca.signatureAlgorithm} rating={chainCertRating(ca)} />,
                        ]),
                    ]}
                />
                <p className="small text-body-secondary">
                    Chrome, Firefox and Edge stop trusting certificate authorities with P-256 keys on{' '}
                    {P256_CA_DISTRUST.toLocaleDateString(undefined, { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' })}.
                </p>
            </Group>
        </>
    );
}

/** Whose order decides: SSL Labs' "server has no preference". */
function PreferenceNote({ preference }: { preference: boolean | null | undefined }) {
    if (preference === undefined) return null;
    return (
        <div className="small fw-normal">
            <Muted>{preference === true ? "server's order" : preference === false ? "client's order" : 'order: mixed'}</Muted>
        </div>
    );
}

/** How a suite agrees on its key: "ECDH X25519", "DH 2048", "RSA". */
function keyExchangeLabel(c: { name: string; group: string | null; dhBits: number | null }): string {
    if (c.dhBits) return `DH ${c.dhBits}`;
    if (c.group) return `ECDH ${c.group}`;
    return /^TLS_RSA_/.test(c.name) ? 'RSA' : '';
}

function CipherSuites({ scan }: { scan: TlsScan }) {
    const listed = new Set((scan.suites ?? []).flatMap((p) => p.ciphers.map((c) => c.name)));
    // Weak suites only an older protocol (TLS 1.0/1.1) still accepts.
    const olderOnly = (scan.weakCiphers ?? []).filter((c) => !listed.has(c));
    const all = [...listed, ...olderOnly];
    const notes = [...new Set(all.map((c) => cipherRating(c)).filter((r) => r.severity !== 'good').map((r) => r.note))];

    const rows: Row[] = (scan.suites ?? [])
        .filter((p) => p.ciphers.length > 0)
        .map((p): Row => [
            <>
                {p.protocol}
                <PreferenceNote preference={p.serverPreference} />
            </>,
            p.ciphers.map((c) => {
                const rating = cipherRating(c.name);
                return (
                    <div key={c.name}>
                        {rating.severity !== 'good' && <SeverityBadge severity={rating.severity} />}
                        <code>{c.name}</code> <Muted>{keyExchangeLabel(c)}</Muted>
                    </div>
                );
            }),
        ]);
    if (olderOnly.length) {
        rows.push([
            'TLS 1.0/1.1 only',
            olderOnly.map((c) => (
                <div key={c}>
                    <SeverityBadge severity={cipherRating(c).severity} />
                    <code>{c}</code>
                </div>
            )),
        ]);
    }
    if (rows.length === 0) rows.push(['', <Muted>No cipher suites found</Muted>]);
    if (notes.length) rows.push(['', notes.map((n) => <div key={n}><Muted>{n}</Muted></div>)]);
    if (scan.incomplete?.some((l) => l.startsWith('suites') || l === 'weak')) {
        rows.push(['', <Muted>The server answered slowly, so this list may be incomplete.</Muted>]);
    }

    return (
        <Group title="Cipher Suites">
            <Dl rows={rows} />
        </Group>
    );
}

function ProtocolDetails({ scan }: { scan: TlsScan }) {
    const f = scan.features;
    const yesNo = (value: boolean, good: boolean, note?: string) =>
        value === good ? (
            <span>{value ? 'Yes' : 'No'}</span>
        ) : (
            <Rated rating={{ severity: 'weak', note: note ?? '' }}>{value ? 'Yes' : 'No'}</Rated>
        );
    const rows: Row[] = [
        [
            'TLS Compression',
            scan.compression === true ? (
                <Rated rating={{ severity: 'broken', note: 'Vulnerable to CRIME' }}>Enabled</Rated>
            ) : scan.compression === false ? (
                'No'
            ) : (
                <Muted>Unknown</Muted>
            ),
        ],
    ];
    if (scan.fallbackScsv !== null && scan.fallbackScsv !== undefined) {
        rows.push(['Downgrade Prevention', scan.fallbackScsv ? 'Yes, TLS_FALLBACK_SCSV supported' : yesNo(false, true, 'Clients can be pushed down to TLS 1.0/1.1')]);
    }
    if (f) {
        rows.push(
            ['Secure Renegotiation', yesNo(f.secureRenegotiation, true, 'RFC 5746 not supported')],
            ['Extended Master Secret', yesNo(f.extendedMasterSecret, true, 'RFC 7627 not supported; TLS 1.2 sessions are open to triple-handshake attacks')],
            ['ALPN', f.alpn ? `Yes, ${f.alpn} preferred` : 'No'],
            ['OCSP Stapling', f.ocspStapling ? 'Yes' : 'No'],
            ['Session Tickets', f.sessionTickets ? 'Yes' : 'No'],
        );
        rows.push(['', <Muted>Read from the TLS 1.2 handshake; TLS 1.3 encrypts these answers.</Muted>]);
    } else {
        rows.push(['', <Muted>Renegotiation, ALPN, OCSP stapling and session tickets can't be read: the server only speaks TLS 1.3, which encrypts them.</Muted>]);
    }
    return (
        <Group title="Protocol Details">
            <Dl rows={rows} />
        </Group>
    );
}

function CertAlgorithms({ keyType, signature, rating }: { keyType?: string; signature?: string | null; rating: Rating }) {
    return (
        <Rated rating={rating}>
            {keyType ?? 'Unknown key'}
            {signature && <Muted>, signed with {signatureLabel(signature)}</Muted>}
        </Rated>
    );
}

/** Firefox's wording for extended key usages, keyed by OpenSSL's. */
const EXTENDED_KEY_USAGES: Record<string, string> = {
    'TLS Web Server Authentication': 'Server Authentication',
    'TLS Web Client Authentication': 'Client Authentication',
    'E-mail Protection': 'Email Protection',
};

interface ChainNode {
    name: string;
    role: 'Website' | 'Intermediate' | 'Root';
    fromTrustStore: boolean;
    /** Cross-signed copy of a root whose key browsers trust */
    trustedKey?: boolean;
    keyType: string | undefined;
    validTo: string | null | undefined;
    rating: Rating;
    details: CertificateDetails | undefined;
}

function Certificate({ tls }: { tls: TlsSection }) {
    const [selected, setSelected] = useState(0);
    if (!tls.present) {
        return (
            <Group>
                <Dl rows={[['', `No SSL/TLS certificate found${tls.error ? ` (${tls.error})` : ''}`]]} />
            </Group>
        );
    }
    const problems = [
        tls.expired && 'Expired',
        tls.selfSigned && 'Self-signed',
        tls.hostnameMatches === false && "Doesn't cover this hostname",
    ].filter(Boolean) as string[];

    // Firefox's tab order: the site's certificate, then each issuer up to the root.
    const nodes: ChainNode[] = [
        {
            name: tls.subject?.CN ?? 'Website certificate',
            role: 'Website',
            fromTrustStore: false,
            keyType: keyLabel(tls.publicKey),
            validTo: tls.validTo,
            rating: worstRating([keyRating(tls.publicKey, 'server'), signatureRating(tls.signatureAlgorithm)]),
            details: tls,
        },
        ...(tls.chain ?? []).map(
            (ca): ChainNode => ({
                name: ca.subject ?? 'Unnamed CA',
                role: ca.selfSigned || ca.source === 'trust store' ? 'Root' : 'Intermediate',
                fromTrustStore: ca.source === 'trust store',
                trustedKey: ca.trustedKey,
                keyType: keyLabel(ca.publicKey),
                validTo: ca.validTo,
                rating: chainCertRating(ca),
                details: ca.certificate,
            }),
        ),
    ];
    const index = Math.min(selected, nodes.length - 1);
    const current = nodes[index];

    return (
        <>
            <Group title="Summary">
                <Dl
                    rows={[
                        [
                            'Status',
                            problems.length ? (
                                problems.map((p) => (
                                    <Badge key={p} bg="danger" className="me-1">
                                        {p}
                                    </Badge>
                                ))
                            ) : (
                                <Badge bg="success">Valid for this hostname</Badge>
                            ),
                        ],
                        ...(tls.protocol ? [['Connection', `${tls.protocol}, ${tls.cipher}`] as Row] : []),
                    ]}
                />
            </Group>
            {nodes.length > 1 && (
                <Group title="Certificate Chain">
                    <ChainDiagram nodes={nodes} selected={index} onSelect={setSelected} info={tls.chainInfo} />
                </Group>
            )}
            {current.details ? (
                <CertificateView key={index} cert={current.details} fromTrustStore={current.fromTrustStore} />
            ) : (
                <Group>
                    <Dl rows={[['', <Muted>Details for this certificate aren't available</Muted>]]} />
                </Group>
            )}
        </>
    );
}

/** "RSA 2048-bit", "Elliptic Curve (P-256)": the curve already says the size. */
function keyLabel(key: PublicKeyInfo | undefined): string | undefined {
    if (!key) return undefined;
    return key.algorithm === 'RSA' && key.bits ? `RSA ${key.bits}-bit` : key.type;
}

/** Root at the top, each certificate indented under the one that issued it. Click to view. */
function ChainDiagram({ nodes, selected, onSelect, info }: { nodes: ChainNode[]; selected: number; onSelect: (i: number) => void; info?: ChainInfo }) {
    const icon = { Root: 'bi-shield-lock', Intermediate: 'bi-patch-check', Website: 'bi-globe2' };
    return (
        <div className="col-sm-9">
            <ol className="cert-chain">
                {[...nodes].reverse().map((node, depth) => {
                    const i = nodes.length - 1 - depth;
                    return (
                        <li key={i} style={{ paddingLeft: `${depth * 1.75}rem` }}>
                            {depth > 0 && <i className="bi bi-arrow-return-right cert-chain-arrow" aria-hidden="true" />}
                            <button type="button" className={`cert-chain-node ${i === selected ? 'active' : ''}`} aria-pressed={i === selected} onClick={() => onSelect(i)}>
                                <span className="d-flex align-items-center gap-2 flex-wrap">
                                    <i className={`bi ${icon[node.role]}`} aria-hidden="true" />
                                    <strong>{node.name}</strong>
                                    <Muted>
                                        {node.role === 'Website' ? 'Website certificate' : node.role}
                                        {node.fromTrustStore ? ' (from trust store)' : ''}
                                        {node.trustedKey ? ' (cross-signed; browsers trust this key as a root)' : ''}
                                    </Muted>
                                    {node.rating.severity !== 'good' && <SeverityBadge severity={node.rating.severity} />}
                                </span>
                                <span className="d-block small text-body-secondary">
                                    {node.keyType ?? 'Unknown key'}
                                    {node.validTo && ` · expires ${formatDate(node.validTo)}`}
                                </span>
                            </button>
                        </li>
                    );
                })}
            </ol>
            {info && (
                <div className="mb-2">
                    <div>
                        {info.provided} certificate{info.provided === 1 ? '' : 's'} sent by the server ({info.bytes.toLocaleString()} bytes)
                        {info.issues.length === 0 && <Badge bg="success" className="ms-2">No chain issues</Badge>}
                    </div>
                    {info.issues.map((issue) => (
                        <div key={issue.text}>
                            <SeverityBadge severity={issue.severity} />
                            {issue.text}
                        </div>
                    ))}
                </div>
            )}
            <p className="small text-body-secondary mb-0">Select a certificate to see its details below.</p>
        </div>
    );
}

function urlList(urls: string[] | undefined): ReactNode {
    if (!urls?.length) return <Muted>None</Muted>;
    return urls.map((u) => (
        <div key={u} className="text-break">
            <code>{u}</code>
        </div>
    ));
}

/** One certificate, laid out like Firefox's certificate viewer. */
function CertificateView({ cert, fromTrustStore }: { cert: CertificateDetails; fromTrustStore: boolean }) {
    const subject = cert.subject ?? {};
    const issuer = cert.issuer ?? {};
    const remaining = timeUntil(cert.validTo);
    const isCa = /CA:TRUE/i.test(cert.basicConstraints ?? '');
    const pathLength = /pathlen:(\d+)/i.exec(cert.basicConstraints ?? '')?.[1];
    const extendedUsages = (cert.extendedKeyUsage ?? '').split(',').map((u) => u.trim()).filter(Boolean);

    // Firefox's "!" marker: shown next to extensions the certificate marks critical.
    const critical = (extension: string) =>
        cert.criticalExtensions?.includes(extension) ? (
            <Tip label="This extension has been marked as critical, meaning that clients must reject the certificate if they do not understand it.">
                <i className="bi bi-exclamation-circle-fill critical-flag ms-2" aria-label="Critical extension" />
            </Tip>
        ) : null;

    const named = (dn: Record<string, string>, keys: [string, string][]): Row[] =>
        keys.filter(([key]) => dn[key]).map(([key, label]) => [label, dn[key]]);

    return (
        <>
            {fromTrustStore && (
                <Group>
                    <Dl rows={[['', <Muted>The server doesn't send this root; this is the copy from the local trust store that its chain leads to.</Muted>]]} />
                </Group>
            )}
            <Group title="Subject Name">
                <Dl
                    rows={named(subject, [
                        ['C', 'Country'],
                        ['ST', 'State/Province'],
                        ['L', 'Locality'],
                        ['O', 'Organization'],
                        ['OU', 'Organizational Unit'],
                        ['CN', 'Common Name'],
                    ])}
                />
            </Group>
            <Group title="Issuer Name">
                <Dl
                    rows={named(issuer, [
                        ['C', 'Country'],
                        ['O', 'Organization'],
                        ['OU', 'Organizational Unit'],
                        ['CN', 'Common Name'],
                    ])}
                />
            </Group>
            <Group title="Validity">
                <Dl
                    rows={[
                        ['Valid From', formatDateTime(cert.validFrom)],
                        ['Valid Until', formatDateTime(cert.validTo)],
                        [remaining?.past ? 'Expired' : 'Expires in', remaining ? `${remaining.label}${remaining.past ? ' ago' : ''}` : 'Unknown'],
                    ]}
                />
            </Group>
            {cert.altNames && cert.altNames.length > 0 && (
                <Group title={<>Subject Alt Names{critical('subjectAltName')}</>}>
                    <Dl rows={cert.altNames.map((name): Row => ['DNS Name', name])} />
                </Group>
            )}
            <Group title="Public Key Info">
                <Dl
                    rows={[
                        ['Algorithm', cert.publicKey?.type],
                        ['Key Size', cert.publicKey?.bits ? `${cert.publicKey.bits} Bits` : <Muted>Unknown</Muted>],
                        ...(cert.publicKey?.exponent ? [['Exponent', cert.publicKey.exponent] as Row] : []),
                        ...(cert.publicKey?.modulus ? [['Modulus', <Expandable>{colonHex(cert.publicKey.modulus)}</Expandable>] as Row] : []),
                        ...(cert.publicKey?.publicValue ? [['Public Value', <Expandable>{colonHex(cert.publicKey.publicValue)}</Expandable>] as Row] : []),
                    ]}
                />
            </Group>
            <Group title="Miscellaneous">
                <Dl
                    rows={[
                        ['Serial Number', <code>{colonHex(cert.serial ?? '')}</code>],
                        [
                            'Signature Algorithm',
                            cert.signatureAlgorithmName || cert.signatureAlgorithm ? (
                                <>
                                    {signatureLabel(cert.signatureAlgorithmName ?? cert.signatureAlgorithm ?? '')}{' '}
                                    <Muted>({cert.signatureAlgorithmName ?? cert.signatureAlgorithm})</Muted>
                                </>
                            ) : (
                                <Muted>Unknown</Muted>
                            ),
                        ],
                        ['Version', cert.version],
                    ]}
                />
            </Group>
            <Group title="Fingerprints">
                <Dl
                    rows={[
                        ['SHA-256', <code className="text-break">{colonHex(cert.fingerprints?.sha256 ?? '')}</code>],
                        ['SHA-1', <code className="text-break">{colonHex(cert.fingerprints?.sha1 ?? '')}</code>],
                        ['MD5', <code className="text-break">{colonHex(cert.fingerprints?.md5 ?? '')}</code>],
                        ...(cert.spkiSha256
                            ? [
                                  [
                                      <Tip label="base64 SHA-256 of the public key. Stays the same when a certificate is renewed with the same key; used for key pinning (e.g. curl --pinnedpubkey) and matches the 'Pin SHA256' in SSL Labs reports.">
                                          <span>Public Key Pin</span>
                                      </Tip>,
                                      <code className="text-break">{cert.spkiSha256}</code>,
                                  ] as Row,
                              ]
                            : []),
                    ]}
                />
            </Group>
            <Group title="Validation & Revocation">
                <Dl
                    rows={[
                        ...(cert.validation ? [['Validation', cert.validation] as Row] : []),
                        ...(cert.sctCount !== undefined && !isCa
                            ? [
                                  [
                                      'Certificate Transparency',
                                      cert.sctCount > 0 ? `Yes, ${cert.sctCount} log receipt${cert.sctCount > 1 ? 's' : ''} embedded` : <Muted>No embedded receipts</Muted>,
                                  ] as Row,
                              ]
                            : []),
                        ...(cert.mustStaple !== undefined && !isCa ? [['OCSP Must-Staple', cert.mustStaple ? 'Yes' : 'No'] as Row] : []),
                        ['CRL', urlList(cert.crlUrls)],
                        ['OCSP', urlList(cert.ocspUrls)],
                        ['Issuer Certificate', urlList(cert.issuerUrls)],
                    ]}
                />
            </Group>
            <Group title={<>Key Usages{critical('keyUsage')}</>}>
                <Dl rows={[['Purposes', cert.keyUsage ?? <Muted>—</Muted>]]} />
            </Group>
            {extendedUsages.length > 0 && (
                <Group title={<>Extended Key Usages{critical('extendedKeyUsage')}</>}>
                    <Dl rows={[['Purposes', extendedUsages.map((u) => EXTENDED_KEY_USAGES[u] ?? u).join(', ')]]} />
                </Group>
            )}
            {cert.basicConstraints && (
                <Group title={<>Basic Constraints{critical('basicConstraints')}</>}>
                    <Dl
                        rows={[
                            ['Certificate Authority', isCa ? 'Yes' : 'No'],
                            ...(pathLength !== undefined ? [['Max Path Length', pathLength] as Row] : []),
                        ]}
                    />
                </Group>
            )}
            <Group title="Key IDs">
                <Dl
                    rows={[
                        ['Subject Key ID', <code>{cert.subjectKeyId ?? '—'}</code>],
                        ['Authority Key ID', <code>{cert.authorityKeyId ?? '—'}</code>],
                    ]}
                />
            </Group>
            <Group title="Certificate">
                <Dl rows={[['Raw Certificate', <CodeBlock copy>{cert.pem ?? ''}</CodeBlock>]]} />
            </Group>
        </>
    );
}
