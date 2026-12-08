// Shapes returned by api.php. Keep in sync with app/Sections/*.php.

export interface BootConfig {
    query: string;
    domain: string | null;
    token: string | null;
    error: string | null;
    /** URL path of the app, e.g. "/projects/dns/" */
    base: string;
    api: string;
    mapsKey: string;
}

// ---------------------------------------------------------------- DNS

interface RecordBase {
    host: string;
    ttl: number;
    class: string;
}

export type DnsRecord = RecordBase &
    (
        | { type: 'A'; ip: string }
        | { type: 'AAAA'; ipv6: string }
        | { type: 'CNAME'; target: string }
        | { type: 'NS'; target: string }
        | { type: 'PTR'; target: string }
        | { type: 'MX'; pri: number; target: string }
        | {
              type: 'SOA';
              mname: string;
              rname: string;
              serial: number;
              refresh: number;
              retry: number;
              expire: number;
              'minimum-ttl': number;
          }
        | { type: 'TXT'; txt: string; entries: string[] }
        | { type: 'SRV'; pri: number; weight: number; port: number; target: string }
        | { type: 'NAPTR'; order: number; pref: number; flags: string; services: string; regex: string; replacement: string }
        | { type: 'CAA'; flags: number; tag: string; value: string }
        | { type: 'DNSKEY' | 'CDNSKEY'; flags: number; protocol: number; algorithm: number; key: string }
        | { type: 'DS' | 'CDS'; keytag: number; algorithm: number; digesttype: number; digest: string }
        | { type: 'HTTPS' | 'SVCB'; priority: number; target: string; params: Record<string, string> }
        | { type: 'TLSA'; usage: number; selector: number; matchingType: number; data: string }
    );

/** The record shape for one type, e.g. RecordOf<'MX'>. Works for members shared by two types (DS/CDS). */
export type RecordOf<T extends DnsRecord['type']> = DnsRecord extends infer R ? (R extends { type: infer U } ? (T extends U ? R & { type: T } : never) : never) : never;

export interface NameServer {
    host: string;
    ips: string[];
}

export interface DnsSection {
    zone: string | null;
    delegated: boolean;
    /** Delegated by the parent zone, but its name servers don't serve the zone (no SOA). */
    lame: boolean;
    nameservers: NameServer[];
    records: {
        soa: RecordOf<'SOA'>[];
        ns: RecordOf<'NS'>[];
        a: RecordOf<'A'>[];
        aaaa: RecordOf<'AAAA'>[];
        cname: RecordOf<'CNAME'>[];
        mx: RecordOf<'MX'>[];
        txt: RecordOf<'TXT'>[];
        caa: RecordOf<'CAA'>[];
        naptr: RecordOf<'NAPTR'>[];
        https: RecordOf<'HTTPS'>[];
        /** DANE for the website: _443._tcp.<domain> */
        tlsa: RecordOf<'TLSA'>[];
        dnskey: RecordOf<'DNSKEY'>[];
        cdnskey: RecordOf<'CDNSKEY'>[];
        ds: RecordOf<'DS'>[];
        cds: RecordOf<'CDS'>[];
        dmarc: RecordOf<'TXT'>[];
        ptr: RecordOf<'PTR'>[];
    };
    /** hostname => IPv4 addresses, for NS/MX/CNAME targets */
    targets: Record<string, string[]>;
    dsServer: string | null;
    dnsHosts: string[];
    stats: { queries: number; elapsedMs: number };
}

export interface SubdomainsSection {
    domains: string[];
    wildcard: boolean;
    checked: number;
    records: {
        a: RecordOf<'A'>[];
        aaaa: RecordOf<'AAAA'>[];
        cname: RecordOf<'CNAME'>[];
        mx: RecordOf<'MX'>[];
        txt: RecordOf<'TXT'>[];
        srv: RecordOf<'SRV'>[];
        https: RecordOf<'HTTPS'>[];
    };
    stats: { queries: number; elapsedMs: number };
}

// ------------------------------------------------------- Registration

export interface Registrar {
    name: string | null;
    label?: string | null;
    url: string | null;
    ianaId: string | null;
    abuseEmail: string | null;
    abusePhone: string | null;
}

export interface Contact {
    name: string | null;
    organization: string | null;
    email: string | null;
    phone: string | null;
    address: string | null;
    country: string | null;
}

export interface RegistrationSection {
    domain: string;
    source: 'rdap' | 'whois' | 'none';
    server: string | null;
    registered: boolean;
    record: {
        handle: string | null;
        registrar: Registrar | null;
        created: string | null;
        updated: string | null;
        expires: string | null;
        status: string[];
        nameservers: string[];
        dnssec: boolean | null;
        registrant: Contact | null;
    } | null;
    raw: { label: string; source: string | null; text: string }[];
}

// ------------------------------------------------------------ Network

export interface GeoLocation {
    city: string | null;
    region: string | null;
    country: string | null;
    countryCode: string | null;
    lat: number | null;
    lon: number | null;
    asn: number | null;
    org: string | null;
    /** true: the address is served from many sites, so the city is only one of them. null: unknown */
    anycast?: boolean | null;
}

export interface IpNetwork {
    registry: string | null;
    url: string | null;
    handle: string | null;
    name: string | null;
    type: string | null;
    country: string | null;
    startAddress: string | null;
    endAddress: string | null;
    cidrs: string[];
    parentHandle: string | null;
    registered: string | null;
    updated: string | null;
    organization: { name: string | null; handle: string | null; address: string | null; url: string | null } | null;
    abuseEmail: string | null;
    remarks: string[];
}

export interface NetworkSection {
    ip: string | null;
    ipv4: string[];
    ipv6: string[];
    hostname: string | null;
    network: IpNetwork | null;
    networkError?: string | null;
    location: GeoLocation | null;
    geoSource?: string;
    webHost: string | null;
}

export interface LocationsSection {
    ips: Record<string, { hostname: string | null; location: GeoLocation | null }>;
    markers: {
        lat: number;
        lng: number;
        servers: { role: string; host: string; ip: string; org: string | null; anycast?: boolean | null }[];
    }[];
    geoSource: string;
}

// -------------------------------------------------------------- Email

export type SpfQualifier = 'pass' | 'fail' | 'softfail' | 'neutral';

export interface SpfServer {
    host: string | null;
    ip: string;
    hostname?: string | null;
    location?: GeoLocation | null;
}

export interface SpfTerm {
    kind: 'mechanism' | 'modifier';
    qualifier: SpfQualifier | null;
    mechanism: string;
    value: string | null;
    cidr?: string | null;
    raw: string;
    servers?: SpfServer[];
}

export interface DkimKey {
    selector: string;
    host: string;
    tags: Record<string, string>;
    keyType: string;
    keyBits: number | null;
    publicKey: string | null;
    revoked: boolean;
    testing: boolean;
    weak: boolean;
    raw: string;
    provider: string | null;
    cname: string | null;
}

export interface EmailSection {
    spf: {
        raw: string;
        records: string[];
        terms: SpfTerm[];
        includes: Record<string, { raw: string; terms: SpfTerm[] } | null>;
        lookups: number;
        lookupLimit: number;
        all: SpfQualifier | null;
        warnings: string[];
    } | null;
    dkim: DkimKey[];
    dmarc: { raw: string; host: string; tags: Record<string, string> } | null;
    emailHost: { providers: string[]; gateway: boolean; via: string | null } | null;
    /** TLSA records at _25._tcp.<mx host>, per mail server */
    dane: { host: string; records: RecordOf<'TLSA'>[] }[];
    dkimSelectors: Record<string, string>;
}

// ---------------------------------------------------------- HTTP/TLS

export interface HttpSection {
    reachable: boolean;
    error?: string;
    url: string | null;
    status?: number;
    ip?: string | null;
    redirects?: { url: string; status: number }[];
    elapsedMs?: number;
    server?: string | null;
    poweredBy?: string | null;
    cdn?: string | null;
    security?: { name: string; value: string }[];
    headers?: { name: string; value: string }[];
}

export interface PublicKeyInfo {
    /** Display label, e.g. "Elliptic Curve (P-256)" */
    type: string;
    algorithm: 'RSA' | 'EC' | 'DSA' | 'DH' | 'Ed25519' | 'Ed448' | 'Unknown';
    /** "P-256", "P-384", … for EC keys */
    curve: string | null;
    bits: number | null;
}

export interface ChainCertificate {
    subject: string | null;
    issuer: string | null;
    validTo: string | null;
    publicKey?: PublicKeyInfo;
    signatureAlgorithm?: string | null;
    selfSigned?: boolean;
    /** "server": sent in the handshake; "trust store": the root, found locally */
    source?: 'server' | 'trust store';
    /** A cross-signed copy of a root whose key browsers trust directly */
    trustedKey?: boolean;
    /** Full details, for viewing the chain certificate like the site's own */
    certificate?: CertificateDetails;
}

export interface TlsNegotiated {
    protocol: string;
    /** IANA name, e.g. TLS_AES_128_GCM_SHA256 */
    cipher: string;
    /** Key-exchange group, e.g. X25519MLKEM768, P-256 */
    group: string | null;
    /** Finite-field DHE prime size (TLS 1.2 DHE suites) */
    dhBits: number | null;
}

/** What the server accepted when probed with crafted ClientHellos. */
export interface TlsScan {
    error?: string;
    /** null: couldn't tell (timed out) */
    protocols?: { name: 'TLS 1.3' | 'TLS 1.2' | 'TLS 1.1' | 'TLS 1.0' | 'SSL 3.0'; supported: boolean | null }[];
    /** Offered Chrome's TLS 1.3 groups */
    tls13?: TlsNegotiated | null;
    /** Offered TLS 1.2 suites, best first */
    tls12?: TlsNegotiated | null;
    /** TLS 1.3 groups accepted, in the order the server picked them */
    groups?: string[];
    /** Broken suites and suites without forward secrecy that were accepted */
    weakCiphers?: string[];
    cbcCipher?: string | null;
    /** Every accepted suite per protocol, in the order the server picked them */
    suites?: {
        protocol: 'TLS 1.3' | 'TLS 1.2';
        /** true: server orders suites itself; false: follows the client; null: unclear */
        serverPreference: boolean | null;
        ciphers: { name: string; group: string | null; dhBits: number | null }[];
    }[];
    groupsServerPreference?: boolean | null;
    /** From the TLS 1.2 ServerHello; null when the server only speaks TLS 1.3 (encrypted there) */
    features?: {
        secureRenegotiation: boolean;
        extendedMasterSecret: boolean;
        ocspStapling: boolean;
        sessionTickets: boolean;
        alpn: string | null;
    } | null;
    /** Accepts TLS compression (CRIME) */
    compression?: boolean | null;
    /** Refuses fallback connections (TLS_FALLBACK_SCSV); null when no TLS 1.0/1.1 or unknown */
    fallbackScsv?: boolean | null;
    /** Lists ("groups", "suites13", "suites12", "weak") cut short by timeouts */
    incomplete?: string[];
}

export interface ChainInfo {
    /** Certificates the server sends, including its own */
    provided: number;
    bytes: number;
    issues: { severity: 'weak' | 'notice'; text: string }[];
}

export interface TlsSection extends CertificateDetails {
    present: boolean;
    error?: string;
    protocol?: string | null;
    cipher?: string | null;
    /** CA certificates above the leaf, root last */
    chain?: ChainCertificate[];
    chainInfo?: ChainInfo;
    scan?: TlsScan;
}

/** Everything shown for one certificate (TlsSection::describe() in PHP). */
export interface CertificateDetails {
    subject?: Record<string, string>;
    issuer?: Record<string, string>;
    validFrom?: string;
    validTo?: string;
    expired?: boolean;
    selfSigned?: boolean;
    hostnameMatches?: boolean;
    altNames?: string[];
    publicKey?: PublicKeyInfo & {
        /** RSA public exponent, usually 65537 */
        exponent?: number | null;
        /** RSA modulus, hex */
        modulus?: string | null;
        /** EC point (04 || x || y) or EdDSA key, hex */
        publicValue?: string | null;
        pem: string | null;
    };
    /** Official long name, e.g. sha256WithRSAEncryption */
    signatureAlgorithmName?: string | null;
    /** Extensions clients must understand or reject the certificate, e.g. ["keyUsage", "basicConstraints"] */
    criticalExtensions?: string[];
    /** e.g. "CA:FALSE" */
    basicConstraints?: string | null;
    serial?: string;
    signatureAlgorithm?: string | null;
    version?: number;
    fingerprints?: { sha256: string; sha1: string; md5: string };
    keyUsage?: string | null;
    extendedKeyUsage?: string | null;
    subjectKeyId?: string | null;
    authorityKeyId?: string | null;
    /** "Domain Validated", "Organization Validated", "Extended Validation"… */
    validation?: string | null;
    /** Embedded Certificate Transparency receipts */
    sctCount?: number;
    mustStaple?: boolean;
    crlUrls?: string[];
    ocspUrls?: string[];
    /** Where to download the issuer's certificate (AIA) */
    issuerUrls?: string[];
    /** base64 SHA-256 of the public key (SPKI pin) */
    spkiSha256?: string | null;
    pem?: string;
}

// ----------------------------------------------------------- Sections

export interface SectionData {
    registration: RegistrationSection;
    network: NetworkSection;
    dns: DnsSection;
    subdomains: SubdomainsSection;
    email: EmailSection;
    http: HttpSection;
    tls: TlsSection;
    locations: LocationsSection;
}

export type SectionName = keyof SectionData;

export type SectionState<T> =
    | { status: 'loading' }
    | { status: 'ready'; data: T; elapsedMs: number }
    | { status: 'error'; error: string };
