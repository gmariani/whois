<?php

declare(strict_types=1);

namespace Whois\Lookup;

use Whois\Config;
use Whois\Dns\Resolver;
use Whois\Geo\GeoLocator;
use Whois\Rdap\RdapBootstrap;
use Whois\Rdap\RdapClient;
use Whois\Support\Cache;
use Whois\Support\DomainName;
use Whois\Support\HttpClient;
use Whois\Support\PublicSuffix;
use Whois\Whois\WhoisClient;

/**
 * Everything a section needs to look one domain up. Services are created
 * lazily so a section only pays for what it uses.
 */
final class Context
{
    private ?Resolver $resolver = null;
    private ?HttpClient $http = null;
    private ?GeoLocator $geo = null;
    private ?RdapClient $rdap = null;
    private ?string $registrable = null;
    private ?string $zone = null;
    /** @var list<string> name servers from the parent's referral, only set for a lame delegation */
    private array $delegation = [];
    /** @var array{zone:string,nameservers:list<array{host:string,ips:list<string>}>,ips:list<string>}|null */
    private ?array $authority = null;

    public function __construct(
        public readonly string $domain,
        public readonly Config $config,
        public readonly Cache $cache,
        private readonly SectionRunner $runner,
    ) {
    }

    public function dns(): Resolver
    {
        return $this->resolver ??= Resolver::create($_ENV['DNS_RESOLVERS'] ?? null);
    }

    public function http(): HttpClient
    {
        return $this->http ??= new HttpClient($this->config->userAgent);
    }

    public function geo(): GeoLocator
    {
        return $this->geo ??= new GeoLocator(
            $this->config->geoCityDb,
            $this->config->geoAsnDb,
            $this->cache,
            $this->config->geoFallbackIpApi,
            $this->config->ipinfoToken,
        );
    }

    public function rdap(): RdapClient
    {
        return $this->rdap ??= new RdapClient($this->http(), $this->cache, new RdapBootstrap($this->http(), $this->cache));
    }

    public function whois(): WhoisClient
    {
        return new WhoisClient($this->cache);
    }

    /** The domain as registered with a registry: blog.example.co.uk => example.co.uk */
    public function registrableDomain(): string
    {
        return $this->registrable ??= (new PublicSuffix($this->http(), $this->cache))->registrableDomain($this->domain);
    }

    public function isSubdomain(): bool
    {
        return $this->domain !== $this->registrableDomain();
    }

    /** DNS zone holding the domain's records (usually the registrable domain). */
    public function zone(): string
    {
        if ($this->zone === null) {
            $registrable = $this->registrableDomain();
            $zone = $this->dns()->zoneApex($this->domain) ?? $registrable;
            // No SOA at or below the registrable domain. The parent may still
            // delegate it to servers that just don't serve the zone.
            if (!DomainName::isSubdomainOf($zone, $registrable) && ($this->delegation = $this->dns()->delegation($registrable))) {
                $zone = $registrable;
            }
            $this->zone = $zone;
        }
        return $this->zone;
    }

    /**
     * False when the closest zone is above the registrable domain (e.g. "com")
     * and the parent doesn't delegate it either: it isn't in DNS at all.
     */
    public function isDelegated(): bool
    {
        return DomainName::isSubdomainOf($this->zone(), $this->registrableDomain());
    }

    /**
     * Delegated by the parent, but the name servers don't answer for the zone
     * (no SOA): a lame delegation, e.g. the zone was removed from the host.
     */
    public function isLame(): bool
    {
        $this->zone();
        return $this->delegation !== [];
    }

    /**
     * @return array{zone:string,nameservers:list<array{host:string,ips:list<string>}>,ips:list<string>}
     */
    public function authority(): array
    {
        return $this->authority ??= $this->isLame()
            ? $this->dns()->nameservers($this->zone(), $this->delegation)
            : $this->dns()->authority($this->zone());
    }

    /**
     * Another section's (cached) result, e.g. "locations" reuses "dns".
     *
     * @return array<string,mixed>
     */
    public function section(string $name): array
    {
        return $this->runner->run($name, $this)['data'];
    }
}
