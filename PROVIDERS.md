# Providers

- DNS resolvers: system/default via dnspython
- IP geolocation: ip-api.com (free, no key)
- RDAP: rdap.org
- Certificate Transparency: crt.sh
- Direct HTTP/HTTPS, TLS sockets

Optional authenticated providers (require API keys):
- IPInfo (IPINFO_TOKEN)
- AbuseIPDB (ABUSEIPDB_KEY)
- Shodan (SHODAN_KEY)
- VirusTotal (VIRUSTOTAL_KEY)
- SecurityTrails (SECURITYTRAILS_KEY)

Provider health monitoring and fallback architecture is scaffolded; per-provider adapters can be extended.
