from __future__ import annotations

from osint_api.tools import (
    # Phase 20 — Email permutation + username generation
    EmailPermutationTool,
    # Phase 19 — RapidAPI social + enrichment
    SkipTracingTool, LinkedInTool, TikTokScraperTool,
    FacebookTool, InstagramScraperTool, YouTubeTool, BulkEnrichmentTool,
    # Phase 18 — Extended person OSINT
    OpenSanctionsTool, WhatsMyNameTool, BreachDirectoryTool,
    SocialAnalyzerTool, TikTokTool, FaceCheckTool,
    # Phase 13 — Web Search Engines
    SerpApiTool, SerperTool, SearchTool,
    # Phase 14 — Dark Web
    AhmiaTool,
    # Phase 15 — Email provider enumeration
    MailcatTool, ZehefTool,
    # Phase 12 — News APIs
    EventRegistryTool, WorldNewsTool, GNewsTool, TheNewsAPITool, CurrentsTool,
    # Phase 11 — Person enrichment APIs
    PeopleDataLabsTool, ApolloTool, FullContactTool,
    # Phase 10 — Breach / email / username enrichment
    MaigretTool, TheHarvesterTool, ToutatisTool, OsintgramTool,
    # Photon web crawler
    PhotonTool,
    HunterTool, EmailRepTool, LeakLookupTool, HudsonRockTool, NumVerifyTool, AmassTool, OneForAllTool,
    # Phase 17 — Threat intel enrichment
    GreyNoiseTool, ShodanInternetDBTool, IPQualityScoreTool, URLScanTool,
    DNSDumpsterTool, AlienVaultTool, ThreatFoxTool, URLhausTool,
    # Phase 14 — theHarvester
    TheHarvesterTool,
    # Phase 9 — Advanced OSINT frameworks
    ReconNGTool, SpiderFootTool, MaltegoTool, SocialLinksTool, BabelXTool,
    # Original
    AbuseIPDBTool, CensysTool, CRTShTool, EXIFTool, GitHubTool,
    HIBPTool, HoleheTool, HybridAnalysisTool, IntelXTool, IPInfoTool,
    NewsTool, NVDTool, PhoneTool, SherlockTool, ShodanTool,
    TelegramTool, TwitterTool, VirusTotalTool, WaybackTool, WhoisTool,
    # DNS
    DNSLookupTool, DNSReverseTool, DNSEmailSecurityTool,
    DNSSPFChainTool, DNSSRVDiscoverTool, DNSWildcardTool,
    # BGP/ASN
    BGPASNTool, BGPIPTool, BGPPrefixTool,
    # HackerTarget
    HackerTargetHostSearchTool, HackerTargetReverseIPTool, HackerTargetASLookupTool,
    # M365
    M365TenantTool, M365UserRealmTool,
    # SecurityTrails
    SecurityTrailsSubdomainsTool, SecurityTrailsDNSHistoryTool, SecurityTrailsWhoisTool,
    # Extended tools
    ShodanExploitsTool, VTURLTool, VTSubdomainsTool,
    WaybackURLsTool, GeoIPBatchTool,
    # Phase 8 — Multi-domain
    WikipediaTool, GDELTTool, WikidataTool, OFACTool, OpenCorporatesTool,
)


class ToolRegistry:
    def __init__(self):
        self._tools = {
            # ── Network / infrastructure ───────────────────────────────────────
            "whois":                    WhoisTool(),
            "shodan":                   ShodanTool(),
            "shodan_exploits":          ShodanExploitsTool(),
            "censys":                   CensysTool(),
            "ipinfo":                   IPInfoTool(),
            "geoip_batch":              GeoIPBatchTool(),
            "abuseipdb":                AbuseIPDBTool(),
            # ── DNS ────────────────────────────────────────────────────────────
            "dns_lookup":               DNSLookupTool(),
            "dns_reverse":              DNSReverseTool(),
            "dns_email_security":       DNSEmailSecurityTool(),
            "dns_spf_chain":            DNSSPFChainTool(),
            "dns_srv_discover":         DNSSRVDiscoverTool(),
            "dns_wildcard_check":       DNSWildcardTool(),
            # ── BGP/ASN ────────────────────────────────────────────────────────
            "bgp_asn":                  BGPASNTool(),
            "bgp_ip":                   BGPIPTool(),
            "bgp_prefix":               BGPPrefixTool(),
            # ── Domain / web ───────────────────────────────────────────────────
            "crt_sh":                   CRTShTool(),
            "wayback":                  WaybackTool(),
            "wayback_urls":             WaybackURLsTool(),
            "hackertarget_hostsearch":  HackerTargetHostSearchTool(),
            "hackertarget_reverseip":   HackerTargetReverseIPTool(),
            "hackertarget_aslookup":    HackerTargetASLookupTool(),
            # ── Threat intelligence ────────────────────────────────────────────
            "virustotal":               VirusTotalTool(),
            "vt_url":                   VTURLTool(),
            "vt_subdomains":            VTSubdomainsTool(),
            "hybrid_analysis":          HybridAnalysisTool(),
            "nvd":                      NVDTool(),
            "intelx":                   IntelXTool(),
            # ── Social / open web ──────────────────────────────────────────────
            "news":                     NewsTool(),
            "github":                   GitHubTool(),
            "twitter":                  TwitterTool(),
            "telegram":                 TelegramTool(),
            # ── Corporate / cloud ──────────────────────────────────────────────
            "m365_tenant":              M365TenantTool(),
            "m365_userrealm":           M365UserRealmTool(),
            "securitytrails_subdomains": SecurityTrailsSubdomainsTool(),
            "securitytrails_dns_history": SecurityTrailsDNSHistoryTool(),
            "securitytrails_whois":     SecurityTrailsWhoisTool(),
            # ── Person / identity ──────────────────────────────────────────────
            "sherlock":                 SherlockTool(),
            "holehe":                   HoleheTool(),
            "theharvester":             TheHarvesterTool(),
            "hibp":                     HIBPTool(),
            # ── Specialised ────────────────────────────────────────────────────
            "phone":                    PhoneTool(),
            "exif":                     EXIFTool(),
            # ── Phase 8 — Multi-domain (no API key) ───────────────────────────────
            "wikipedia":                WikipediaTool(),
            "gdelt":                    GDELTTool(),
            "wikidata":                 WikidataTool(),
            "ofac_sanctions":           OFACTool(),
            "opencorporates":           OpenCorporatesTool(),
            # ── Phase 9 — Advanced OSINT frameworks ───────────────────────────────
            "reconng":                  ReconNGTool(),
            "spiderfoot":               SpiderFootTool(),
            "maltego":                  MaltegoTool(),
            "sociallinks":              SocialLinksTool(),
            "babelx":                   BabelXTool(),
            # ── Phase 10 — Breach / email / username enrichment ───────────────────
            "maigret":                  MaigretTool(),
            "toutatis":                 ToutatisTool(),
            "osintgram":                OsintgramTool(),
            "photon":                   PhotonTool(),
            "hunter":                   HunterTool(),
            "emailrep":                 EmailRepTool(),
            "leaklookup":               LeakLookupTool(),
            "hudsonrock":               HudsonRockTool(),
            "numverify":                NumVerifyTool(),
            "amass":                    AmassTool(),
            "oneforall":                OneForAllTool(),
            # ── Phase 11 — Person enrichment APIs ────────────────────────────────
            "peopledatalabs":           PeopleDataLabsTool(),
            "apollo":                   ApolloTool(),
            "fullcontact":              FullContactTool(),
            # ── Phase 12 — News APIs ──────────────────────────────────────────────
            "eventregistry":            EventRegistryTool(),
            "worldnews":                WorldNewsTool(),
            "gnews":                    GNewsTool(),
            "thenewsapi":               TheNewsAPITool(),
            "currents":                 CurrentsTool(),
            # ── Phase 13 — Web Search Engines ─────────────────────────────────────
            "search":                   SearchTool(),   # unified: BrightData + SerpApi + Serper
            "serpapi":                  SerpApiTool(),  # kept for direct single-provider access
            "serper":                   SerperTool(),   # kept for direct single-provider access
            # ── Phase 14 — Dark Web ────────────────────────────────────────────────
            "ahmia":                    AhmiaTool(),
            # ── Phase 15 — Email provider enumeration ─────────────────────────────
            "mailcat":                  MailcatTool(),
            "zehef":                    ZehefTool(),
            # ── Phase 20 — Email permutation + username generation ────────────────
            "email_permutation":        EmailPermutationTool(),
            # ── Phase 19 — RapidAPI social + enrichment ───────────────────────────
            "skiptracing":              SkipTracingTool(),
            "linkedin":                 LinkedInTool(),
            "tiktok_scraper":           TikTokScraperTool(),
            "facebook":                 FacebookTool(),
            "instagram_scraper":        InstagramScraperTool(),
            "youtube":                  YouTubeTool(),
            "bulkenrichment":           BulkEnrichmentTool(),
            # ── Phase 18 — Extended person OSINT ──────────────────────────────────
            "opensanctions":            OpenSanctionsTool(),
            "whatsmyname":              WhatsMyNameTool(),
            "breachdirectory":          BreachDirectoryTool(),
            "social_analyzer":          SocialAnalyzerTool(),
            "tiktok":                   TikTokTool(),
            "facecheck":                FaceCheckTool(),
            # ── Phase 17 — Threat intel enrichment ────────────────────────────────
            "greynoise":                GreyNoiseTool(),
            "shodan_internetdb":        ShodanInternetDBTool(),
            "ipqualityscore":           IPQualityScoreTool(),
            "urlscan":                  URLScanTool(),
            "dnsdumpster":              DNSDumpsterTool(),
            "alienvault":               AlienVaultTool(),
            "threatfox":                ThreatFoxTool(),
            "urlhaus":                  URLhausTool(),
        }

    def list_tools(self):
        return [tool.info for tool in self._tools.values()]

    def get(self, name: str):
        return self._tools.get(name)

    def names(self) -> list[str]:
        return list(self._tools.keys())
