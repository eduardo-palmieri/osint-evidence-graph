# Original tools
from .whois_tool import WhoisTool
from .shodan_tool import ShodanTool
from .virustotal_tool import VirusTotalTool
from .nvd_tool import NVDTool
from .news_tool import NewsTool
from .sherlock_tool import SherlockTool
from .holehe_tool import HoleheTool
from .censys_tool import CensysTool
from .ipinfo_tool import IPInfoTool
from .github_tool import GitHubTool
from .twitter_tool import TwitterTool
from .hybrid_analysis_tool import HybridAnalysisTool
from .intelx_tool import IntelXTool
from .telegram_tool import TelegramTool

# Phase 6 — Gist tools
from .hibp_tool import HIBPTool
from .crtsh_tool import CRTShTool
from .wayback_tool import WaybackTool
from .abuseipdb_tool import AbuseIPDBTool
from .exif_tool import EXIFTool
from .phone_tool import PhoneTool

# Phase 7 — osint-mcp-server tools
from .dns_tool import (
    DNSLookupTool, DNSReverseTool, DNSEmailSecurityTool,
    DNSSPFChainTool, DNSSRVDiscoverTool, DNSWildcardTool,
)
from .bgp_tool import BGPASNTool, BGPIPTool, BGPPrefixTool
from .hackertarget_tool import (
    HackerTargetHostSearchTool, HackerTargetReverseIPTool, HackerTargetASLookupTool,
)
from .m365_tool import M365TenantTool, M365UserRealmTool
from .securitytrails_tool import (
    SecurityTrailsSubdomainsTool, SecurityTrailsDNSHistoryTool, SecurityTrailsWhoisTool,
)
from .shodan_exploits_tool import ShodanExploitsTool
from .virustotal_url_tool import VTURLTool, VTSubdomainsTool
from .wayback_urls_tool import WaybackURLsTool
from .geoip_batch_tool import GeoIPBatchTool

# Phase 8 — Multi-domain OSINT tools (no API key required)
from .wikipedia_tool import WikipediaTool
from .gdelt_tool import GDELTTool
from .wikidata_tool import WikidataTool
from .ofac_tool import OFACTool
from .opencorporates_tool import OpenCorporatesTool

# Phase 9 — Advanced OSINT frameworks
from .reconng_tool import ReconNGTool
from .spiderfoot_tool import SpiderFootTool
from .maltego_tool import MaltegoTool
from .sociallinks_tool import SocialLinksTool
from .babelx_tool import BabelXTool

# Phase 10 — Breach / email / username enrichment
from .maigret_tool import MaigretTool
from .theharvester_tool import TheHarvesterTool
from .toutatis_tool import ToutatisTool
from .osintgram_tool import OsintgramTool
from .photon_tool import PhotonTool
from .hunter_tool import HunterTool
from .emailrep_tool import EmailRepTool
from .leaklookup_tool import LeakLookupTool

# Phase 11 — Person enrichment APIs
from .peopledatalabs_tool import PeopleDataLabsTool
from .apollo_tool import ApolloTool
from .fullcontact_tool import FullContactTool

# Phase 12 — News APIs
from .eventregistry_tool import EventRegistryTool
from .worldnews_tool import WorldNewsTool
from .gnews_tool import GNewsTool
from .thenewsapi_tool import TheNewsAPITool
from .currents_tool import CurrentsTool

# Phase 13 — Web Search Engines
from .serpapi_tool import SerpApiTool
from .serper_tool import SerperTool
from .search_tool import SearchTool

# Phase 14 — Dark Web
from .ahmia_tool import AhmiaTool

# Phase 15 — Email provider enumeration
from .mailcat_tool import MailcatTool
from .zehef_tool import ZehefTool

# Phase 16 — Infostealer exposure + phone enrichment + subdomain enum
from .hudsonrock_tool import HudsonRockTool
from .numverify_tool import NumVerifyTool
from .amass_tool import AmassTool
from .oneforall_tool import OneForAllTool

# Phase 18 — Extended person OSINT
from .opensanctions_tool import OpenSanctionsTool
from .whatsmyname_tool import WhatsMyNameTool
from .breachdirectory_tool import BreachDirectoryTool
from .social_analyzer_tool import SocialAnalyzerTool
from .tiktok_tool import TikTokTool
from .facecheck_tool import FaceCheckTool

# Phase 20 — Email permutation + username generation
from .email_permutation_tool import EmailPermutationTool

# Phase 19 — RapidAPI social + enrichment tools
from .skiptracing_tool import SkipTracingTool
from .linkedin_tool import LinkedInTool
from .tiktok_scraper_tool import TikTokScraperTool
from .facebook_tool import FacebookTool
from .instagram_scraper_tool import InstagramScraperTool
from .youtube_tool import YouTubeTool
from .bulkenrichment_tool import BulkEnrichmentTool

# Phase 17 — Threat intel enrichment
from .greynoise_tool import GreyNoiseTool
from .shodan_internetdb_tool import ShodanInternetDBTool
from .ipqualityscore_tool import IPQualityScoreTool
from .urlscan_tool import URLScanTool
from .dnsdumpster_tool import DNSDumpsterTool
from .alienvault_tool import AlienVaultTool
from .threatfox_tool import ThreatFoxTool
from .urlhaus_tool import URLhausTool

__all__ = [
    # Original
    "WhoisTool", "ShodanTool", "VirusTotalTool", "NVDTool", "NewsTool",
    "SherlockTool", "HoleheTool", "CensysTool", "IPInfoTool", "GitHubTool",
    "TwitterTool", "HybridAnalysisTool", "IntelXTool", "TelegramTool",
    # Phase 6
    "HIBPTool", "CRTShTool", "WaybackTool", "AbuseIPDBTool", "EXIFTool", "PhoneTool",
    # Phase 7
    "DNSLookupTool", "DNSReverseTool", "DNSEmailSecurityTool",
    "DNSSPFChainTool", "DNSSRVDiscoverTool", "DNSWildcardTool",
    "BGPASNTool", "BGPIPTool", "BGPPrefixTool",
    "HackerTargetHostSearchTool", "HackerTargetReverseIPTool", "HackerTargetASLookupTool",
    "M365TenantTool", "M365UserRealmTool",
    "SecurityTrailsSubdomainsTool", "SecurityTrailsDNSHistoryTool", "SecurityTrailsWhoisTool",
    "ShodanExploitsTool", "VTURLTool", "VTSubdomainsTool",
    "WaybackURLsTool", "GeoIPBatchTool",
    # Phase 8
    "WikipediaTool", "GDELTTool", "WikidataTool", "OFACTool", "OpenCorporatesTool",
    # Phase 9
    "ReconNGTool", "SpiderFootTool", "MaltegoTool", "SocialLinksTool", "BabelXTool",
    # Phase 10
    "MaigretTool", "TheHarvesterTool", "ToutatisTool", "OsintgramTool", "PhotonTool",
    "HunterTool", "EmailRepTool", "LeakLookupTool",
    # Phase 11
    "PeopleDataLabsTool", "ApolloTool", "FullContactTool",
    # Phase 12
    "EventRegistryTool", "WorldNewsTool", "GNewsTool", "TheNewsAPITool", "CurrentsTool",
    # Phase 13
    "SerpApiTool", "SerperTool", "SearchTool",
    # Phase 14 — Dark Web
    "AhmiaTool",
    # Phase 15 — Email provider enumeration
    "MailcatTool",
    "ZehefTool",
    # Phase 16 — Infostealer exposure + phone enrichment + subdomain enum
    "HudsonRockTool",
    "NumVerifyTool",
    "AmassTool",
    "OneForAllTool",
    # Phase 18 — Extended person OSINT
    "OpenSanctionsTool",
    "WhatsMyNameTool",
    "BreachDirectoryTool",
    "SocialAnalyzerTool",
    "TikTokTool",
    "FaceCheckTool",
    # Phase 20 — Email permutation + username generation
    "EmailPermutationTool",
    # Phase 19 — RapidAPI social + enrichment tools
    "SkipTracingTool",
    "LinkedInTool",
    "TikTokScraperTool",
    "FacebookTool",
    "InstagramScraperTool",
    "YouTubeTool",
    "BulkEnrichmentTool",
    # Phase 17 — Threat intel enrichment
    "GreyNoiseTool",
    "ShodanInternetDBTool",
    "IPQualityScoreTool",
    "URLScanTool",
    "DNSDumpsterTool",
    "AlienVaultTool",
    "ThreatFoxTool",
    "URLhausTool",
]
