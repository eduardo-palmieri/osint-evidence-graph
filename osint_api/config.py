from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "OSINT LLM API"
    app_env: str = "dev"
    log_level: str = "INFO"

    # Local model paths (relative to project root)
    model_checkpoint: str = "checkpoints_ft/osint_ft_best.pt"
    tokenizer_path: str = "osint_tokenizer/tokenizer.json"
    model_device: str = "auto"
    max_generation_tokens: int = 300
    max_context_tokens: int = 1024

    # Tool/API keys
    shodan_api_key: str | None = None
    virustotal_api_key: str | None = None
    newsapi_key: str | None = None
    reddit_client_id: str | None = None
    reddit_client_secret: str | None = None
    reddit_user_agent: str = "osint-api-mcp/0.1"

    # Censys Platform API v3 — api.platform.censys.io
    censys_pat: str | None = None         # Personal Access Token (Bearer auth)
    censys_org_id: str | None = None      # Organization ID for org-level entitlements
    censys_api_id: str | None = None      # legacy Search API v2 — kept for reference
    censys_api_secret: str | None = None  # legacy Search API v2 — kept for reference

    # GitHub — https://github.com/settings/tokens
    github_token: str | None = None

    # Twitter / X v2 API
    twitter_bearer_token: str | None = None
    twitter_api_key: str | None = None
    twitter_api_secret: str | None = None
    twitter_access_token: str | None = None
    twitter_access_secret: str | None = None

    # Hybrid Analysis — https://www.hybrid-analysis.com/my-account?tab=api-key
    hybrid_analysis_api_key: str | None = None

    # Telegram MTProto (Telethon) — https://my.telegram.org/apps
    telegram_api_id: str | None = None
    telegram_api_hash: str | None = None

    # IPInfo — https://ipinfo.io/account/token
    ipinfo_token: str | None = None

    # Intelligence X — https://intelx.io/account?tab=developer
    intelx_api_key: str | None = None

    # AbuseIPDB — https://www.abuseipdb.com/api
    abuseipdb_api_key: str | None = None

    # abuse.ch (ThreatFox + URLhaus) — register free at https://auth.abuse.ch/
    abusech_api_key: str | None = None

    # Have I Been Pwned — https://haveibeenpwned.com/API/Key ($4/month)
    hibp_api_key: str | None = None

    # SecurityTrails — https://securitytrails.com/ (50 free queries/month)
    securitytrails_api_key: str | None = None

    # Recon-ng — git clone https://github.com/lanmaster53/recon-ng.git
    reconng_path: str | None = None   # full path to recon-ng binary

    # Photon — git clone https://github.com/s0md3v/Photon.git C:\Users\OSINTLLM\photon
    photon_path: str | None = None    # full path to photon.py (auto-detected if at default location)

    # SpiderFoot — https://www.spiderfoot.net  (open-source; run: spiderfoot -l 127.0.0.1:5001)
    spiderfoot_url: str = "http://127.0.0.1:5001"
    spiderfoot_api_key: str | None = None    # HX commercial only; leave empty for local

    # Maltego — https://www.maltego.com  (requires CE/One license)
    maltego_server_url: str | None = None    # e.g. http://localhost:8080 or iTDS URL
    maltego_api_key: str | None = None

    # Social Links — https://sociallinks.io/products/sl-api  (paid)
    sociallinks_api_key: str | None = None

    # Babel X (Babel Street) — https://babelstreet.com/babel-x  (enterprise)
    babelx_api_key: str | None = None
    babelx_url: str = "https://api.babelstreet.com/v1"

    # Phase 10 — Breach / email / username enrichment
    # Maigret — pip install maigret  (open-source, no key needed)
    # Hunter.io — https://hunter.io/api-keys  (25 free searches/month)
    hunter_api_key: str | None = None
    # Emailrep.io — https://emailrep.io/key  (optional, 100 free/day without key)
    emailrep_api_key: str | None = None
    # Leak-Lookup — https://leak-lookup.com/api  (free tier available)
    leaklookup_api_key: str | None = None

    # Toutatis — Instagram OSINT session ID
    instagram_session_id: str | None = None

    # Osintgram / instagrapi — burner Instagram account for deep OSINT
    # WARNING: Never use your real account — use a dedicated throwaway
    instagram_username: str | None = None
    instagram_password: str | None = None

    # Phase 11 — Person enrichment APIs
    # People Data Labs — https://www.peopledatalabs.com  (100 free credits/month)
    pdl_api_key: str | None = None
    # Apollo.io — https://www.apollo.io  (50 free credits/month)
    apollo_api_key: str | None = None
    # FullContact — https://www.fullcontact.com/developer  (500 free matches/month)
    fullcontact_api_key: str | None = None

    # Phase 12 — News APIs
    # Event Registry (News API.ai) — https://eventregistry.org  (200 credits/day)
    eventregistry_api_key: str | None = None
    # World News API — https://worldnewsapi.com  (100 credits/day)
    worldnews_api_key: str | None = None
    # GNews — https://gnews.io  (100 requests/day)
    gnews_api_key: str | None = None
    # The News API — https://www.thenewsapi.com  (100 requests/day)
    thenewsapi_api_key: str | None = None
    # Currents API — https://currentsapi.services  (600 requests/day)
    currents_api_key: str | None = None

    # Phase 16 — Phone enrichment
    # NumVerify — https://numverify.com  (100 lookups/month free)
    numverify_api_key: str | None = None
    amass_path: str | None = None

    # Phase 18 — Extended person OSINT
    # OpenSanctions — free key at https://www.opensanctions.org/api/
    opensanctions_api_key: str | None = None
    # Shared RapidAPI key — works for ALL RapidAPI subscriptions
    rapidapi_key: str | None = None
    # BreachDirectory — via RapidAPI
    breachdirectory_api_key: str | None = None
    # FaceCheck.id — https://facecheck.id  (free tier, reverse face search)
    facecheck_api_token: str | None = None

    # Phase 17 — Threat intel enrichment
    # GreyNoise — https://greynoise.io  (community tier free, full context needs key)
    greynoise_api_key: str | None = None
    # IPQualityScore — https://ipqualityscore.com  (5,000 free queries/month)
    ipqualityscore_api_key: str | None = None
    # DNSDumpster — https://dnsdumpster.com/api/  (free key)
    dnsdumpster_api_key: str | None = None
    # AlienVault OTX — https://otx.alienvault.com  (free key)
    alienvault_api_key: str | None = None

    # Phase 13 — Web Search Engines
    # Bright Data SERP API — https://brightdata.com/products/serp-api  (residential proxy, highest reliability)
    brightdata_api_key: str | None = None
    brightdata_zone: str = "serp_api1"  # zone name from brightdata.com dashboard
    # SerpApi — https://serpapi.com  (100 searches/month free, multi-engine)
    serpapi_api_key: str | None = None
    # Serper.dev — https://serper.dev  (2,500 searches free on signup, Google only)
    serper_api_key: str | None = None

    # Tor proxy for .onion access
    tor_enabled: bool = False
    tor_proxy: str = "socks5h://127.0.0.1:9050"

    # Native RAG storage (Jaccard fallback)
    rag_store_path: str = "osint_api_data/rag_store.jsonl"
    rag_max_docs: int = 8

    # RAG v2 — Qdrant + hybrid retrieval
    # qdrant_url: when set, uses Qdrant HTTP API (Docker mode).
    # When empty, falls back to qdrant_storage_path (local file mode).
    qdrant_url: str = ""
    qdrant_storage_path: str = "qdrant_storage"
    rag_embedding_model: str = "BAAI/bge-base-en-v1.5"
    rag_embedding_device: str = "cpu"     # cpu keeps VRAM for the LLM
    rag_reranker_model: str = "cross-encoder/ms-marco-MiniLM-L-6-v2"
    rag_reranker_device: str = "cpu"
    rag_top_dense: int = 20
    rag_top_sparse: int = 20
    rag_use_reranker: bool = True

    # LoRA config — must match the checkpoint that was trained
    lora_r: int = 16
    lora_alpha: int = 32
    lora_dropout: float = 0.1

    # Gemini API — https://aistudio.google.com/apikey (free, no credit card)
    # Set OSINT_USE_GEMINI=true and OSINT_GEMINI_API_KEY=AIza... to switch from local model
    gemini_api_key: str | None = None
    gemini_model: str = "gemini-2.0-flash-lite"
    gemini_max_tokens: int = 4000
    gemini_temperature: float = 0.3
    use_gemini: bool = False   # set to true once key is added

    # OpenRouter fallback — https://openrouter.ai/keys (free, no credit card)
    openrouter_api_key: str | None = None
    openrouter_model: str = "qwen/qwen3.8-27b:free"

    # Performance — inference optimisations
    model_use_bfloat16: bool = True    # halves VRAM; requires CUDA with bf16 support
    model_use_compile: bool = True     # torch.compile reduce-overhead; first call slower

    # Auth — comma-separated API keys; empty = auth disabled (dev mode)
    # Set via OSINT_API_KEYS="key1,key2" in .env
    api_keys: str = ""

    # Rate limiting — per API key, sliding window
    rate_limit_requests: int = 60     # max requests
    rate_limit_window_seconds: int = 60  # per this many seconds

    # Audit logging
    audit_log_path: str = "logs/audit.jsonl"
    audit_log_enabled: bool = True

    # Timeouts
    http_timeout_seconds: float = 15.0

    # Multimodal — document processing
    upload_max_bytes: int = 50 * 1024 * 1024   # 50 MB
    upload_allowed_dir: str = "uploads"

    # Multimodal — vision (Florence-2, loaded on demand)
    vision_enabled: bool = False
    vision_model: str = "microsoft/Florence-2-base"
    vision_device: str = "cuda"

    # Multimodal — audio (Whisper, loaded on demand)
    audio_enabled: bool = False
    whisper_model_size: str = "base"   # tiny/base/small/medium

    # Multimodal — OCR
    ocr_enabled: bool = True
    tesseract_cmd: str = "tesseract"   # full path if not on PATH

    model_config = SettingsConfigDict(env_file=".env", env_prefix="OSINT_")


@lru_cache
def get_settings() -> Settings:
    return Settings()
