import os
from pathlib import Path
from dotenv import load_dotenv

load_dotenv(Path(__file__).parent.parent / ".env")

def _list(val: str, default: list) -> list:
    raw = os.getenv(val, "")
    return [x.strip() for x in raw.split(",") if x.strip()] or default


class Settings:
    # Passive APIs
    virustotal_api_key: str   = os.getenv("VIRUSTOTAL_API_KEY", "")
    censys_api_id: str        = os.getenv("CENSYS_API_ID", "")
    censys_api_secret: str    = os.getenv("CENSYS_API_SECRET", "")
    alienvault_api_key: str   = os.getenv("ALIENVAULT_API_KEY", "")
    urlscan_api_key: str      = os.getenv("URLSCAN_API_KEY", "")

    # Search APIs
    google_api_key: str       = os.getenv("GOOGLE_API_KEY", "")
    google_cx: str            = os.getenv("GOOGLE_CX", "")
    bing_api_key: str         = os.getenv("BING_API_KEY", "")
    github_token: str         = os.getenv("GITHUB_TOKEN", "")

    # Bruteforce
    wordlist_path: str        = os.getenv("WORDLIST_PATH", "wordlists/subdomains.txt")
    bruteforce_concurrency: int = int(os.getenv("BRUTEFORCE_CONCURRENCY", "50"))
    dns_timeout: float        = float(os.getenv("DNS_TIMEOUT", "3.0"))
    dns_resolvers: list       = _list("DNS_RESOLVERS", ["8.8.8.8", "1.1.1.1", "9.9.9.9"])


settings = Settings()
