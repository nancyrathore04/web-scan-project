import asyncio
import json
from pathlib import Path
from typing import Optional
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[2]
RESULT_FILE = BASE_DIR / "result.json"

# Import directly instead of subprocess
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from webscan.crawler import WebCrawler
from webscan.config import ScannerConfig


async def run_crawler(
    url: str,
    login_url: Optional[str] = None,
    username: str = "admin",
    password: str = "password",
) -> dict:

    config = ScannerConfig(
        max_depth=3,
        max_concurrent=10,
        request_timeout=30,
        login_url=login_url,
        login_username=username,
        login_password=password
    )

    print(f"🔥 Running crawler directly on: {url}")

    async with WebCrawler(config) as crawler:
        result = await crawler.crawl(url)

        data = result.to_dict()
        data['statistics'] = crawler.get_stats()

        print("✅ Crawler finished successfully")

        return data