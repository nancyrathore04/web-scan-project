import json
import logging
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Optional
import asyncio

from .crawler import RESULT_FILE

logger = logging.getLogger(__name__)

BASE_DIR = Path(__file__).resolve().parents[2]
MODULES_DIR = BASE_DIR / "modules"

_executor = ThreadPoolExecutor(max_workers=3)


def _python_exec() -> str:
    candidates = [
        BASE_DIR / "venv" / "Scripts" / "python.exe",
        BASE_DIR / ".venv" / "Scripts" / "python.exe",
        BASE_DIR / "venv" / "bin" / "python",
        BASE_DIR / ".venv" / "bin" / "python",
        BASE_DIR.parent / "venv" / "Scripts" / "python.exe",
        BASE_DIR.parent / ".venv" / "Scripts" / "python.exe",
    ]
    for p in candidates:
        if p.exists():
            print(f"[tester] Using Python: {p}", flush=True)
            return str(p)
    print(f"[tester] Using sys.executable: {sys.executable}", flush=True)
    return sys.executable


def _run_module_sync(script: Path, args: list, output_file: Path) -> list:
    python = _python_exec()

    if output_file.exists():
        output_file.unlink()
        print(f"[tester] Deleted stale: {output_file.name}", flush=True)

    cmd = [python, str(script)] + args
    print(f"[tester] CMD: {cmd}", flush=True)

    try:
        result = subprocess.run(
            cmd,
            capture_output=False,
            cwd=str(BASE_DIR),
            timeout=900,  # 15 minutes — LLM calls are slow
        )
        print(f"[tester] '{script.name}' exited with code: {result.returncode}", flush=True)

    except subprocess.TimeoutExpired:
        print(f"[tester] ERROR: '{script.name}' timed out after 900s", flush=True)
        return []
    except Exception as e:
        print(f"[tester] ERROR running '{script.name}': {type(e).__name__}: {e}", flush=True)
        return []

    if not output_file.exists():
        print(f"[tester] WARNING: Output file not created: {output_file}", flush=True)
        return []

    try:
        with open(output_file, "r") as f:
            results = json.load(f)
        print(f"[tester] Loaded {len(results)} result(s) from {output_file.name}", flush=True)
        return results
    except json.JSONDecodeError as e:
        print(f"[tester] ERROR parsing {output_file.name}: {e}", flush=True)
        return []


async def run_sqli_tester(
    base_url: str,
    login_url: str,
    crawler_result_path: Optional[Path] = None,
) -> list[dict]:
    result_file = crawler_result_path or RESULT_FILE
    script = MODULES_DIR / "sqli_tester.py"
    output_file = MODULES_DIR / "sqli_vulnerabilities.json"
    args = [base_url, login_url, str(result_file)]
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, _run_module_sync, script, args, output_file)


async def run_xss_tester(
    base_url: str,
    login_url: str,
    crawler_result_path: Optional[Path] = None,
) -> list[dict]:
    result_file = crawler_result_path or RESULT_FILE
    script = MODULES_DIR / "xss_tester.py"
    output_file = MODULES_DIR / "xss_vulnerabilities.json"
    args = [base_url, login_url, str(result_file)]
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, _run_module_sync, script, args, output_file)


async def run_access_control_tester(
    base_url: str,
    login_url: str,
    crawler_result_path: Optional[Path] = None,
) -> list[dict]:
    result_file = crawler_result_path or RESULT_FILE
    script = MODULES_DIR / "access_control_tester.py"
    output_file = MODULES_DIR / "access_control_vulnerabilities.json"
    args = [base_url, login_url, str(result_file)]
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, _run_module_sync, script, args, output_file)