"""Suite-wide test setup."""

from __future__ import annotations

import asyncio
import sys

# psycopg's async mode cannot run on Windows' default ProactorEventLoop. Threadline runs
# on Linux (containers and CI), so only local test runs on a Windows machine need this.
if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
