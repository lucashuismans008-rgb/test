"""
CyberGuard ARQ Worker Entrypoint
Can be executed directly via: python -m app.workers.arq_worker
or via Docker command: python -m app.workers.arq_worker
"""
import sys
import os
import asyncio
import logging

# Ensure backend root on python path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from app.workers.arq_tasks import WorkerSettings

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger("CyberGuard.ARQWorkerEntry")

def main():
    if not WorkerSettings:
        logger.error("ARQ package or WorkerSettings not available.")
        sys.exit(1)

    from arq import run_worker
    logger.info("Starting CyberGuard Enterprise ARQ Worker...")
    try:
        run_worker(WorkerSettings)
    except Exception as e:
        logger.error(f"ARQ Worker terminated with error: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
