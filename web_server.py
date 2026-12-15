"""Compatibility entry point; all routes and security are defined in main.py."""

import os

from main import app


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "web_server:app",
        host=os.getenv("POLIS_HOST", "127.0.0.1"),
        port=int(os.getenv("POLIS_PORT", "8001")),
        reload=False,
    )
