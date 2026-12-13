"""CLI entrypoint for the Suspicious Login Activity Analyzer service."""

from __future__ import annotations

import argparse
import os

from analyzer.app import create_app


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run the Suspicious Login Activity Analyzer web server."
    )
    parser.add_argument(
        "--host",
        default=os.environ.get("HOST", "127.0.0.1"),
        help="Host interface to bind (default: 127.0.0.1 or HOST env var)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("PORT", "8001")),
        help="Port to listen on (default: 8001 or PORT env var)",
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Enable Flask debug mode",
    )
    args = parser.parse_args()

    app = create_app()
    app.run(host=args.host, port=args.port, debug=args.debug)


if __name__ == "__main__":
    main()
