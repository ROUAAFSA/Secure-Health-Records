"""HTTPS entry point: starts the app on 127.0.0.1 with the local self-signed certificate."""
from app import create_app

import os
from pathlib import Path

from werkzeug.serving import WSGIRequestHandler

from app import create_app

app = create_app()


class QuietHandler(WSGIRequestHandler):
    """Request handler that hides Werkzeug/Python version details from the Server header."""
    def version_string(self) -> str:  # do not advertise "Werkzeug/x Python/y" in the Server header
        """Server header value."""
        return "SecureHealthRecords"

if __name__ == "__main__":
    cert, key = Path("certs/server.crt"), Path("certs/server.key")
    if not (cert.exists() and key.exists()):
        raise SystemExit("No certificate found. Run:  python -m scripts.gen_cert")
    app.run(host="127.0.0.1", port=int(os.getenv("PORT", "5443")), ssl_context=(str(cert), str(key)), debug=False,
            request_handler=QuietHandler)
