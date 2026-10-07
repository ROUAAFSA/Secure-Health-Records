from app import create_app

import os
from pathlib import Path

from werkzeug.serving import WSGIRequestHandler

from app import create_app

app = create_app()


class QuietHandler(WSGIRequestHandler):
    def version_string(self) -> str:  # do not advertise "Werkzeug/x Python/y" in the Server header
        return "SecureHealthRecords"

if __name__ == "__main__":
    cert, key = Path("certs/server.crt"), Path("certs/server.key")
    if not (cert.exists() and key.exists()):
        raise SystemExit("No certificate found. Run:  python -m scripts.gen_cert")
    app.run(host="127.0.0.1", port=int(os.getenv("PORT", "5443")), ssl_context=(str(cert), str(key)), debug=False,
            request_handler=QuietHandler)
