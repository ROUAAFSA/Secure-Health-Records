#!/bin/bash
# FALLBACK if AWS WAF / CloudFront are blocked in the Lab. Run ON the web EC2: sudo bash modsecurity_fallback.sh
# Puts the OWASP ModSecurity Core Rule Set (free WAF) in front of the Flask app, using the official container.
# Verify the image options at https://hub.docker.com/r/owasp/modsecurity-crs before the demo.
set -euo pipefail
dnf install -y docker
systemctl enable --now docker
docker rm -f clinic-waf 2>/dev/null || true
# Flask app listens on 127.0.0.1:5000. The WAF listens on port 80 and forwards clean requests to it.
docker run -d --name clinic-waf --restart unless-stopped --network host \
  -e PORT=80 -e BACKEND=http://127.0.0.1:5000 -e PARANOIA=1 -e BLOCKING_PARANOIA=1 \
  owasp/modsecurity-crs:nginx
echo "Test:  curl -i \"http://localhost/?q=<script>alert(1)</script>\"   -> expect HTTP 403"
echo "WAF log: docker logs clinic-waf | grep -i 'ModSecurity'"
