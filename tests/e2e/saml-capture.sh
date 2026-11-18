#!/usr/bin/env bash
# After saml.sh: signs jdoe in at Keycloak through proxy 5's start with curl, keeps the signed
# SAMLResponse Keycloak posts back (keycloak-response.xml, with idp-metadata.xml the source of
# tests/fixtures/saml/keycloak-*.xml), posts it to the proxy's ACS, and prints the signing key
# size. Passwords come from fixtures.env and are never printed.
set -uo pipefail
cd "$(dirname "$0")"
set -a; . ./fixtures.env; set +a
B=https://localhost:8447
w=$(mktemp -d); trap 'rm -rf "$w"' EXIT
loc=$(curl -sk -c "$w/sp" -o /dev/null -w '%{redirect_url}' "$B/api/saml/start")
echo "start redirects to ${loc%%\?*}"
curl -s -c "$w/kc" -b "$w/kc" -o "$w/login.html" "$loc"
action=$(python3 -c 'import re,sys,html; s=open(sys.argv[1]).read(); print(html.unescape(re.search(r"<form[^>]*id=\"kc-form-login\"[^>]*action=\"([^\"]+)\"",s).group(1)))' "$w/login.html") || { echo "no login form"; exit 1; }
curl -s -c "$w/kc" -b "$w/kc" -o "$w/post.html" --data-urlencode "username=jdoe" \
  --data-urlencode "password=$USER_PASS" --data-urlencode "credentialId=" "$action"
python3 - "$w/post.html" > keycloak-response.b64 <<'PY' || { echo "no SAMLResponse in Keycloak's answer"; exit 1; }
import re, sys, html
s = open(sys.argv[1]).read()
m = re.search(r'name="SAMLResponse"\s+value="([^"]+)"', s, re.I)
print(html.unescape(m.group(1)))
PY
base64 -d keycloak-response.b64 > keycloak-response.xml
echo "response $(wc -c < keycloak-response.xml) bytes"
code=$(curl -sk -b "$w/sp" -o "$w/acs.html" -w '%{http_code}' \
  --data-urlencode "SAMLResponse@keycloak-response.b64" --data-urlencode "RelayState=" "$B/api/saml/acs")
echo "acs answered $code; done page: $(grep -c saml-done.js "$w/acs.html")"
python3 - idp-metadata.xml <<'PY' | base64 -d | openssl x509 -inform DER -noout -text | grep -m1 'Public-Key'
import re, sys
s = open(sys.argv[1]).read()
print(re.search(r'X509Certificate>([^<]+)<', s).group(1).strip())
PY
