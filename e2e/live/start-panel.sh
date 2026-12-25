#!/bin/sh
set -eu
umask 077
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
  -keyout /etc/x-ui/panel.key -out /run/m95/panel.pem \
  -subj /CN=panel -addext subjectAltName=DNS:panel,IP:127.0.0.1
# The CLI prints the new token. Never copy stdout to compose logs.
settings=$(/app/x-ui setting -username e2e -password e2e-password -webBasePath / \
  -monEnable true -resetMonToken -showMonToken)
printf '%s\n' "$settings" | awk '
  $1 == "monEnable:" && $2 == "true" { enabled = 1 }
  $1 == "monToken:" && length($2) == 32 { token = $2 }
  END { if (!enabled || !token) exit 1; print token }
' > /run/m95/token || { echo 'panel CLI did not enable monitoring and issue a token' >&2; exit 1; }
unset settings
/app/x-ui cert -webCert /run/m95/panel.pem -webCertKey /etc/x-ui/panel.key
exec /app/x-ui run
