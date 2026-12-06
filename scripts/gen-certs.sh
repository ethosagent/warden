#!/usr/bin/env bash
#
# gen-certs.sh — generate the bake-once proxy CA certificate + key.
#
# Why this exists: Warden terminates TLS so it can read URLs/headers/bodies and
# swap placeholder secrets for real ones. To do that, the wrapped agent must
# TRUST a cert that Warden holds. The flow per deployment shape:
#
#   1. Generate a CA cert/key here (once, baked into the image / mounted).
#   2. Warden presents leaf certs signed by this CA when terminating TLS.
#   3. The agent container trusts this CA (added to its trust store / env), so
#      its HTTPS clients accept Warden as the endpoint.
#
# The CA private key NEVER leaves the proxy boundary and is written to a
# gitignored location (default: ./certs, ignored in .gitignore). Do not commit
# generated keys.
set -euo pipefail

cd "$(dirname "$0")/.."

OUT_DIR="${OUT_DIR:-certs}"
CERT="${OUT_DIR}/proxy-ca.crt"
KEY="${OUT_DIR}/proxy-ca.key"
DAYS="${DAYS:-3650}"
SUBJECT="${SUBJECT:-/CN=Warden Proxy CA/O=Warden}"
# The image runs as USER warden (uid 100, gid 101: alpine `adduser -S`, see the
# Dockerfile). On Linux a bind-mounted key keeps the host owner and mode, so the
# container can only read it if we grant that uid access (see grant_container_read).
WARDEN_UID="${WARDEN_UID:-100}"
WARDEN_GID="${WARDEN_GID:-101}"
CHOWN_IMAGE="${CHOWN_IMAGE:-alpine:3.24}"

mkdir -p "$OUT_DIR"

if [ -f "$CERT" ] && [ -f "$KEY" ]; then
	echo "cert/key already exist at ${OUT_DIR} — refusing to overwrite."
	echo "delete them first if you intend to regenerate."
	exit 0
fi

if ! command -v openssl >/dev/null 2>&1; then
	echo "openssl not found; install it or generate the CA via 'go run' equivalent." >&2
	exit 1
fi

openssl req -x509 -newkey rsa:4096 -nodes \
	-keyout "$KEY" -out "$CERT" \
	-days "$DAYS" -subj "$SUBJECT" \
	-addext "basicConstraints=critical,CA:TRUE" \
	-addext "keyUsage=critical,keyCertSign,cRLSign"

chmod 600 "$KEY"

# grant_container_read lets the image's warden user read the key WITHOUT making
# it readable by other host users (never chmod 644). Order, none needs sudo:
#   1. POSIX ACL: the owner may grant a named uid read access (setfacl).
#   2. A throwaway container chowns the key to the warden uid:gid, keeping 0600
#      (any host user in the docker group can; the host user then no longer reads it).
# Neither works on macOS/Docker Desktop, where the file share ignores ownership
# and the key is readable already, so a failure here is a warning, not an error.
grant_container_read() {
	if command -v setfacl >/dev/null 2>&1 && setfacl -m "u:${WARDEN_UID}:r" "$KEY" 2>/dev/null; then
		echo "  key access: read ACL for uid ${WARDEN_UID} (mode 0600 kept, no other host user can read it)"
		return 0
	fi
	if command -v docker >/dev/null 2>&1 &&
		docker run --rm --network none -v "$(cd "$OUT_DIR" && pwd):/c" "$CHOWN_IMAGE" \
			chown "${WARDEN_UID}:${WARDEN_GID}" /c/proxy-ca.key >/dev/null 2>&1; then
		echo "  key access: chowned to ${WARDEN_UID}:${WARDEN_GID} via docker (mode 0600 kept; you need sudo or docker to read it again)"
		return 0
	fi
	echo "warning: could not make $KEY readable by the container user (uid ${WARDEN_UID}); on Linux the" >&2
	echo "  stacks will fail to read it. Fix it without widening access: install 'acl' and run" >&2
	echo "  'setfacl -m u:${WARDEN_UID}:r $KEY', or 'sudo chown ${WARDEN_UID}:${WARDEN_GID} $KEY'." >&2
}
grant_container_read

echo "generated bake-once proxy CA:"
echo "  cert: $CERT  (distribute to agent trust store)"
echo "  key : $KEY   (proxy-only; gitignored; never commit)"
