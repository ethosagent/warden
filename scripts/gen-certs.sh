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
# Same pin as the Dockerfile's final stage (a test keeps them equal). It runs as
# root with the CA directory mounted, so it must not be a floating tag.
CHOWN_IMAGE="${CHOWN_IMAGE:-alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf}"

# grant_container_read lets the image's warden user read the key WITHOUT
# chmod 644. None of it needs sudo:
#   1. POSIX ACL: the owner may grant a named uid read access (setfacl). Success
#      means a container running as uid:gid actually reads the key (rootless
#      Docker, userns-remap and Podman map container uid 100 to a subuid, so the
#      host ACL alone proves nothing). Without docker the ACL is reported unverified.
#   2. A throwaway container chowns the key to the warden uid:gid, keeping 0600
#      (any host user in the docker group can; the host user then no longer reads it).
# SKIP_KEY_GRANT=1 (the e2e lab, which makes its keys world-readable itself) and
# macOS (Docker Desktop's file share hides the problem; a chown would lock the
# user out of their own key) skip it. A failure is a warning, not an error.
GRANT_NOTE=""
container_reads_key() { # 0 read ok, 1 read failed, 2 cannot verify (no docker)
	command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1 || return 2
	docker run --rm --pull missing --network none --user "${WARDEN_UID}:${WARDEN_GID}" \
		-v "$(cd "$OUT_DIR" && pwd):/c:ro" "$CHOWN_IMAGE" head -c1 /c/proxy-ca.key >/dev/null 2>&1
}
grant_container_read() {
	[ -f "$KEY" ] || return 0
	if [ "${SKIP_KEY_GRANT:-}" = 1 ]; then
		return 0
	fi
	if [ "$(uname -s)" = Darwin ]; then
		GRANT_NOTE="key access: skipped on macOS (Docker Desktop's file share already lets the container read it)"
		return 0
	fi
	acl_set=0
	if command -v setfacl >/dev/null 2>&1 && setfacl -m "u:${WARDEN_UID}:r" "$KEY" 2>/dev/null; then
		acl_set=1
		who="$(getent passwd "${WARDEN_UID}" 2>/dev/null | cut -d: -f1 || true)"
		who="uid ${WARDEN_UID}${who:+ ($who)}"
		rc=0
		container_reads_key || rc=$?
		case $rc in
		0)
			GRANT_NOTE="key access: read ACL for ${who}, verified by a container reading it (mode 0600 kept; any host account with that uid can read the key)"
			return 0
			;;
		2)
			GRANT_NOTE="key access: read ACL for ${who}, UNVERIFIED (docker not available to test a container read; any host account with that uid can read the key)"
			return 0
			;;
		esac
	fi
	# The ACL did not give a container access (or there is none): drop it so host
	# uid 100 keeps no useless read grant, then chown through a container.
	[ "$acl_set" = 1 ] && setfacl -x "u:${WARDEN_UID}" "$KEY" 2>/dev/null
	if command -v docker >/dev/null 2>&1 &&
		docker run --rm --pull missing --network none -v "$(cd "$OUT_DIR" && pwd):/c" "$CHOWN_IMAGE" \
			chown "${WARDEN_UID}:${WARDEN_GID}" /c/proxy-ca.key >/dev/null 2>&1; then
		rc=0
		container_reads_key || rc=$?
		if [ "$rc" = 1 ]; then
			echo "warning: $KEY was chowned to ${WARDEN_UID}:${WARDEN_GID} but a container as that user still cannot read it" >&2
			echo "  (SELinux label? add :z to the certs mount, or check the volume's mount options)." >&2
			return 0
		fi
		GRANT_NOTE="key access: chowned to ${WARDEN_UID}:${WARDEN_GID} via docker (mode 0600 kept; you need sudo or docker to read it again)"
		return 0
	fi
	[ "$acl_set" = 1 ] && echo "warning: a container as uid ${WARDEN_UID} could not read $KEY after the ACL (image pull failed, or container uid 100 maps to another host uid: rootless Docker, userns-remap, Podman)." >&2
	echo "warning: could not make $KEY readable by the container user (uid ${WARDEN_UID}); on Linux the" >&2
	echo "  stacks will fail to read it. Fix it without widening access: install 'acl' and run" >&2
	echo "  'setfacl -m u:${WARDEN_UID}:r $KEY', or 'sudo chown ${WARDEN_UID}:${WARDEN_GID} $KEY'." >&2
}

mkdir -p "$OUT_DIR"

if [ -f "$CERT" ] && [ -f "$KEY" ]; then
	echo "cert/key already exist at ${OUT_DIR} — refusing to overwrite."
	echo "delete them first if you intend to regenerate."
	grant_container_read # idempotent: fixes keys generated before the grant existed
	[ -z "$GRANT_NOTE" ] || echo "  $GRANT_NOTE"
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

grant_container_read

echo "generated bake-once proxy CA:"
echo "  cert: $CERT  (distribute to agent trust store)"
echo "  key : $KEY   (proxy-only; gitignored; never commit)"
[ -z "$GRANT_NOTE" ] || echo "  $GRANT_NOTE"
