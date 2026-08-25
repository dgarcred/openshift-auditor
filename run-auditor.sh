#!/usr/bin/env bash
# =============================================================================
# run-auditor.sh — Lanza OpenShift Auditor en un contenedor Podman efímero.
#
# Encapsula todo lo que un bastión RHEL necesita:
#   - Reutiliza tu sesión 'oc login' (kubeconfig) SIN reetiquetar el original.
#   - Maneja SELinux (:Z), proxy corporativo y permisos en rootless.
#   - Monta reports/ del bastión para que el informe persista al morir el contenedor.
#
# Uso:
#   export ANTHROPIC_API_KEY=sk-ant-...      # o ponla en .env
#   ./run-auditor.sh                          # auditoría con valores por defecto
#   ./run-auditor.sh --model claude-opus-4-8  # args extra van directos al auditor
# =============================================================================
set -euo pipefail

IMAGE="${IMAGE:-openshift-auditor:0.2}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPORTS_DIR="${SCRIPT_DIR}/reports"
CONTAINER_SRC="/opt/app-root/src"   # WORKDIR de la imagen UBI

# --- 1) ANTHROPIC_API_KEY (del entorno o del .env local) --------------------
if [[ -z "${ANTHROPIC_API_KEY:-}" && -f "${SCRIPT_DIR}/.env" ]]; then
  ANTHROPIC_API_KEY="$(grep -E '^ANTHROPIC_API_KEY=' "${SCRIPT_DIR}/.env" | tail -n1 | cut -d= -f2- || true)"
  export ANTHROPIC_API_KEY
fi
if [[ -z "${ANTHROPIC_API_KEY:-}" ]]; then
  echo "ERROR: falta ANTHROPIC_API_KEY. Expórtala o ponla en ${SCRIPT_DIR}/.env" >&2
  exit 1
fi

# --- 2) Kubeconfig: sesión activa contra el clúster -------------------------
KCFG="${KUBECONFIG:-$HOME/.kube/config}"
if [[ ! -f "$KCFG" ]]; then
  echo "ERROR: no encuentro kubeconfig en '$KCFG'." >&2
  echo "       Autentícate primero:  oc login https://api.tu-cluster:6443 --token=..." >&2
  exit 1
fi

# Copia efímera: así el bind-mount con :Z reetiqueta la COPIA y no tu
# ~/.kube/config original (evita romper el 'oc' del propio bastión).
TMP_KCFG="$(mktemp)"
cleanup() { rm -f "$TMP_KCFG"; }
trap cleanup EXIT
cp "$KCFG" "$TMP_KCFG"

mkdir -p "$REPORTS_DIR"

# --- 3) Passthrough del proxy corporativo (si está definido) ----------------
# Necesario para alcanzar api.anthropic.com desde una red aislada.
PROXY_ARGS=()
for v in HTTP_PROXY HTTPS_PROXY NO_PROXY http_proxy https_proxy no_proxy; do
  if [[ -n "${!v:-}" ]]; then
    PROXY_ARGS+=(-e "${v}=${!v}")
  fi
done

# --- 4) Ejecutar el contenedor efímero --------------------------------------
# --rm            : el contenedor se elimina al terminar (se "muere solo").
# --user 0        : en rootless, root-dentro-del-contenedor = TU usuario del host
#                   (sin privilegios reales). Garantiza que el informe en reports/
#                   quede con TU propiedad y sea legible/borrable sin sudo, y que
#                   el proceso pueda leer el venv de la imagen. Si tu podman es
#                   rootful (operas como root), el informe queda como root: igual sirve.
# :Z              : reetiqueta los volúmenes para SELinux (enforcing).
# :ro             : el kubeconfig se monta de solo lectura.
echo "▶ Lanzando OpenShift Auditor (imagen: ${IMAGE})..." >&2
exec podman run --rm \
  --user 0 \
  -e ANTHROPIC_API_KEY \
  "${PROXY_ARGS[@]+"${PROXY_ARGS[@]}"}" \
  -e KUBECONFIG="${CONTAINER_SRC}/.kube/config" \
  -v "${TMP_KCFG}:${CONTAINER_SRC}/.kube/config:ro,Z" \
  -v "${REPORTS_DIR}:${CONTAINER_SRC}/reports:Z" \
  "${IMAGE}" "$@"
