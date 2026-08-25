# =============================================================================
# OpenShift Auditor v0.2 — Imagen de ejecución efímera
#
# Objetivo: encapsular TODAS las dependencias Python dentro de la imagen para no
# instalar nada en el bastión. Cada `podman run` lanza el auditor, genera el
# informe en /opt/app-root/src/reports (montado como volumen al bastión) y muere.
#
# Base UBI9 de Red Hat (sin suscripción, alineada con OpenShift, no-root por
# defecto UID 1001). Para reproducibilidad en producción, fija el digest:
#   FROM registry.access.redhat.com/ubi9/python-312@sha256:<digest>
# =============================================================================
FROM registry.access.redhat.com/ubi9/python-312:latest

LABEL name="openshift-auditor" \
      version="0.2" \
      maintainer="dgarcred" \
      summary="Agente IA de auditoría read-only para OpenShift 4.16+ (ejecución efímera)" \
      io.k8s.description="Ejecuta una auditoría read-only del clúster y emite un informe Markdown en reports/."

# La imagen UBI ya define WORKDIR=/opt/app-root/src, USER 1001 y activa un venv
# vía PATH (/opt/app-root/bin). No hace falta reactivarlo.
#
# PYTHONDONTWRITEBYTECODE: evita que Python intente escribir .pyc en el código
#   (el runtime puede correr con un UID distinto al de build sin permiso de escritura).
# PYTHONUNBUFFERED: logs de progreso del agente en tiempo real por stderr.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# 1) Dependencias primero (capa cacheable e independiente del código).
COPY --chown=1001:0 requirements.txt ./
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

# 2) Solo el código necesario en runtime (el .dockerignore excluye el resto).
COPY --chown=1001:0 tools.py auditor.py ./

# 3) Punto de montaje para los informes (se sobreescribe con un volumen del host).
RUN mkdir -p reports

# Ejecuta el auditor y termina. Los argumentos extra de `podman run` (p. ej.
# --model o --output) se anexan automáticamente a este ENTRYPOINT.
ENTRYPOINT ["python", "auditor.py"]
