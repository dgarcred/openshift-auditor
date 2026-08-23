# OpenShift Auditor v0.1 — Agente Auditor de OpenShift 4.16+ (Read-Only)

Agente inteligente de auditoría para **Red Hat OpenShift 4.16+** (y Kubernetes). Diseñado bajo la arquitectura agéntica de **Sophia**, se conecta a tu clúster de OpenShift, **solo lee**, y devuelve un informe estructurado en Markdown con _quick-wins_ y riesgos críticos de seguridad, resiliencia, recursos, exposición de rutas y RBAC.

**Blast radius cero:** No crea, muta ni elimina ningún recurso en el clúster.

---

## Qué audita (Herramientas Read-Only)

| Herramienta | Categoría | Qué busca e inspecciona |
|---|---|---|
| `get_cluster_overview` | Infraestructura / Salud | Versión del clúster (`ClusterVersion`), estado de `ClusterOperators` (Degraded / Available), estado de nodos (presión de disco/memoria/PID, Ready) y capacidad. |
| `audit_workload_security` | Seguridad | Contenedores `privileged: true`, `hostPID`/`hostNetwork`, ejecución como root (`runAsUser: 0`), falta de `readOnlyRootFilesystem`, capacidades peligrosas (`SYS_ADMIN`) y uso de ServiceAccount `default`. |
| `audit_resource_efficiency` | Recursos / Coste | Workloads sin `requests` o `limits` (riesgo de OOM/ruido), namespaces sin `ResourceQuota` ni `LimitRange`, y pods en estados erróneos (`CrashLoopBackOff`, `Evicted`, `OOMKilled`). |
| `audit_resilience_and_probes` | Resiliencia / HA | Deployments/StatefulSets con réplica única (`replicas: 1`), ausencia de `livenessProbe` / `readinessProbe` / `startupProbe`, y falta de `PodDisruptionBudget` (PDB). |
| `audit_routes_and_networking` | Redes / Exposición | OpenShift Routes (`route.openshift.io/v1`) sin TLS o con políticas permisivas (`insecureEdgeTerminationPolicy: Allow`), y Namespaces sin `NetworkPolicy` (tráfico este-oeste desprotegido). |
| `audit_rbac_hygiene` | Seguridad / RBAC | `ClusterRoleBindings` con permisos excesivos (`cluster-admin` o `admin` asignados a ServiceAccounts por defecto o grupos amplios) y roles con comodines (`*`) sobre recursos críticos (`secrets`, `pods/exec`). |

---

## Cómo funciona (El Loop Agéntico)

```
  Objetivo ──▶ Claude decide qué herramienta invocar
                        │
                        ▼
            Ejecutamos la tool (OpenShift / K8s API, solo lectura)
                        │
                        ▼
            Devolvemos el resultado estructurado a Claude
                        │
               ┌────────┴─────────┐
               ▼                  ▼
       ¿Requiere más datos?     Tiene suficiente evidencia
         Vuelve arriba          ──▶ Emite JSON estructurado
                                         │
                                         ▼
                                Renderiza Informe Markdown
```

La arquitectura se divide en dos componentes limpios:
- `tools.py` — Las herramientas de consulta a OpenShift / Kubernetes (el "cuerpo"). Todas read-only, con soporte de datos mock para desarrollo offline.
- `auditor.py` — El loop del agente, el razonamiento y el render del informe final (el "cerebro").

---

## Requisitos

- Python 3.10+ (recomendado Python 3.11+).
- Una clave de API de Anthropic (`ANTHROPIC_API_KEY`).
- Acceso a un clúster OpenShift 4.16+ mediante `oc login` o `KUBECONFIG` (o uso del modo `--mock` si no tienes acceso en vivo).

### Permisos Mínimos Recomendados en OpenShift (Read-Only)

Para ejecutar contra un clúster real con un usuario o ServiceAccount de solo lectura:

```bash
# Crear ClusterRole de solo lectura
oc create clusterrole openshift-auditor-reader \
  --verb=get,list,watch \
  --resource=nodes,pods,namespaces,resourcequotas,limitranges,networkpolicies,deployments,statefulsets,daemonsets,clusteroperators,clusterversions,routes,clusterroles,clusterrolebindings,rolebindings,poddisruptionbudgets

# Asignar a tu usuario o ServiceAccount
oc create clusterrolebinding openshift-auditor-binding \
  --clusterrole=openshift-auditor-reader \
  --user=<tu-usuario>
```

---

## Puesta en Marcha

```bash
cd openshift-auditor

# 1. Crear y activar entorno virtual
python -m venv .venv
# En Linux/macOS:
source .venv/bin/activate
# En Windows:
.venv\Scripts\activate

# 2. Instalar dependencias
pip install -r requirements.txt

# 3. Configurar variables de entorno
cp .env.example .env
# Edita .env y añade tu ANTHROPIC_API_KEY

# 4. Ejecución
# Con clúster real (usa tu kubeconfig activo):
python auditor.py

# O en modo simulado / mock (ideal para pruebas y desarrollo):
python auditor.py --mock
```

Verás en `stderr` las herramientas que el modelo va invocando paso a paso, y en `stdout` el informe completo formateado en Markdown (también guardado automáticamente como `informe-openshift-YYYYMMDD-HHMM.md`).

---

## Estructura del Informe Generado

El agente emite un informe estructurado como este:

```markdown
# Informe de Auditoría OpenShift — OpenShift Auditor v0.1
_Generado: 2026-08-23 02:00 | Modo: Clúster Activo_

## 1. Estado y Metadatos del Clúster
| Parámetro | Valor |
|---|---|
| **Distribución / Versión** | OpenShift 4.16.8 |
| **Nodos (Totales / Ready)** | 6 / 6 |
| **Operadores Degradados** | 1 (ingress) |
| **Hallazgos Totales** | 6 (🔴 2 Críticos, 🟠 2 Altos, 🟡 2 Medios) |

## 2. Resumen Ejecutivo
El clúster presenta estabilidad a nivel de nodos, pero requiere atención inmediata en el operador de ingress degradado y en la postura de seguridad de los workloads en namespaces de producción...

## 3. Hallazgos y Recomendaciones de Remediación
### 1. Workload ejecutándose con privilegios de root y sin filesystem de solo lectura
**Severidad:** `🔴 CRÍTICA` | **Categoría:** `SEGURIDAD` | **Esfuerzo estimado:** `bajo`
- **Evidencia detectada:** Deployment `payment-gateway` en namespace `payment-prod` corre sin `runAsNonRoot: true` y con `readOnlyRootFilesystem: false`.
- **Recomendación DevOps:** Configurar `securityContext.runAsNonRoot: true` y `readOnlyRootFilesystem: true` en el template del Deployment.
```

---

## Roadmap

| Versión | Alcance | Tecnologías / Valor |
|---|---|---|
| **v0.1** | CLI, 1 agente, auditoría OpenShift 4.16 read-only + mock | Tool-use, Structured Output, OpenShift/K8s APIs, Reporte Markdown |
| **v0.2** | + RAG con Red Hat OpenShift Security Guide y CIS Benchmarks | pgvector / embeddings, citas a normativas oficiales |
| **v0.3** | + Agente GitOps Fixer (Generación de PRs en ArgoCD/OpenShift GitOps) | Intent-to-PR, validación con Kubeconform/Kyverno |
| **v1.0** | + Modo Operador / CronJob con alertas recurrentes a Slack/Teams | Day-2 Operations, detección continua de drift y postura |
