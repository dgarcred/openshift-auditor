# OpenShift Auditor — Agente Auditor de OpenShift 4.16+ (Read-Only) - OpenShift Auditor v0.2

Agente inteligente de auditoría para **Red Hat OpenShift 4.16+** (y Kubernetes). Diseñado bajo la arquitectura agéntica de **Sophia**, se conecta a tu clúster de OpenShift, **solo lee**, y devuelve un informe estructurado en Markdown con _quick-wins_ y riesgos críticos de seguridad, configuración de requests/limits, eficiencia y right-sizing de recursos, eficiencia de nodos worker, almacenamiento/PVCs, resiliencia, exposición de rutas y RBAC.

**Blast radius cero:** No crea, muta ni elimina ningún recurso en el clúster. Todas las operaciones son `get`/`list`.

**Conexión en vivo obligatoria:** No existe modo mock/offline. Si no hay una sesión válida contra el API server, la ejecución se aborta de forma explícita en el arranque (preflight), en lugar de auditar datos simulados.

---

## Qué audita (Herramientas Read-Only)

| Herramienta | Categoría | Qué busca e inspecciona |
|---|---|---|
| `get_cluster_overview` | Infraestructura / Salud | Versión del clúster (`ClusterVersion`, updates disponibles), estado de `ClusterOperators` (Degraded / Available / Progressing), estado de nodos (presión de disco/memoria/PID, Ready, schedulable), **capacidad y `allocatable`** de CPU/memoria y capacidad agregada de los nodos worker. |
| `audit_workload_security` | Seguridad | Contenedores `privileged: true`, `hostPID`/`hostNetwork`/`hostIPC`, ejecución como root (`runAsUser: 0`), falta de `readOnlyRootFilesystem`, capacidades Linux peligrosas y uso de ServiceAccount `default`. Cubre Deployments, StatefulSets y DaemonSets. |
| `audit_requests_limits` | Recursos / Configuración | **Análisis profundo** de `requests`/`limits`: ausencia, configuraciones inválidas (`request > limit`), **falta de memory limit** (riesgo de OOM del nodo), **CPU limit** (throttling), ratios `limit/request` desproporcionados, y **clasificación de QoS** (Guaranteed/Burstable/BestEffort). |
| `audit_resource_efficiency` | Eficiencia / Coste | **Right-sizing** comparando el uso **REAL** (`metrics.k8s.io`) frente a los `requests` de cada workload (sobre e infra-aprovisionamiento), namespaces sin `ResourceQuota` ni `LimitRange`, y pods en estados erróneos (`CrashLoopBackOff`, `ImagePullBackOff`, `OOMKilled`). |
| `audit_node_utilization` | Eficiencia / Capacidad | Por nodo **worker**: `allocatable` vs **reservas** (`requests`) vs **carga real** (`metrics.k8s.io`). Detecta sobrecompromiso de `limits`, **reservas desperdiciadas** (reservado pero infrautilizado), infra-reservas (uso real por encima de la reserva) y riesgo de nodos no planificables. |
| `audit_storage_and_pvcs` | Almacenamiento | Inventario de PVCs (capacidad, fase, `StorageClass`) y **% de llenado real** vía kubelet Summary API, avisando de los que superan **75% (warning) / 90% (crítico)**; PVCs `Pending`/`Lost`, PVCs huérfanos (Bound sin pod) y PVs `Released`/`Failed`. |
| `audit_resilience_and_probes` | Resiliencia / HA | Deployments con réplica única (`replicas: 1`), ausencia de `livenessProbe` / `readinessProbe` / `startupProbe`, y falta de `PodDisruptionBudget` (PDB). |
| `audit_routes_and_networking` | Redes / Exposición | OpenShift Routes (`route.openshift.io/v1`) sin TLS o con políticas permisivas (`insecureEdgeTerminationPolicy: Allow`), y Namespaces sin `NetworkPolicy` (tráfico este-oeste desprotegido). |
| `audit_rbac_hygiene` | Seguridad / RBAC | `ClusterRoleBindings` con permisos excesivos (`cluster-admin` o `admin` asignados a ServiceAccounts por defecto o grupos amplios) y roles con comodines (`*`) sobre recursos críticos (`secrets`, `pods/exec`). |

> **Métricas y uso real:** el right-sizing, la carga real de nodos y el % de llenado de PVCs dependen de que estén disponibles el **Metrics API** (`metrics.k8s.io`, presente por defecto en OpenShift) y el acceso al **kubelet Summary API** (`nodes/proxy`). Si alguna fuente no está accesible, la herramienta se **degrada limpiamente** y lo indica en una nota, reportando el estado declarado sin inventar cifras.

---

## Cómo funciona (El Loop Agéntico)

```
  Preflight (conexión REAL obligatoria) ──▶ Objetivo ──▶ Claude decide qué herramienta invocar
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
- `tools.py` — Las herramientas de consulta a OpenShift / Kubernetes (el "cuerpo"). Todas read-only y estrictamente en vivo contra el clúster (sin datos simulados).
- `auditor.py` — El loop del agente, el razonamiento y el render del informe final (el "cerebro").

---

## Requisitos

- Python 3.10+ (recomendado Python 3.11+).
- Una clave de API de Anthropic (`ANTHROPIC_API_KEY`).
- Acceso a un clúster OpenShift 4.16+ mediante `oc login` o `KUBECONFIG`. **La sesión debe estar activa**: no hay modo offline.

### Permisos Mínimos Recomendados en OpenShift (Read-Only)

Para ejecutar contra un clúster real con un usuario o ServiceAccount de solo lectura:

```bash
# 1. ClusterRole de solo lectura sobre los recursos que audita el agente
oc create clusterrole openshift-auditor-reader \
  --verb=get,list,watch \
  --resource=nodes,pods,namespaces,resourcequotas,limitranges,networkpolicies,deployments,statefulsets,daemonsets,clusteroperators,clusterversions,routes,clusterroles,clusterrolebindings,rolebindings,poddisruptionbudgets,persistentvolumeclaims,persistentvolumes,storageclasses

# 2. Métricas de uso real (right-sizing, carga de nodos): API group metrics.k8s.io
oc adm policy add-cluster-role-to-user system:aggregated-metrics-reader <tu-usuario>
#   (alternativamente, añade un ClusterRole con get,list sobre nodes/pods en metrics.k8s.io)

# 3. Uso real de PVCs (% de llenado) vía kubelet Summary API: subrecurso nodes/proxy
oc create clusterrole openshift-auditor-nodeproxy \
  --verb=get --resource=nodes/proxy

# 4. Asignar los roles a tu usuario o ServiceAccount
oc create clusterrolebinding openshift-auditor-binding \
  --clusterrole=openshift-auditor-reader --user=<tu-usuario>
oc create clusterrolebinding openshift-auditor-nodeproxy-binding \
  --clusterrole=openshift-auditor-nodeproxy --user=<tu-usuario>
```

> Los permisos 2 y 3 son **opcionales**: sin ellos el agente sigue funcionando, pero omite el uso real (right-sizing, carga de nodos y % de llenado de PVCs) y lo indica en el informe. `nodes/proxy` es un permiso sensible; concédelo solo si necesitas el % de llenado real de los volúmenes.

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

# 4. Autenticarte contra el clúster (sesión activa obligatoria)
oc login https://api.mi-cluster.example.com:6443 --token=...

# 5. Ejecución (usa tu kubeconfig activo)
python auditor.py

# Opcional: ruta de salida personalizada
python auditor.py --output ./reports/auditoria-prod.md
```

Verás en `stderr` la confirmación del preflight (versión del clúster) y las herramientas que el modelo va invocando paso a paso, y en `stdout` el informe completo formateado en Markdown. El informe se guarda automáticamente en la carpeta **`reports/`** como `reports/informe-openshift-YYYYMMDD-HHMM.md`.

---

## Estructura del Informe Generado

El agente emite un informe estructurado como este:

```markdown
# Informe de Auditoría OpenShift — OpenShift Auditor
_Generado: 2026-08-24 13:00 | Modo: Clúster Activo (solo lectura)_

## 1. Estado y Metadatos del Clúster
| Parámetro | Valor |
|---|---|
| **Distribución / Versión** | OpenShift 4.16.8 |
| **Nodos (Totales / Ready)** | 6 / 6 |
| **Operadores Degradados** | 1 (ingress) |
| **PVCs en Riesgo (≥75% llenado)** | 2 |
| **Nodos Sobrecomprometidos** | 1 |
| **Hallazgos Totales** | 7 (🔴 2 Críticos, 🟠 3 Altos, 🟡 2 Medios) |

## 2. Resumen Ejecutivo
El clúster presenta estabilidad a nivel de nodos, pero requiere atención inmediata en el operador de ingress degradado, en un PVC de logs al 92% y en workloads de producción sobre-aprovisionados que desperdician reservas de CPU...

## 3. Hallazgos y Recomendaciones de Remediación
### 1. PVC de logs cerca de saturación (92% de llenado)
**Severidad:** `🔴 CRÍTICA` | **Categoría:** `ALMACENAMIENTO` | **Esfuerzo estimado:** `bajo`
- **Evidencia detectada:** PVC `elasticsearch-data` en `logging` al 92% (46 GiB de 50 GiB).
- **Recomendación DevOps:** Ampliar el PVC (`oc patch pvc ... -p '{"spec":{"resources":{"requests":{"storage":"80Gi"}}}}'`) si la StorageClass permite expansión, o rotar/retener menos índices.
```

---

## Roadmap

| Versión | Alcance | Tecnologías / Valor |
|---|---|---|
| **v0.1** | CLI, 1 agente, auditoría OpenShift 4.16 read-only (con mock de desarrollo) | Tool-use, Structured Output, OpenShift/K8s APIs, Reporte Markdown |
| **v0.2** (actual) | Auditoría exhaustiva 100% en vivo (sin mock): requests/limits profundo, right-sizing por uso real, eficiencia de nodos worker y almacenamiento/PVCs. Reportes en `reports/`. | `metrics.k8s.io`, kubelet Summary API, análisis de QoS y reservas |
| **v0.3** | + RAG con Red Hat OpenShift Security Guide y CIS Benchmarks | pgvector / embeddings, citas a normativas oficiales |
| **v0.4** | + Agente GitOps Fixer (Generación de PRs en ArgoCD/OpenShift GitOps) | Intent-to-PR, validación con Kubeconform/Kyverno |
| **v1.0** | + Modo Operador / CronJob con alertas recurrentes a Slack/Teams | Day-2 Operations, detección continua de drift y postura |
