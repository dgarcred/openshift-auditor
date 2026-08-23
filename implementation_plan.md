# Plan de Implementación: OpenShift Auditor (Agente IA de Auditoría Read-Only)

Creación de un agente inteligente de auditoría para clústeres **OpenShift 4.16+** (y Kubernetes) en el directorio [openshift-auditor](file:///c:/Dev/Projects/DGARCRED/GitHub/openshift-auditor), siguiendo fielmente la arquitectura agéntica, simplicidad y filosofía *blast-radius zero* de [sophia](file:///c:/Dev/Projects/DGARCRED/GitHub/sophia).

## Contexto y Filosofía de Diseño

Al igual que Sophia v0.1:
1. **Blast Radius Cero (Solo Lectura):** El agente únicamente ejecuta consultas de lectura a la API de OpenShift / Kubernetes. No muta ni borra ningún objeto.
2. **Loop Agéntico Autónomo:** Claude (u otro modelo configurado) orquesta y decide qué herramientas invocar en función del contexto y los hallazgos previos, hasta recopilar evidencia concluyente.
3. **Salida Estructurada y Reporte Markdown:** El agente emite un JSON tipado que se renderiza automáticamente en un reporte Markdown profesional (`informe-openshift-YYYYMMDD-HHMM.md`) ordenado por severidad y con evidencias y recomendaciones accionables (`oc` / `kubectl`).
4. **Modo Dry-Run / Mock Integrado:** Permite probar el loop del agente y la generación de reportes incluso cuando no se dispone de conexión en vivo al clúster (ideal para desarrollo local, CI/CD y pruebas sin depender del clúster).

---

## Herramientas de Auditoría (Tools) para OpenShift 4.16

| Herramienta | Categoría | Qué audita |
|---|---|---|
| `get_cluster_overview` | Infraestructura / Salud | Estado de `ClusterOperators` (Degraded / Available), versión de OCP (`ClusterVersion`), estado de nodos (DiskPressure, MemoryPressure, NotReady) y capacidad. |
| `audit_workload_security` | Seguridad | Contenedores `privileged: true`, `hostPID`/`hostNetwork`, `runAsUser: 0` (root), falta de `readOnlyRootFilesystem`, capacidades Linux peligrosas (ej. `SYS_ADMIN`) y uso de ServiceAccounts por defecto. |
| `audit_resource_efficiency` | Recursos / Coste | Workloads sin `requests` o `limits` (riesgo de OOM/ruido), namespaces sin `ResourceQuota` ni `LimitRange`, y pods en estados erróneos (`CrashLoopBackOff`, `Evicted`, `OOMKilled`). |
| `audit_resilience_and_probes` | Resiliencia / HA | Deployments/StatefulSets con réplica única (`replicas: 1`), ausencia de `livenessProbe` / `readinessProbe` / `startupProbe`, y falta de `PodDisruptionBudget` (PDB). |
| `audit_routes_and_networking` | Redes / Exposición | OpenShift Routes (`route.openshift.io/v1`) sin TLS o con políticas inseguras (`insecureEdgeTerminationPolicy`), y Namespaces sin `NetworkPolicy` (tráfico este-oeste desprotegido). |
| `audit_rbac_hygiene` | Seguridad / RBAC | `ClusterRoleBindings` con permisos excesivos (`cluster-admin` o `admin` asignados a ServiceAccounts predeterminadas o grupos genéricos) y roles con verbos comodín (`*`) sobre recursos críticos (`secrets`, `pods/exec`). |

---

## Proposed Changes

### openshift-auditor

#### [NEW] [requirements.txt](file:///c:/Dev/Projects/DGARCRED/GitHub/openshift-auditor/requirements.txt)
- Dependencias mínimas y limpias: `anthropic>=0.40`, `kubernetes>=28.0.0`, `python-dotenv>=1.0.0`.

#### [NEW] [tools.py](file:///c:/Dev/Projects/DGARCRED/GitHub/openshift-auditor/tools.py)
- Conexión a OpenShift/K8s vía `kubernetes.config.load_kube_config()` / `load_incluster_config()` o mock de prueba (cuando `MOCK_CLUSTER=1` o sin cluster disponible).
- Definición de funciones read-only de auditoría.
- Declaración de esquemas `TOOLS` para el modelo y el diccionario de despacho `TOOL_FUNCS`.

#### [NEW] [auditor.py](file:///c:/Dev/Projects/DGARCRED/GitHub/openshift-auditor/auditor.py)
- Prompt de sistema especializado para OpenShift 4.16 (Auditor Senior SRE/DevOps).
- Loop agéntico interactivo con tool-use.
- Parser de JSON blindado contra fences markdown.
- Renderizador de Markdown enriquecido con badges, severidades y comandos de remediación.
- CLI con flags (`--mock`, `--model`, `--output`).

#### [NEW] [.env.example](file:///c:/Dev/Projects/DGARCRED/GitHub/openshift-auditor/.env.example)
- Configuración de `ANTHROPIC_API_KEY`, `OPENSHIFT_AUDITOR_MODEL`, `KUBECONFIG` y `MOCK_CLUSTER`.

#### [NEW] [.gitignore](file:///c:/Dev/Projects/DGARCRED/GitHub/openshift-auditor/.gitignore)
- Ignora `.env`, `.venv`, reportes generados `informe-openshift-*.md`, `__pycache__`.

#### [NEW] [README.md](file:///c:/Dev/Projects/DGARCRED/GitHub/openshift-auditor/README.md)
- Documentación exhaustiva con filosofía DevOps, diagrama del loop agéntico, tabla de tools, guía de puesta en marcha (con y sin clúster mediante mock), permisos necesarios de ServiceAccount/Kubeconfig y roadmap (v0.2 RAG con guías de Red Hat, v0.3 remediación asistida con GitOps/ArgoCD).

---

## User Review Required

> [!NOTE]
> Se incluirá soporte nativo de **Mock / Dry-Run** (`MOCK_CLUSTER=true` o flag `--mock`) con un conjunto de datos realista de un clúster OpenShift 4.16 (operadores, pods con permisos root, deployments sin probes, rutas sin TLS) para que puedas probar la ejecución agéntica completa con Anthropic de inmediato aunque no tengas conexión en vivo al clúster en este momento.

---

## Verification Plan

### Pruebas Automatizadas y de Ejecución
1. **Validación sintáctica y de imports:** Ejecutar `python -m py_compile` sobre `tools.py` y `auditor.py`.
2. **Prueba de Tools en modo Mock:** Verificar que todas las funciones de `tools.py` devuelven estructuras JSON válidas con datos consistentes de OpenShift 4.16.
3. **Prueba del Agente y Renderizado:** Ejecutar `auditor.py --mock` (o validación de renderizado) y comprobar que el archivo `informe-openshift-*.md` se genera con el formato correcto, severidades ordenadas y recomendaciones de DevOps.
