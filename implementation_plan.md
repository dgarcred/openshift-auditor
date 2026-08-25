# Plan de Implementación: OpenShift Auditor v0.2 (Agente IA de Auditoría Read-Only)

Agente inteligente de auditoría para clústeres **OpenShift 4.16+** (y Kubernetes), siguiendo la arquitectura agéntica, la simplicidad y la filosofía *blast-radius zero* de **Sophia**.

## Contexto y Filosofía de Diseño

1. **Blast Radius Cero (Solo Lectura):** El agente únicamente ejecuta consultas de lectura (`get`/`list`) a la API de OpenShift / Kubernetes. No muta ni borra ningún objeto.
2. **Loop Agéntico Autónomo:** Claude (u otro modelo configurado) orquesta y decide qué herramientas invocar en función del contexto y los hallazgos previos, hasta recopilar evidencia concluyente.
3. **Salida Estructurada y Reporte Markdown:** El agente emite un JSON tipado que se renderiza automáticamente en un reporte Markdown profesional en la carpeta `reports/` (`reports/informe-openshift-YYYYMMDD-HHMM.md`), ordenado por severidad y con evidencias y recomendaciones accionables (`oc` / `kubectl`).
4. **Conexión en vivo obligatoria (sin mock):** El agente exige una sesión real contra el clúster. Antes del loop agéntico, un **preflight** verifica la conectividad con el API server; si falla, la ejecución se aborta con un mensaje accionable. No existe modo simulado/offline: la auditoría siempre refleja el estado real del clúster.

---

## Herramientas de Auditoría (Tools) para OpenShift 4.16

| Herramienta | Categoría | Qué audita |
|---|---|---|
| `get_cluster_overview` | Infraestructura / Salud | `ClusterOperators` (Degraded/Available/Progressing), versión de OCP (`ClusterVersion`, updates), estado de nodos (DiskPressure/MemoryPressure/PID, Ready, schedulable), capacidad y `allocatable`. |
| `audit_workload_security` | Seguridad | `privileged: true`, `hostPID`/`hostNetwork`/`hostIPC`, `runAsUser: 0`, falta de `readOnlyRootFilesystem`, capacidades Linux peligrosas y ServiceAccounts por defecto (Deploy/STS/DS). |
| `audit_requests_limits` | Recursos / Configuración | Ausencia y mala configuración de `requests`/`limits` (`request>limit`, sin memory limit → OOM, CPU limit → throttling, ratios desproporcionados) y clasificación de QoS. |
| `audit_resource_efficiency` | Eficiencia / Coste | Right-sizing por uso real (`metrics.k8s.io`) vs `requests`, namespaces sin `ResourceQuota`/`LimitRange`, y pods en `CrashLoopBackOff`/`ImagePullBackOff`/`OOMKilled`. |
| `audit_node_utilization` | Eficiencia / Capacidad | Nodos worker: `allocatable` vs reservas (`requests`) vs carga real; sobrecompromiso, reservas desperdiciadas, infra-reservas y saturación. |
| `audit_storage_and_pvcs` | Almacenamiento | PVCs cerca de llenarse (% real vía kubelet Summary API, aviso 75%/90%), PVCs `Pending`/`Lost`, huérfanos y PVs `Released`/`Failed`. |
| `audit_resilience_and_probes` | Resiliencia / HA | Réplica única (`replicas: 1`), ausencia de probes y falta de `PodDisruptionBudget`. |
| `audit_routes_and_networking` | Redes / Exposición | Routes sin TLS o con `insecureEdgeTerminationPolicy` permisivo y Namespaces sin `NetworkPolicy`. |
| `audit_rbac_hygiene` | Seguridad / RBAC | `ClusterRoleBindings` excesivos y roles con comodines (`*`) sobre recursos críticos (`secrets`, `pods/exec`). |

---

## Componentes

### tools.py
- Conexión a OpenShift/K8s vía `kubernetes.config.load_kube_config()` / `load_incluster_config()`, con clientes cacheados. Sin datos simulados: si no hay conectividad, se lanza `RuntimeError`.
- Función `preflight()` para el fail-fast de arranque.
- Helpers de parsing de cantidades (CPU→millicores, memoria→bytes), lectura de `metrics.k8s.io` (nodos/pods) y kubelet Summary API (uso de PVCs), cálculo de QoS y requests efectivos.
- Definición de esquemas `TOOLS` para el modelo y el diccionario de despacho `TOOL_FUNCS` (9 herramientas).

### auditor.py
- Prompt de sistema especializado para OpenShift 4.16 (Auditor Senior SRE/DevOps) con los ejes: seguridad, requests/limits, eficiencia/right-sizing, eficiencia de nodos, almacenamiento, resiliencia, redes y RBAC.
- **Preflight** de conexión real antes del loop agéntico.
- Loop agéntico interactivo con tool-use.
- Parser de JSON blindado contra fences markdown.
- Renderizador de Markdown enriquecido con badges, severidades y comandos de remediación; escritura en `reports/`.
- CLI con flags (`--model`, `--output`).

### .env.example
- Configuración de `ANTHROPIC_API_KEY`, `OPENSHIFT_AUDITOR_MODEL`, `KUBECONFIG` y `KUBE_CONTEXT`.

### README.md
- Documentación con filosofía DevOps, diagrama del loop agéntico, tabla de las 9 tools, guía de puesta en marcha, permisos necesarios (incluidos `metrics.k8s.io` y `nodes/proxy`) y roadmap.

---

## Verification Plan

1. **Validación sintáctica y de imports:** `python -m py_compile tools.py auditor.py`.
2. **Tests de lógica pura:** parsers de CPU/memoria, clasificación de QoS y `_container_res` con valores conocidos.
3. **Preflight sin clúster:** verificar que `preflight()` lanza `RuntimeError` (fail-fast) y que `auditor.py` aborta con mensaje accionable, sin caer en ningún modo simulado.
4. **Ausencia de mock:** `grep -ri mock` no debe devolver referencias operativas (solo notas que documentan su ausencia).
5. **Prueba end-to-end (con clúster real):** ejecutar `python auditor.py` contra un clúster OpenShift 4.16 y comprobar que `reports/informe-openshift-*.md` se genera con formato correcto, severidades ordenadas y recomendaciones DevOps.
