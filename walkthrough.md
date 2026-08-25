# Walkthrough: OpenShift Auditor v0.2

Agente inteligente de auditoría **OpenShift Auditor** para clústeres OpenShift 4.16+ (y Kubernetes), siguiendo la arquitectura y filosofía de diseño de **Sophia**. La v0.2 elimina por completo el modo mock, amplía la auditoría (requests/limits profundo, right-sizing por uso real, eficiencia de nodos worker y almacenamiento/PVCs) y guarda los informes en `reports/`.

## Componentes

1. **tools.py**:
   - **Blast-radius cero (Solo Lectura):** Herramientas que inspeccionan el estado del clúster mediante `kubernetes.client` y `CustomObjectsApi` para CRDs de OpenShift (`route.openshift.io`, `config.openshift.io`).
   - **Conexión en vivo obligatoria:** clientes cacheados; sin conectividad real se lanza `RuntimeError`. No hay datos simulados. `preflight()` fuerza el fail-fast de arranque.
   - **9 Herramientas de Auditoría:**
     - `get_cluster_overview`: `ClusterVersion` (updates), `ClusterOperators` (Degraded/Available/Progressing), nodos (presión, Ready, schedulable), capacidad y `allocatable`.
     - `audit_workload_security`: `privileged: true`, `hostPID`/`hostNetwork`/`hostIPC`, `runAsUser: 0`, falta de `readOnlyRootFilesystem`, capacidades añadidas y SA `default` (Deploy/STS/DS).
     - `audit_requests_limits`: ausencia y mala configuración de `requests`/`limits` (`request>limit`, sin memory limit → OOM, CPU limit → throttling, ratios desproporcionados) y QoS.
     - `audit_resource_efficiency`: right-sizing por uso real (`metrics.k8s.io`) vs `requests`, namespaces sin `ResourceQuota`/`LimitRange` y pods `CrashLoopBackOff`/`OOMKilled`.
     - `audit_node_utilization`: nodos worker — `allocatable` vs reservas (`requests`) vs carga real; sobrecompromiso, reservas desperdiciadas, infra-reservas y saturación.
     - `audit_storage_and_pvcs`: PVCs cerca de llenarse (% real vía kubelet Summary API, aviso 75%/90%), `Pending`/`Lost`, huérfanos y PVs `Released`/`Failed`.
     - `audit_resilience_and_probes`: réplica única (SPOF), ausencia de probes y falta de `PodDisruptionBudget`.
     - `audit_routes_and_networking`: rutas sin TLS o con `insecureEdgeTerminationPolicy` permisivo y namespaces sin `NetworkPolicy`.
     - `audit_rbac_hygiene`: bindings con `cluster-admin`/`admin` a SA por defecto o grupos amplios y comodines `*`.

2. **auditor.py**:
   - Prompt de sistema especializado en SRE/DevOps para OpenShift 4.16, cubriendo todos los ejes de auditoría.
   - **Preflight** de conexión real antes del loop agéntico.
   - Loop agéntico interactivo con tool-use y despacho dinámico de herramientas.
   - Parser JSON blindado contra fences markdown.
   - Renderizador de informes Markdown enriquecido con badges (`🔴 CRÍTICA`, `🟠 ALTA`, `🟡 MEDIA`, `🔵 BAJA`), métricas globales y recomendaciones accionables con comandos `oc`; escritura en `reports/`.
   - Flags CLI (`--model`, `--output`).

3. **requirements.txt**: `anthropic>=0.40`, `kubernetes>=28.0.0`, `python-dotenv>=1.0.0`.

4. **.env.example & .gitignore**: plantilla de variables de entorno (sin mock) y exclusión de artefactos generados y entornos virtuales.

5. **README.md**: documentación completa con diagrama de flujo, tabla de las 9 herramientas, permisos mínimos de ClusterRole (incluidos `metrics.k8s.io` y `nodes/proxy`) y roadmap evolutivo.

---

## Verificación y Pruebas Realizadas

- **Compilación de Sintaxis:** validada con `py_compile` en `tools.py` y `auditor.py`.
- **Tests de lógica pura:** parsers de CPU (`100m`, `2`, nanocores/microcores) y memoria (`Ki`/`Mi`/`Gi`), clasificación de QoS (Guaranteed/Burstable/BestEffort) y `_container_res` verificados con valores conocidos.
- **Ausencia de mock:** `grep -ri mock` no devuelve referencias operativas (solo notas que documentan su ausencia deliberada).
- **Preflight sin clúster:** confirmado que `preflight()` lanza `RuntimeError` y que `auditor.py` aborta con mensaje accionable, sin ningún fallback a datos simulados.

```bash
# Para ejecutar en local (requiere sesión activa contra el clúster):
cd openshift-auditor
pip install -r requirements.txt
cp .env.example .env            # colocar ANTHROPIC_API_KEY
oc login https://api.mi-cluster:6443 --token=...
python auditor.py               # informe en reports/informe-openshift-YYYYMMDD-HHMM.md
```
