# Walkthrough: OpenShift Auditor v0.1

Se ha implementado con éxito el agente inteligente de auditoría **OpenShift Auditor** en el directorio [openshift-auditor](file:///c:/Dev/Projects/DGARCRED/GitHub/openshift-auditor), siguiendo la arquitectura y filosofía de diseño de [sophia](file:///c:/Dev/Projects/DGARCRED/GitHub/sophia).

## Componentes Creados

1. **[tools.py](file:///c:/Dev/Projects/DGARCRED/GitHub/openshift-auditor/tools.py)**:
   - **Blast-radius cero (Solo Lectura):** Herramientas que inspeccionan el estado del clúster mediante `kubernetes.client` y `CustomObjectsApi` para CRDs de OpenShift (`route.openshift.io`, `config.openshift.io`).
   - **6 Herramientas de Auditoría:**
     - `get_cluster_overview`: Versión de OpenShift 4.16 (`ClusterVersion`), estado de `ClusterOperators` (Degraded/Available/Progressing) y estado de nodos.
     - `audit_workload_security`: Detección de `privileged: true`, `hostPID`/`hostNetwork`, `runAsUser: 0` (root), falta de `readOnlyRootFilesystem` y capacidades añadidas.
     - `audit_resource_efficiency`: Workloads sin `requests`/`limits`, namespaces sin `ResourceQuota`/`LimitRange` y pods con `CrashLoopBackOff` u `OOMKilled`.
     - `audit_resilience_and_probes`: Workloads con réplica única (SPOF), ausencia de `livenessProbe`/`readinessProbe` y falta de `PodDisruptionBudget`.
     - `audit_routes_and_networking`: Rutas OpenShift sin TLS o con `insecureEdgeTerminationPolicy: Allow`, y namespaces sin `NetworkPolicy`.
     - `audit_rbac_hygiene`: Bindings con `cluster-admin`/`admin` asignados a ServiceAccounts por defecto o grupos amplios y comodines `*`.
   - **Motor Mock de Alta Fidelidad:** Permite auditar y generar reportes realistas de un clúster OpenShift 4.16 incluso en modo offline o sin acceso directo (`--mock`).

2. **[auditor.py](file:///c:/Dev/Projects/DGARCRED/GitHub/openshift-auditor/auditor.py)**:
   - Prompt de sistema especializado en SRE/DevOps para OpenShift 4.16.
   - Loop agéntico interactivo con tool-use y despacho dinámico de herramientas.
   - Parser JSON blindado contra fences markdown.
   - Renderizador de informes Markdown enriquecido con badges (`🔴 CRÍTICA`, `🟠 ALTA`, `🟡 MEDIA`, `🔵 BAJA`), métricas globales y recomendaciones accionables con comandos `oc`.
   - Soporte para flags CLI (`--mock`, `--model`, `--output`).

3. **[requirements.txt](file:///c:/Dev/Projects/DGARCRED/GitHub/openshift-auditor/requirements.txt)**:
   - Dependencias esenciales (`anthropic>=0.40`, `kubernetes>=28.0.0`, `python-dotenv>=1.0.0`).

4. **[.env.example](file:///c:/Dev/Projects/DGARCRED/GitHub/openshift-auditor/.env.example) & [.gitignore](file:///c:/Dev/Projects/DGARCRED/GitHub/openshift-auditor/.gitignore)**:
   - Plantilla de variables de entorno y exclusión de artefactos generados y entornos virtuales.

5. **[README.md](file:///c:/Dev/Projects/DGARCRED/GitHub/openshift-auditor/README.md)**:
   - Documentación completa con diagrama de flujo, tabla de herramientas, permisos mínimos de ServiceAccount/ClusterRole en OpenShift y roadmap evolutivo (RAG, GitOps PR Fixer).

---

## Verificación y Pruebas Realizadas

- **Compilación de Sintaxis:** Validada mediante `py_compile` en `tools.py` y `auditor.py`.
- **Ejecución de Tools (Mock / OpenShift 4.16):** Las 6 herramientas fueron ejecutadas con éxito, generando payloads estructurados válidos.
- **Parsing y Renderizado de Markdown:** Comprobado el parser contra bloques ```json y el renderizado Markdown con codificación UTF-8 para consolas de Windows/Linux/macOS.

```bash
# Para ejecutar en local:
cd openshift-auditor
pip install -r requirements.txt
cp .env.example .env # colocar ANTHROPIC_API_KEY
python auditor.py --mock # o directamente python auditor.py cuando tengas acceso al clúster
```
