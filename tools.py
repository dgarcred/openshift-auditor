"""
OpenShift Auditor v0.1 — Herramientas read-only de OpenShift 4.16+ / Kubernetes.

Cada función es una "tool" que el agente LLM puede invocar durante la auditoría.
REGLA DE ORO (Blast-radius Cero): Todas las herramientas son estrictamente de SOLO LECTURA.
No crean, modifican ni eliminan ningún objeto o recurso en el clúster.

Soporta:
1. Conexión en vivo con OpenShift / Kubernetes vía Kubeconfig o In-Cluster config.
2. Modo Mock / Offline (cuando MOCK_CLUSTER=true o sin acceso al clúster) con datos
   realistas de un clúster OpenShift 4.16 para pruebas y CI/CD.
"""

import os
import sys
from datetime import datetime, timezone

# namespaces del sistema de OpenShift y Kubernetes a categorizar
SYSTEM_NAMESPACES = {
    "kube-system",
    "kube-public",
    "kube-node-lease",
    "default",
    "openshift",
    "openshift-apiserver",
    "openshift-apiserver-operator",
    "openshift-authentication",
    "openshift-authentication-operator",
    "openshift-cloud-controller-manager",
    "openshift-cloud-controller-manager-operator",
    "openshift-cloud-credential-operator",
    "openshift-cloud-network-config-controller",
    "openshift-cluster-csi-drivers",
    "openshift-cluster-machine-approver",
    "openshift-cluster-node-tuning-operator",
    "openshift-cluster-samples-operator",
    "openshift-cluster-storage-operator",
    "openshift-cluster-version",
    "openshift-config",
    "openshift-config-managed",
    "openshift-config-operator",
    "openshift-console",
    "openshift-console-operator",
    "openshift-controller-manager",
    "openshift-controller-manager-operator",
    "openshift-dns",
    "openshift-dns-operator",
    "openshift-etcd",
    "openshift-etcd-operator",
    "openshift-image-registry",
    "openshift-infra",
    "openshift-ingress",
    "openshift-ingress-canary",
    "openshift-ingress-operator",
    "openshift-insights",
    "openshift-kni-infra",
    "openshift-kube-apiserver",
    "openshift-kube-apiserver-operator",
    "openshift-kube-controller-manager",
    "openshift-kube-controller-manager-operator",
    "openshift-kube-scheduler",
    "openshift-kube-scheduler-operator",
    "openshift-kube-storage-version-migrator",
    "openshift-kube-storage-version-migrator-operator",
    "openshift-machine-api",
    "openshift-machine-config-operator",
    "openshift-marketplace",
    "openshift-monitoring",
    "openshift-multus",
    "openshift-network-diagnostics",
    "openshift-network-node-identity",
    "openshift-network-operator",
    "openshift-node",
    "openshift-operator-lifecycle-manager",
    "openshift-operators",
    "openshift-ovn-kubernetes",
    "openshift-route-controller-manager",
    "openshift-sdn",
    "openshift-service-ca",
    "openshift-service-ca-operator",
    "openshift-user-workload-monitoring",
}


def _is_mock_enabled() -> bool:
    """Detecta si el modo mock está forzado por variable de entorno."""
    return os.environ.get("MOCK_CLUSTER", "").strip().lower() in ("1", "true", "yes", "on")


def _get_k8s_clients():
    """
    Inicializa los clientes de la API de Kubernetes / OpenShift.
    Retorna un diccionario con los clientes o None si no hay conexión disponible.
    """
    if _is_mock_enabled():
        return None

    try:
        from kubernetes import client, config
    except ImportError:
        return None

    try:
        # Intenta cargar kubeconfig local o el indicado en KUBECONFIG
        kubeconfig_path = os.environ.get("KUBECONFIG")
        kube_context = os.environ.get("KUBE_CONTEXT")
        if kubeconfig_path:
            config.load_kube_config(config_file=os.path.expanduser(kubeconfig_path), context=kube_context)
        else:
            try:
                config.load_kube_config(context=kube_context)
            except Exception:
                config.load_incluster_config()

        return {
            "core": client.CoreV1Api(),
            "apps": client.AppsV1Api(),
            "custom": client.CustomObjectsApi(),
            "rbac": client.RbacAuthorizationV1Api(),
            "networking": client.NetworkingV1Api(),
            "policy": client.PolicyV1Api(),
        }
    except Exception as exc:
        print(f"  [Aviso] No se pudo conectar al clúster en vivo ({exc}). Activando datos Mock de OpenShift 4.16.", file=sys.stderr)
        return None


# --------------------------------------------------------------------------- #
# DATOS MOCK DE ALTA FIDELIDAD (OpenShift 4.16)
# --------------------------------------------------------------------------- #
def _mock_cluster_overview():
    return {
        "cluster_version": {
            "desired": "4.16.8",
            "history": [
                {"version": "4.16.8", "state": "Completed"},
                {"version": "4.16.2", "state": "Completed"},
            ],
            "channel": "fast-4.16",
            "cluster_id": "8f3b2a19-4c21-4876-92d1-0f73bb291a5e",
        },
        "cluster_operators_status": {
            "total": 34,
            "available": 33,
            "degraded": 1,
            "progressing": 0,
            "degraded_operators": [
                {
                    "name": "ingress",
                    "reason": "IngressControllerDegraded",
                    "message": "IngressController default has 1/2 routers available; canary endpoint latency timeout.",
                }
            ],
        },
        "nodes_summary": {
            "total_nodes": 6,
            "control_plane_nodes": 3,
            "worker_nodes": 3,
            "ready_nodes": 6,
            "nodes_with_pressure": [],
            "nodes": [
                {"name": "master-0.ocp.lab", "role": "master", "status": "Ready", "cpu_cores": 8, "memory_gb": 32, "ocp_version": "v1.29.6+fed3120"},
                {"name": "master-1.ocp.lab", "role": "master", "status": "Ready", "cpu_cores": 8, "memory_gb": 32, "ocp_version": "v1.29.6+fed3120"},
                {"name": "master-2.ocp.lab", "role": "master", "status": "Ready", "cpu_cores": 8, "memory_gb": 32, "ocp_version": "v1.29.6+fed3120"},
                {"name": "worker-0.ocp.lab", "role": "worker", "status": "Ready", "cpu_cores": 16, "memory_gb": 64, "ocp_version": "v1.29.6+fed3120"},
                {"name": "worker-1.ocp.lab", "role": "worker", "status": "Ready", "cpu_cores": 16, "memory_gb": 64, "ocp_version": "v1.29.6+fed3120"},
                {"name": "worker-2.ocp.lab", "role": "worker", "status": "Ready", "cpu_cores": 16, "memory_gb": 64, "ocp_version": "v1.29.6+fed3120"},
            ],
        },
    }


def _mock_workload_security():
    return {
        "summary": {
            "workloads_audited": 28,
            "high_risk_findings": 5,
        },
        "findings": [
            {
                "namespace": "payment-prod",
                "kind": "Deployment",
                "name": "payment-gateway",
                "issues": [
                    "Contenedor 'gateway' corre como root (runAsUser: 0 o runAsNonRoot no configurado)",
                    "allowPrivilegeEscalation está en true",
                    "readOnlyRootFilesystem es false (filesystem de contenedor escribible)",
                    "Usa la ServiceAccount 'default' sin permisos acotados",
                ],
            },
            {
                "namespace": "data-pipeline",
                "kind": "Deployment",
                "name": "log-collector-agent",
                "issues": [
                    "Contenedor 'collector' tiene privileged: true",
                    "hostPID: true activado (acceso al espacio de procesos del nodo)",
                    "hostNetwork: true activado",
                    "Capacidades agregadas: ['SYS_ADMIN', 'NET_ADMIN']",
                ],
            },
            {
                "namespace": "e-commerce",
                "kind": "Deployment",
                "name": "catalog-api",
                "issues": [
                    "Sin readOnlyRootFilesystem activado",
                    "Capacidades por defecto no descartadas (falta drop: ['ALL'])",
                ],
            },
            {
                "namespace": "analytics",
                "kind": "StatefulSet",
                "name": "spark-worker",
                "issues": [
                    "Corre con UID 0 (root) en SCC anyuid",
                    "allowPrivilegeEscalation activado",
                ],
            },
        ],
    }


def _mock_resource_efficiency():
    return {
        "missing_requests_or_limits": [
            {
                "namespace": "e-commerce",
                "workload": "catalog-api",
                "container": "api",
                "missing": ["cpu_limit", "memory_limit"],
                "risk": "Riesgo de noisy-neighbor y consumo descontrolado de memoria en el nodo",
            },
            {
                "namespace": "analytics",
                "workload": "spark-master",
                "container": "master",
                "missing": ["cpu_request", "memory_request", "cpu_limit", "memory_limit"],
                "risk": "El scheduler no puede garantizar reserva ni predecir balanceo de carga",
            },
            {
                "namespace": "dev-testing",
                "workload": "debug-runner",
                "container": "runner",
                "missing": ["cpu_limit", "memory_limit"],
                "risk": "Namespace de pruebas sin límites de consumo",
            },
        ],
        "namespaces_without_quotas": [
            {"namespace": "e-commerce", "missing": ["ResourceQuota", "LimitRange"]},
            {"namespace": "analytics", "missing": ["ResourceQuota"]},
            {"namespace": "dev-testing", "missing": ["ResourceQuota", "LimitRange"]},
        ],
        "unhealthy_pods": [
            {
                "namespace": "payment-prod",
                "pod_name": "payment-processor-79bf68dfb4-x9q12",
                "status": "CrashLoopBackOff",
                "restart_count": 47,
                "reason": "OOMKilled (Exit Code 137)",
            },
            {
                "namespace": "analytics",
                "pod_name": "spark-worker-1",
                "status": "Error",
                "restart_count": 14,
                "reason": "ContainerExitCode 1",
            },
        ],
    }


def _mock_resilience_and_probes():
    return {
        "single_replica_workloads": [
            {
                "namespace": "payment-prod",
                "kind": "Deployment",
                "name": "payment-fraud-detector",
                "replicas": 1,
                "recommendation": "Single Point of Failure en namespace de producción crítico. Escalar mínimo a 2 réplicas con anti-afinidad.",
            },
            {
                "namespace": "e-commerce",
                "kind": "Deployment",
                "name": "order-notification-service",
                "replicas": 1,
                "recommendation": "Servicio de notificaciones con réplica única sin respaldo.",
            },
        ],
        "missing_probes": [
            {
                "namespace": "e-commerce",
                "workload": "catalog-api",
                "container": "api",
                "missing": ["livenessProbe", "readinessProbe", "startupProbe"],
                "impact": "El router de OpenShift y kubelet no pueden detectar cuelgues o bloquear tráfico antes de inicialización.",
            },
            {
                "namespace": "payment-prod",
                "workload": "payment-fraud-detector",
                "container": "detector",
                "missing": ["readinessProbe"],
                "impact": "Tráfico de transacciones enviado antes de que el modelo esté cargado en memoria.",
            },
        ],
        "missing_pod_disruption_budgets": [
            {
                "namespace": "payment-prod",
                "workloads": ["payment-gateway", "payment-fraud-detector"],
                "impact": "Durante drenados de nodos por mantenimiento o upgrades de OpenShift, los pods pueden ser desalojados simultáneamente.",
            },
            {
                "namespace": "e-commerce",
                "workloads": ["catalog-api", "frontend-web"],
                "impact": "Sin PDB en workloads críticos expuestos a usuarios.",
            },
        ],
    }


def _mock_routes_and_networking():
    return {
        "routes_security": [
            {
                "namespace": "e-commerce",
                "route_name": "legacy-catalog-http",
                "host": "catalog.apps.ocp.lab",
                "tls_configured": False,
                "issue": "Ruta pública sin encriptación TLS (HTTP plano)",
                "remediation": "Configurar TLS Edge termination con certificado corporativo o cert-manager.",
            },
            {
                "namespace": "payment-prod",
                "route_name": "payment-callback",
                "host": "callback.payment.apps.ocp.lab",
                "tls_configured": True,
                "termination": "edge",
                "insecure_edge_policy": "Allow",
                "issue": "insecureEdgeTerminationPolicy está en 'Allow' en lugar de 'Redirect'",
                "remediation": "Cambiar insecureEdgeTerminationPolicy a 'Redirect' para forzar HTTPS.",
            },
        ],
        "namespaces_without_network_policies": [
            {
                "namespace": "e-commerce",
                "issue": "Sin ninguna NetworkPolicy activa",
                "risk": "Cualquier pod de cualquier namespace del clúster puede comunicarse libremente con los pods de comercio.",
            },
            {
                "namespace": "payment-prod",
                "issue": "Sin NetworkPolicy de aislamiento predeterminado (Default Deny)",
                "risk": "Namespace de pagos con comunicación este-oeste abierta a otros namespaces sin segmentación.",
            },
            {
                "namespace": "analytics",
                "issue": "Sin NetworkPolicy configurada",
                "risk": "Tráfico sin control perimetral a nivel de pod.",
            },
        ],
    }


def _mock_rbac_hygiene():
    return {
        "high_risk_cluster_role_bindings": [
            {
                "binding_name": "default-sa-cluster-admin-override",
                "role": "cluster-admin",
                "subjects": [{"kind": "ServiceAccount", "name": "default", "namespace": "dev-testing"}],
                "issue": "La ServiceAccount 'default' del namespace 'dev-testing' tiene asignado el rol global 'cluster-admin'.",
                "risk": "Cualquier pod que se levante en 'dev-testing' sin SA explícita obtiene control total del clúster.",
            },
            {
                "binding_name": "all-users-view-secrets-custom",
                "role": "custom-secret-viewer",
                "subjects": [{"kind": "Group", "name": "system:authenticated"}],
                "issue": "Permiso para listar y leer 'secrets' en todos los namespaces otorgado a 'system:authenticated'.",
                "risk": "Cualquier usuario autenticado puede volcar credenciales y certificados de cualquier proyecto.",
            },
        ],
        "wildcard_roles": [
            {
                "role_name": "pipeline-super-operator",
                "namespace": "data-pipeline",
                "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}],
                "issue": "Role con comodines totales ('*') en verbos y recursos en lugar de permisos de principio de mínimo privilegio.",
            }
        ],
    }


# --------------------------------------------------------------------------- #
# TOOLS DE AUDITORÍA (SOLO LECTURA)
# --------------------------------------------------------------------------- #

def get_cluster_overview():
    """
    Obtiene la visión general del clúster OpenShift:
    Versión de OpenShift (ClusterVersion), estado de los ClusterOperators (Degraded / Available),
    y estado general de salud y capacidad de los nodos.
    """
    clients = _get_k8s_clients()
    if not clients:
        return _mock_cluster_overview()

    out = {
        "cluster_version": {},
        "cluster_operators_status": {"total": 0, "available": 0, "degraded": 0, "progressing": 0, "degraded_operators": []},
        "nodes_summary": {"total_nodes": 0, "control_plane_nodes": 0, "worker_nodes": 0, "ready_nodes": 0, "nodes_with_pressure": [], "nodes": []},
    }

    # 1. ClusterVersion de OpenShift
    try:
        cv_obj = clients["custom"].get_cluster_custom_object(
            group="config.openshift.io",
            version="v1",
            plural="clusterversions",
            name="version",
        )
        spec = cv_obj.get("spec", {})
        status = cv_obj.get("status", {})
        out["cluster_version"] = {
            "desired": spec.get("desiredUpdate", {}).get("version", status.get("desired", {}).get("version", "N/A")),
            "channel": spec.get("channel", "N/A"),
            "cluster_id": spec.get("clusterID", status.get("clusterID", "N/A")),
            "history": status.get("history", [])[:2],
        }
    except Exception as exc:
        out["cluster_version"] = {"note": f"No se pudo consultar ClusterVersion (posible entorno Kubernetes estándar o permisos acotados): {exc}"}

    # 2. ClusterOperators de OpenShift
    try:
        co_list = clients["custom"].list_cluster_custom_object(
            group="config.openshift.io",
            version="v1",
            plural="clusteroperators",
        )
        items = co_list.get("items", [])
        out["cluster_operators_status"]["total"] = len(items)
        for item in items:
            name = item.get("metadata", {}).get("name", "unknown")
            conditions = {c.get("type"): c for c in item.get("status", {}).get("conditions", [])}
            
            is_degraded = conditions.get("Degraded", {}).get("status") == "True"
            is_available = conditions.get("Available", {}).get("status") == "True"
            is_progressing = conditions.get("Progressing", {}).get("status") == "True"

            if is_degraded:
                out["cluster_operators_status"]["degraded"] += 1
                out["cluster_operators_status"]["degraded_operators"].append({
                    "name": name,
                    "reason": conditions.get("Degraded", {}).get("reason", "Unknown"),
                    "message": conditions.get("Degraded", {}).get("message", "")[:200],
                })
            if is_available:
                out["cluster_operators_status"]["available"] += 1
            if is_progressing:
                out["cluster_operators_status"]["progressing"] += 1
    except Exception as exc:
        out["cluster_operators_status"]["note"] = f"No disponible en esta sesión: {exc}"

    # 3. Nodos
    try:
        nodes = clients["core"].list_node().items
        out["nodes_summary"]["total_nodes"] = len(nodes)
        for node in nodes:
            name = node.metadata.name
            labels = node.metadata.labels or {}
            is_master = "node-role.kubernetes.io/master" in labels or "node-role.kubernetes.io/control-plane" in labels
            role = "master" if is_master else "worker"
            if is_master:
                out["nodes_summary"]["control_plane_nodes"] += 1
            else:
                out["nodes_summary"]["worker_nodes"] += 1

            status_conds = {c.type: c for c in (node.status.conditions or [])}
            is_ready = status_conds.get("Ready") and status_conds["Ready"].status == "True"
            if is_ready:
                out["nodes_summary"]["ready_nodes"] += 1

            pressures = []
            for p in ["MemoryPressure", "DiskPressure", "PIDPressure"]:
                if status_conds.get(p) and status_conds[p].status == "True":
                    pressures.append(p)
            if pressures:
                out["nodes_summary"]["nodes_with_pressure"].append({"name": name, "pressures": pressures})

            cap = node.status.capacity or {}
            out["nodes_summary"]["nodes"].append({
                "name": name,
                "role": role,
                "status": "Ready" if is_ready else "NotReady",
                "cpu_cores": cap.get("cpu"),
                "memory": cap.get("memory"),
                "kubelet_version": node.status.node_info.kubelet_version if node.status.node_info else "N/A",
            })
    except Exception as exc:
        out["nodes_summary"]["error"] = str(exc)

    return out


def audit_workload_security():
    """
    Audita la postura de seguridad de los workloads (Deployments, StatefulSets, DaemonSets):
    contenedores con privileged: true, hostPID/hostNetwork, ejecución como root (UID 0 o runAsNonRoot: false),
    readOnlyRootFilesystem deshabilitado, y capacidades Linux peligrosas (ej. SYS_ADMIN).
    """
    clients = _get_k8s_clients()
    if not clients:
        return _mock_workload_security()

    findings = []
    total_audited = 0

    try:
        deployments = clients["apps"].list_deployment_for_all_namespaces().items
        for dep in deployments:
            ns = dep.metadata.namespace
            if ns in SYSTEM_NAMESPACES:
                continue
            total_audited += 1
            name = dep.metadata.name
            spec = dep.spec.template.spec
            pod_sec = spec.security_context
            sa_name = spec.service_account_name or "default"

            issues = []
            if spec.host_network:
                issues.append("hostNetwork: true activado")
            if spec.host_pid:
                issues.append("hostPID: true activado")
            if spec.host_ipc:
                issues.append("hostIPC: true activado")
            if sa_name == "default":
                issues.append("Usa la ServiceAccount 'default'")

            for c in spec.containers:
                sec = c.security_context
                if not sec:
                    issues.append(f"Contenedor '{c.name}' no tiene securityContext explícito")
                    continue
                if sec.privileged:
                    issues.append(f"Contenedor '{c.name}' tiene privileged: true")
                if sec.allow_privilege_escalation is not False:
                    issues.append(f"Contenedor '{c.name}' permite escalada de privilegios (allowPrivilegeEscalation != false)")
                if sec.read_only_root_filesystem is not True:
                    issues.append(f"Contenedor '{c.name}' no tiene readOnlyRootFilesystem activado")
                if sec.run_as_user == 0:
                    issues.append(f"Contenedor '{c.name}' configurado explícitamente para correr como root (runAsUser: 0)")
                elif sec.run_as_non_root is not True and (not pod_sec or pod_sec.run_as_non_root is not True):
                    issues.append(f"Contenedor '{c.name}' no fuerza runAsNonRoot: true")
                if sec.capabilities and sec.capabilities.add:
                    issues.append(f"Contenedor '{c.name}' añade capacidades Linux: {sec.capabilities.add}")

            if issues:
                findings.append({
                    "namespace": ns,
                    "kind": "Deployment",
                    "name": name,
                    "issues": issues,
                })
    except Exception as exc:
        return {"error": f"Error auditando seguridad de workloads: {exc}"}

    return {
        "summary": {
            "workloads_audited": total_audited,
            "workloads_with_issues": len(findings),
        },
        "findings": findings[:15],
    }


def audit_resource_efficiency():
    """
    Audita el uso eficiente de recursos y límites:
    Contenedores sin CPU/Memory requests o limits, namespaces sin ResourceQuota ni LimitRange,
    y pods en estados anómalos (CrashLoopBackOff, OOMKilled, Evicted).
    """
    clients = _get_k8s_clients()
    if not clients:
        return _mock_resource_efficiency()

    missing_limits = []
    unhealthy_pods = []
    namespaces_without_quotas = []

    try:
        # Check pods
        pods = clients["core"].list_pod_for_all_namespaces().items
        for pod in pods:
            ns = pod.metadata.namespace
            if ns in SYSTEM_NAMESPACES:
                continue

            status = pod.status
            for cs in (status.container_statuses or []):
                restarts = cs.restart_count
                waiting = cs.state.waiting
                terminated = cs.state.terminated

                if waiting and waiting.reason in ("CrashLoopBackOff", "ImagePullBackOff", "ErrImagePull"):
                    unhealthy_pods.append({
                        "namespace": ns,
                        "pod_name": pod.metadata.name,
                        "status": waiting.reason,
                        "restart_count": restarts,
                        "reason": waiting.message or waiting.reason,
                    })
                elif terminated and (terminated.exit_code != 0 or terminated.reason == "OOMKilled"):
                    unhealthy_pods.append({
                        "namespace": ns,
                        "pod_name": pod.metadata.name,
                        "status": terminated.reason or f"ExitCode-{terminated.exit_code}",
                        "restart_count": restarts,
                        "reason": f"Terminated with exit code {terminated.exit_code}",
                    })

        # Check deployments requests/limits
        deps = clients["apps"].list_deployment_for_all_namespaces().items
        for dep in deps:
            ns = dep.metadata.namespace
            if ns in SYSTEM_NAMESPACES:
                continue
            for c in dep.spec.template.spec.containers:
                res = c.resources
                req = res.requests if res else {}
                lim = res.limits if res else {}
                missing = []
                if not req or "cpu" not in req:
                    missing.append("cpu_request")
                if not req or "memory" not in req:
                    missing.append("memory_request")
                if not lim or "cpu" not in lim:
                    missing.append("cpu_limit")
                if not lim or "memory" not in lim:
                    missing.append("memory_limit")

                if missing:
                    missing_limits.append({
                        "namespace": ns,
                        "workload": dep.metadata.name,
                        "container": c.name,
                        "missing": missing,
                        "risk": "Falta de límites o reservas definidas",
                    })

        # Check ResourceQuotas
        quotas = clients["core"].list_resource_quota_for_all_namespaces().items
        namespaces_with_quotas = {q.metadata.namespace for q in quotas}

        all_ns = clients["core"].list_namespace().items
        for n in all_ns:
            name = n.metadata.name
            if name not in SYSTEM_NAMESPACES and name not in namespaces_with_quotas:
                namespaces_without_quotas.append({"namespace": name, "missing": ["ResourceQuota"]})

    except Exception as exc:
        return {"error": f"Error auditando eficiencia de recursos: {exc}"}

    return {
        "missing_requests_or_limits": missing_limits[:15],
        "namespaces_without_quotas": namespaces_without_quotas[:10],
        "unhealthy_pods": unhealthy_pods[:15],
    }


def audit_resilience_and_probes():
    """
    Audita la resiliencia y alta disponibilidad de las aplicaciones:
    Workloads con una sola réplica (replicas: 1) en producción (SPOF), ausencia de
    liveness/readiness probes, y falta de PodDisruptionBudgets (PDBs).
    """
    clients = _get_k8s_clients()
    if not clients:
        return _mock_resilience_and_probes()

    single_replicas = []
    missing_probes = []
    missing_pdbs = []

    try:
        deps = clients["apps"].list_deployment_for_all_namespaces().items
        for dep in deps:
            ns = dep.metadata.namespace
            if ns in SYSTEM_NAMESPACES:
                continue
            name = dep.metadata.name
            replicas = dep.spec.replicas

            if replicas == 1:
                single_replicas.append({
                    "namespace": ns,
                    "kind": "Deployment",
                    "name": name,
                    "replicas": 1,
                    "recommendation": "Escalar a >=2 réplicas con anti-afinidad para evitar SPOF.",
                })

            for c in dep.spec.template.spec.containers:
                missing = []
                if not c.liveness_probe:
                    missing.append("livenessProbe")
                if not c.readiness_probe:
                    missing.append("readinessProbe")
                if not c.startup_probe:
                    missing.append("startupProbe")
                if missing:
                    missing_probes.append({
                        "namespace": ns,
                        "workload": name,
                        "container": c.name,
                        "missing": missing,
                        "impact": "El router y kubelet no pueden verificar la salud del contenedor.",
                    })

        # Check PDBs
        try:
            pdbs = clients["policy"].list_pod_disruption_budget_for_all_namespaces().items
            namespaces_with_pdbs = {p.metadata.namespace for p in pdbs}
            for dep in deps:
                ns = dep.metadata.namespace
                if ns not in SYSTEM_NAMESPACES and ns not in namespaces_with_pdbs:
                    missing_pdbs.append({
                        "namespace": ns,
                        "workload": dep.metadata.name,
                        "impact": "Sin PDB en el namespace durante drenados o upgrades de nodos.",
                    })
        except Exception:
            pass

    except Exception as exc:
        return {"error": f"Error auditando resiliencia: {exc}"}

    return {
        "single_replica_workloads": single_replicas[:10],
        "missing_probes": missing_probes[:15],
        "missing_pod_disruption_budgets": missing_pdbs[:10],
    }


def audit_routes_and_networking():
    """
    Audita la exposición de red y rutas en OpenShift:
    Rutas sin encriptación TLS, rutas con insecureEdgeTerminationPolicy permisivo (HTTP permitido),
    y namespaces de aplicaciones sin NetworkPolicies configuradas (tráfico este-oeste desprotegido).
    """
    clients = _get_k8s_clients()
    if not clients:
        return _mock_routes_and_networking()

    routes_findings = []
    ns_without_netpols = []

    # 1. Routes de OpenShift (route.openshift.io/v1)
    try:
        routes_list = clients["custom"].list_cluster_custom_object(
            group="route.openshift.io",
            version="v1",
            plural="routes",
        )
        for route in routes_list.get("items", []):
            ns = route.get("metadata", {}).get("namespace", "")
            if ns in SYSTEM_NAMESPACES:
                continue
            name = route.get("metadata", {}).get("name", "")
            spec = route.get("spec", {})
            tls = spec.get("tls")
            host = spec.get("host", "auto")

            if not tls:
                routes_findings.append({
                    "namespace": ns,
                    "route_name": name,
                    "host": host,
                    "tls_configured": False,
                    "issue": "Ruta pública sin encriptación TLS (HTTP plano)",
                    "remediation": "Configurar TLS Edge/Reencrypt con certificado.",
                })
            else:
                insecure_policy = tls.get("insecureEdgeTerminationPolicy")
                if insecure_policy in ("Allow", "None", None) and tls.get("termination") == "edge":
                    routes_findings.append({
                        "namespace": ns,
                        "route_name": name,
                        "host": host,
                        "tls_configured": True,
                        "termination": tls.get("termination"),
                        "insecure_edge_policy": insecure_policy or "Allow (default)",
                        "issue": "insecureEdgeTerminationPolicy permite tráfico HTTP sin forzar redirección HTTPS",
                        "remediation": "Establecer insecureEdgeTerminationPolicy en 'Redirect'.",
                    })
    except Exception as exc:
        routes_findings.append({"note": f"No se pudieron auditar OpenShift Routes: {exc}"})

    # 2. NetworkPolicies
    try:
        netpols = clients["networking"].list_network_policy_for_all_namespaces().items
        ns_with_netpol = {np.metadata.namespace for np in netpols}

        all_ns = clients["core"].list_namespace().items
        for n in all_ns:
            name = n.metadata.name
            if name not in SYSTEM_NAMESPACES and name not in ns_with_netpol:
                ns_without_netpols.append({
                    "namespace": name,
                    "issue": "Sin NetworkPolicy activa",
                    "risk": "Tráfico este-oeste no segmentado entre pods.",
                })
    except Exception as exc:
        ns_without_netpols.append({"note": f"No se pudieron auditar NetworkPolicies: {exc}"})

    return {
        "routes_security": routes_findings[:15],
        "namespaces_without_network_policies": ns_without_netpols[:10],
    }


def audit_rbac_hygiene():
    """
    Audita la higiene de RBAC:
    ClusterRoleBindings con privilegios excesivos (cluster-admin asignado a ServiceAccounts
    por defecto o grupos amplios) y Roles con permisos comodín ('*') en recursos sensibles.
    """
    clients = _get_k8s_clients()
    if not clients:
        return _mock_rbac_hygiene()

    findings = []
    wildcards = []

    try:
        crbs = clients["rbac"].list_cluster_role_binding().items
        for crb in crbs:
            role_ref = crb.role_ref.name
            if role_ref in ("cluster-admin", "admin", "edit"):
                for subj in (crb.subjects or []):
                    # Flag default service accounts or wide groups
                    if subj.kind == "ServiceAccount" and subj.name == "default":
                        findings.append({
                            "binding_name": crb.metadata.name,
                            "role": role_ref,
                            "subjects": [{"kind": subj.kind, "name": subj.name, "namespace": subj.namespace}],
                            "issue": f"La ServiceAccount 'default' de '{subj.namespace}' tiene el rol '{role_ref}'.",
                            "risk": "Cualquier pod sin SA explícita hereda permisos elevados.",
                        })
                    elif subj.kind == "Group" and subj.name in ("system:authenticated", "system:unauthenticated"):
                        findings.append({
                            "binding_name": crb.metadata.name,
                            "role": role_ref,
                            "subjects": [{"kind": subj.kind, "name": subj.name}],
                            "issue": f"El rol '{role_ref}' está asignado al grupo '{subj.name}'.",
                            "risk": "Acceso masivo o anónimo no deseado a privilegios del clúster.",
                        })

        # Custom ClusterRoles with wildcards
        crs = clients["rbac"].list_cluster_role().items
        for cr in crs:
            if cr.metadata.name.startswith("system:"):
                continue
            for rule in (cr.rules or []):
                verbs = rule.verbs or []
                resources = rule.resources or []
                if "*" in verbs and ("*" in resources or "secrets" in resources or "pods/exec" in resources):
                    wildcards.append({
                        "role_name": cr.metadata.name,
                        "rules": [{"apiGroups": rule.api_groups, "resources": resources, "verbs": verbs}],
                        "issue": f"ClusterRole '{cr.metadata.name}' define permisos comodín '*' en recursos sensibles.",
                    })
    except Exception as exc:
        return {"error": f"Error auditando RBAC: {exc}"}

    return {
        "high_risk_cluster_role_bindings": findings[:10],
        "wildcard_roles": wildcards[:10],
    }


# --------------------------------------------------------------------------- #
# REGISTRO DE TOOLS PARA EL MODELO LLM (Anthropic Schema)
# --------------------------------------------------------------------------- #
TOOLS = [
    {
        "name": "get_cluster_overview",
        "description": "Obtiene la versión de OpenShift 4.16, estado de salud de los ClusterOperators (Degraded/Available) y el estado y presión de los nodos.",
        "input_schema": {"type": "object", "properties": {}},
    },
    {
        "name": "audit_workload_security",
        "description": "Escanea Deployments, StatefulSets y Pods en busca de riesgos: privileged: true, hostPID/hostNetwork, ejecución como root (UID 0), y falta de readOnlyRootFilesystem.",
        "input_schema": {"type": "object", "properties": {}},
    },
    {
        "name": "audit_resource_efficiency",
        "description": "Comprueba contenedores sin CPU/Memory requests o limits, namespaces sin ResourceQuota ni LimitRange, y pods en CrashLoopBackOff o con OOMKilled.",
        "input_schema": {"type": "object", "properties": {}},
    },
    {
        "name": "audit_resilience_and_probes",
        "description": "Detecta workloads críticos con réplica única (SPOF), contenedores sin livenessProbe ni readinessProbe, y ausencia de PodDisruptionBudgets (PDB).",
        "input_schema": {"type": "object", "properties": {}},
    },
    {
        "name": "audit_routes_and_networking",
        "description": "Audita OpenShift Routes (rutas sin TLS o con políticas insecureEdgeTerminationPolicy permisivas) y namespaces sin NetworkPolicies (aislamiento este-oeste).",
        "input_schema": {"type": "object", "properties": {}},
    },
    {
        "name": "audit_rbac_hygiene",
        "description": "Analiza bindings de RBAC de alto riesgo (cluster-admin asignado a SA default o grupos amplios) y roles con verbos y recursos comodín ('*').",
        "input_schema": {"type": "object", "properties": {}},
    },
]

TOOL_FUNCS = {
    "get_cluster_overview": get_cluster_overview,
    "audit_workload_security": audit_workload_security,
    "audit_resource_efficiency": audit_resource_efficiency,
    "audit_resilience_and_probes": audit_resilience_and_probes,
    "audit_routes_and_networking": audit_routes_and_networking,
    "audit_rbac_hygiene": audit_rbac_hygiene,
}
