"""
OpenShift Auditor v0.2 — Herramientas read-only de OpenShift 4.16+ / Kubernetes.

Cada función es una "tool" que el agente LLM puede invocar durante la auditoría.
REGLA DE ORO (Blast-radius Cero): Todas las herramientas son estrictamente de SOLO LECTURA.
No crean, modifican ni eliminan ningún objeto o recurso en el clúster.

Conexión EXCLUSIVAMENTE en vivo con OpenShift / Kubernetes vía Kubeconfig (oc login /
KUBECONFIG) o In-Cluster config. No existe modo mock: si no hay conectividad real con el
API server, la ejecución falla de forma explícita en el arranque (preflight).

Fuentes de datos empíricos:
  - API core/apps/rbac/networking/policy/custom de Kubernetes (estado declarado).
  - metrics.k8s.io/v1beta1 (carga real de CPU/memoria de nodos y pods).
  - kubelet Summary API vía node proxy (uso real de los PersistentVolumeClaims).
"""

import json
import os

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


# --------------------------------------------------------------------------- #
# PARSERS DE CANTIDADES DE KUBERNETES (CPU / memoria / almacenamiento)
# --------------------------------------------------------------------------- #
_MEM_UNITS = {
    "Ki": 1024, "Mi": 1024 ** 2, "Gi": 1024 ** 3, "Ti": 1024 ** 4,
    "Pi": 1024 ** 5, "Ei": 1024 ** 6,
    "k": 1e3, "K": 1e3, "M": 1e6, "G": 1e9, "T": 1e12, "P": 1e15, "E": 1e18,
}


def _parse_cpu_millicores(value) -> float:
    """Convierte una cantidad de CPU de Kubernetes a millicores (float)."""
    if value is None:
        return 0.0
    s = str(value).strip()
    if not s:
        return 0.0
    try:
        if s.endswith("n"):
            return float(s[:-1]) / 1e6          # nanocores -> millicores
        if s.endswith("u"):
            return float(s[:-1]) / 1e3          # microcores -> millicores
        if s.endswith("m"):
            return float(s[:-1])                # millicores
        return float(s) * 1000.0                # cores -> millicores
    except ValueError:
        return 0.0


def _parse_mem_bytes(value) -> float:
    """Convierte una cantidad de memoria/almacenamiento de Kubernetes a bytes (float)."""
    if value is None:
        return 0.0
    s = str(value).strip()
    if not s:
        return 0.0
    for unit, mult in sorted(_MEM_UNITS.items(), key=lambda kv: -len(kv[0])):
        if s.endswith(unit):
            try:
                return float(s[:-len(unit)]) * mult
            except ValueError:
                return 0.0
    try:
        return float(s)
    except ValueError:
        return 0.0


def _to_gib(num_bytes: float) -> float:
    return round(num_bytes / (1024 ** 3), 2)


def _pct(part: float, whole: float) -> float:
    if not whole:
        return 0.0
    return round(part / whole * 100.0, 1)


# --------------------------------------------------------------------------- #
# CLIENTES DE LA API (conexión en vivo, cacheada; sin fallback a mock)
# --------------------------------------------------------------------------- #
_CLIENTS_CACHE = None
_TLS_VERIFY = True  # se actualiza al cargar el kubeconfig; False si insecure-skip-tls-verify


def _get_k8s_clients():
    """
    Inicializa (una sola vez) y cachea los clientes de la API de Kubernetes / OpenShift
    contra el clúster real. Lanza RuntimeError con un mensaje accionable si la librería
    no está instalada, si no hay kubeconfig/in-cluster config válida, o si el API server
    no es alcanzable. NUNCA devuelve datos simulados.
    """
    global _CLIENTS_CACHE, _TLS_VERIFY
    if _CLIENTS_CACHE is not None:
        return _CLIENTS_CACHE

    try:
        from kubernetes import client, config
    except ImportError as exc:
        raise RuntimeError(
            "Falta la librería 'kubernetes'. Ejecuta: pip install -r requirements.txt"
        ) from exc

    # 1. Cargar configuración de acceso (kubeconfig explícito, kubeconfig por defecto o in-cluster)
    try:
        kubeconfig_path = os.environ.get("KUBECONFIG")
        kube_context = os.environ.get("KUBE_CONTEXT")
        if kubeconfig_path:
            config.load_kube_config(
                config_file=os.path.expanduser(kubeconfig_path), context=kube_context
            )
        else:
            try:
                config.load_kube_config(context=kube_context)
            except Exception:
                config.load_incluster_config()
    except Exception as exc:
        raise RuntimeError(
            "No se pudo cargar la configuración de acceso al clúster "
            "(kubeconfig / in-cluster). Autentícate con 'oc login' o define KUBECONFIG. "
            f"Detalle: {exc}"
        ) from exc

    # Si el kubeconfig usa insecure-skip-tls-verify (habitual cuando el contenedor no
    # incluye la CA del clúster), la librería HTTP emite un InsecureRequestWarning por
    # CADA llamada, inundando la salida. Lo silenciamos una vez y registramos el estado
    # para avisar de forma agregada (el aviso se emite una sola vez en el arranque).
    try:
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        _TLS_VERIFY = bool(client.Configuration.get_default_copy().verify_ssl)
    except Exception:
        pass

    clients = {
        "core": client.CoreV1Api(),
        "apps": client.AppsV1Api(),
        "custom": client.CustomObjectsApi(),
        "rbac": client.RbacAuthorizationV1Api(),
        "networking": client.NetworkingV1Api(),
        "policy": client.PolicyV1Api(),
        "storage": client.StorageV1Api(),
        "version": client.VersionApi(),
    }

    # 2. Verificar conectividad real con una llamada ligera al API server
    try:
        clients["version"].get_code()
    except Exception as exc:
        raise RuntimeError(
            "No se pudo establecer conexión con el API server del clúster. "
            "Verifica la red/VPN, la vigencia del token ('oc whoami') y que el endpoint "
            f"del kubeconfig sea alcanzable. Detalle: {exc}"
        ) from exc

    _CLIENTS_CACHE = clients
    return clients


def preflight() -> dict:
    """
    Comprobación de arranque: fuerza la conexión y devuelve metadatos básicos del clúster
    (versión de Kubernetes y plataforma). Propaga RuntimeError si no hay conectividad real.
    """
    clients = _get_k8s_clients()
    info = {"kubernetes_version": "N/A", "platform": "N/A", "tls_verify": _TLS_VERIFY}
    try:
        code = clients["version"].get_code()
        info["kubernetes_version"] = f"{code.major}.{code.minor} ({code.git_version})"
        info["platform"] = code.platform
    except Exception:
        pass
    return info


# --------------------------------------------------------------------------- #
# HELPERS DE CARGA REAL (metrics.k8s.io) Y USO DE PVCs (kubelet Summary API)
# --------------------------------------------------------------------------- #
def _metrics_nodes(clients) -> dict:
    """Uso real por nodo desde metrics.k8s.io. Devuelve {node: {cpu_m, mem_b}} o {}."""
    out = {}
    try:
        data = clients["custom"].list_cluster_custom_object(
            group="metrics.k8s.io", version="v1beta1", plural="nodes"
        )
        for item in data.get("items", []):
            name = item.get("metadata", {}).get("name", "")
            usage = item.get("usage", {})
            out[name] = {
                "cpu_m": _parse_cpu_millicores(usage.get("cpu")),
                "mem_b": _parse_mem_bytes(usage.get("memory")),
            }
    except Exception:
        # metrics-server / Metrics API no disponible: se degrada a solo-reservas.
        return {}
    return out


def _metrics_pods(clients) -> dict:
    """Uso real por pod desde metrics.k8s.io. Devuelve {(ns,pod): {cpu_m, mem_b}} o {}."""
    out = {}
    try:
        data = clients["custom"].list_cluster_custom_object(
            group="metrics.k8s.io", version="v1beta1", plural="pods"
        )
        for item in data.get("items", []):
            meta = item.get("metadata", {})
            ns = meta.get("namespace", "")
            name = meta.get("name", "")
            cpu = mem = 0.0
            for c in item.get("containers", []):
                usage = c.get("usage", {})
                cpu += _parse_cpu_millicores(usage.get("cpu"))
                mem += _parse_mem_bytes(usage.get("memory"))
            out[(ns, name)] = {"cpu_m": cpu, "mem_b": mem}
    except Exception:
        return {}
    return out


def _pvc_usage_via_kubelet(clients) -> dict:
    """
    Uso real de cada PVC desde la kubelet Summary API (stats/summary) vía node proxy.
    Devuelve {(namespace, pvc_name): {used_bytes, capacity_bytes, available_bytes}} o {}.
    Requiere el verbo RBAC 'nodes/proxy'. Se degrada silenciosamente si no está permitido.
    """
    out = {}
    try:
        nodes = clients["core"].list_node().items
    except Exception:
        return out

    for node in nodes:
        node_name = node.metadata.name
        try:
            raw = clients["core"].connect_get_node_proxy_with_path(
                name=node_name, path="stats/summary"
            )
            summary = json.loads(raw) if isinstance(raw, str) else raw
        except Exception:
            continue
        for pod in summary.get("pods", []):
            for vol in pod.get("volume", []):
                ref = vol.get("pvcRef")
                if not ref:
                    continue
                key = (ref.get("namespace", ""), ref.get("name", ""))
                out[key] = {
                    "used_bytes": vol.get("usedBytes"),
                    "capacity_bytes": vol.get("capacityBytes"),
                    "available_bytes": vol.get("availableBytes"),
                }
    return out


# --------------------------------------------------------------------------- #
# HELPERS DE RECURSOS (requests/limits efectivos y QoS)
# --------------------------------------------------------------------------- #
def _container_res(container):
    """Devuelve (cpu_req_m, mem_req_b, cpu_lim_m, mem_lim_b) de un contenedor."""
    res = container.resources
    req = (res.requests if res else None) or {}
    lim = (res.limits if res else None) or {}
    return (
        _parse_cpu_millicores(req.get("cpu")),
        _parse_mem_bytes(req.get("memory")),
        _parse_cpu_millicores(lim.get("cpu")),
        _parse_mem_bytes(lim.get("memory")),
    )


def _pod_effective_resources(pod):
    """
    Requests/limits efectivos de un pod según el scheduler:
    para cada recurso, request efectivo = max(sum(containers), max(initContainers)) + overhead.
    Los limits se suman sobre los contenedores regulares (aprox. de overcommit).
    Devuelve dict con cpu_req_m, mem_req_b, cpu_lim_m, mem_lim_b.
    """
    spec = pod.spec
    c_cpu = c_mem = c_cpu_l = c_mem_l = 0.0
    for c in (spec.containers or []):
        cr, mr, cl, ml = _container_res(c)
        c_cpu += cr
        c_mem += mr
        c_cpu_l += cl
        c_mem_l += ml

    i_cpu = i_mem = 0.0
    for c in (spec.init_containers or []):
        cr, mr, _, _ = _container_res(c)
        i_cpu = max(i_cpu, cr)
        i_mem = max(i_mem, mr)

    cpu_req = max(c_cpu, i_cpu)
    mem_req = max(c_mem, i_mem)

    overhead = getattr(spec, "overhead", None) or {}
    if overhead:
        cpu_req += _parse_cpu_millicores(overhead.get("cpu"))
        mem_req += _parse_mem_bytes(overhead.get("memory"))

    return {"cpu_req_m": cpu_req, "mem_req_b": mem_req,
            "cpu_lim_m": c_cpu_l, "mem_lim_b": c_mem_l}


def _qos_class(containers) -> str:
    """Clasifica la QoS (Guaranteed / Burstable / BestEffort) de un conjunto de contenedores."""
    any_req_or_lim = False
    guaranteed = True
    for c in containers:
        cr, mr, cl, ml = _container_res(c)
        if cr or mr or cl or ml:
            any_req_or_lim = True
        # Guaranteed exige request==limit y ambos > 0 para CPU y memoria en cada contenedor
        if not (cr > 0 and cl > 0 and mr > 0 and ml > 0 and cr == cl and mr == ml):
            guaranteed = False
    if not any_req_or_lim:
        return "BestEffort"
    return "Guaranteed" if guaranteed else "Burstable"


def _iter_workloads(clients):
    """
    Itera Deployments, StatefulSets y DaemonSets de namespaces de aplicación.
    Devuelve tuplas (kind, namespace, name, replicas, pod_template_spec, selector_labels).
    """
    apps = clients["apps"]
    sources = [
        ("Deployment", apps.list_deployment_for_all_namespaces),
        ("StatefulSet", apps.list_stateful_set_for_all_namespaces),
        ("DaemonSet", apps.list_daemon_set_for_all_namespaces),
    ]
    for kind, lister in sources:
        try:
            items = lister().items
        except Exception:
            continue
        for obj in items:
            ns = obj.metadata.namespace
            if ns in SYSTEM_NAMESPACES:
                continue
            replicas = getattr(obj.spec, "replicas", None)
            try:
                selector = (obj.spec.selector.match_labels or {}) if obj.spec.selector else {}
            except Exception:
                selector = {}
            yield kind, ns, obj.metadata.name, replicas, obj.spec.template.spec, selector


def _match_running_pods(pods, namespace, selector_labels):
    """Pods en ejecución de un namespace que casan con un selector de labels."""
    if not selector_labels:
        return []
    matched = []
    for p in pods:
        if p.metadata.namespace != namespace:
            continue
        phase = p.status.phase if p.status else ""
        if phase not in ("Running", "Pending"):
            continue
        labels = p.metadata.labels or {}
        if all(labels.get(k) == v for k, v in selector_labels.items()):
            matched.append(p)
    return matched


# --------------------------------------------------------------------------- #
# TOOLS DE AUDITORÍA (SOLO LECTURA)
# --------------------------------------------------------------------------- #

def get_cluster_overview():
    """
    Visión general del clúster OpenShift:
    Versión (ClusterVersion), estado de los ClusterOperators (Degraded / Available / Progressing),
    y estado, capacidad y allocatable de los nodos (incluida presión de disco/memoria/PID).
    """
    clients = _get_k8s_clients()

    out = {
        "cluster_version": {},
        "cluster_operators_status": {"total": 0, "available": 0, "degraded": 0, "progressing": 0, "degraded_operators": []},
        "nodes_summary": {
            "total_nodes": 0, "control_plane_nodes": 0, "worker_nodes": 0, "ready_nodes": 0,
            "nodes_with_pressure": [], "nodes": [],
            "worker_capacity_totals": {"cpu_cores": 0.0, "memory_gib": 0.0},
        },
    }

    # 1. ClusterVersion de OpenShift
    try:
        cv_obj = clients["custom"].get_cluster_custom_object(
            group="config.openshift.io", version="v1", plural="clusterversions", name="version",
        )
        spec = cv_obj.get("spec", {})
        status = cv_obj.get("status", {})
        conditions = {c.get("type"): c for c in status.get("conditions", [])}
        out["cluster_version"] = {
            "desired": spec.get("desiredUpdate", {}).get("version", status.get("desired", {}).get("version", "N/A")),
            "channel": spec.get("channel", "N/A"),
            "cluster_id": spec.get("clusterID", status.get("clusterID", "N/A")),
            "available_updates": len(status.get("availableUpdates") or []),
            "progressing": conditions.get("Progressing", {}).get("status") == "True",
            "history": status.get("history", [])[:2],
        }
    except Exception as exc:
        out["cluster_version"] = {"note": f"No se pudo consultar ClusterVersion (¿Kubernetes vanilla o permisos acotados?): {exc}"}

    # 2. ClusterOperators de OpenShift
    try:
        co_list = clients["custom"].list_cluster_custom_object(
            group="config.openshift.io", version="v1", plural="clusteroperators",
        )
        items = co_list.get("items", [])
        out["cluster_operators_status"]["total"] = len(items)
        for item in items:
            name = item.get("metadata", {}).get("name", "unknown")
            conditions = {c.get("type"): c for c in item.get("status", {}).get("conditions", [])}
            if conditions.get("Degraded", {}).get("status") == "True":
                out["cluster_operators_status"]["degraded"] += 1
                out["cluster_operators_status"]["degraded_operators"].append({
                    "name": name,
                    "reason": conditions.get("Degraded", {}).get("reason", "Unknown"),
                    "message": (conditions.get("Degraded", {}).get("message", "") or "")[:200],
                })
            if conditions.get("Available", {}).get("status") == "True":
                out["cluster_operators_status"]["available"] += 1
            if conditions.get("Progressing", {}).get("status") == "True":
                out["cluster_operators_status"]["progressing"] += 1
    except Exception as exc:
        out["cluster_operators_status"]["note"] = f"No disponible en esta sesión: {exc}"

    # 3. Nodos (estado, presión, capacidad y allocatable)
    try:
        nodes = clients["core"].list_node().items
        out["nodes_summary"]["total_nodes"] = len(nodes)
        worker_cpu = worker_mem = 0.0
        for node in nodes:
            name = node.metadata.name
            labels = node.metadata.labels or {}
            is_master = ("node-role.kubernetes.io/master" in labels
                         or "node-role.kubernetes.io/control-plane" in labels)
            role = "master" if is_master else "worker"
            if is_master:
                out["nodes_summary"]["control_plane_nodes"] += 1
            else:
                out["nodes_summary"]["worker_nodes"] += 1

            status_conds = {c.type: c for c in (node.status.conditions or [])}
            is_ready = bool(status_conds.get("Ready")) and status_conds["Ready"].status == "True"
            if is_ready:
                out["nodes_summary"]["ready_nodes"] += 1

            pressures = [p for p in ("MemoryPressure", "DiskPressure", "PIDPressure")
                         if status_conds.get(p) and status_conds[p].status == "True"]
            if pressures:
                out["nodes_summary"]["nodes_with_pressure"].append({"name": name, "pressures": pressures})

            cap = node.status.capacity or {}
            alloc = node.status.allocatable or {}
            cpu_cores = _parse_cpu_millicores(cap.get("cpu")) / 1000.0
            mem_gib = _to_gib(_parse_mem_bytes(cap.get("memory")))
            if role == "worker":
                worker_cpu += cpu_cores
                worker_mem += mem_gib

            out["nodes_summary"]["nodes"].append({
                "name": name,
                "role": role,
                "status": "Ready" if is_ready else "NotReady",
                "schedulable": not bool(node.spec.unschedulable),
                "cpu_cores_capacity": round(cpu_cores, 2),
                "memory_gib_capacity": mem_gib,
                "cpu_cores_allocatable": round(_parse_cpu_millicores(alloc.get("cpu")) / 1000.0, 2),
                "memory_gib_allocatable": _to_gib(_parse_mem_bytes(alloc.get("memory"))),
                "kubelet_version": node.status.node_info.kubelet_version if node.status.node_info else "N/A",
            })
        out["nodes_summary"]["worker_capacity_totals"] = {
            "cpu_cores": round(worker_cpu, 2), "memory_gib": round(worker_mem, 2),
        }
    except Exception as exc:
        out["nodes_summary"]["error"] = str(exc)

    return out


def audit_workload_security():
    """
    Postura de seguridad de los workloads (Deployments, StatefulSets, DaemonSets):
    privileged: true, hostPID/hostNetwork/hostIPC, ejecución como root (UID 0 o runAsNonRoot: false),
    readOnlyRootFilesystem deshabilitado, capacidades Linux peligrosas y uso de la SA 'default'.
    """
    clients = _get_k8s_clients()
    findings = []
    total_audited = 0

    try:
        for kind, ns, name, _replicas, spec, _selector in _iter_workloads(clients):
            total_audited += 1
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
                    issues.append(f"Contenedor '{c.name}' añade capacidades Linux: {list(sec.capabilities.add)}")

            if issues:
                findings.append({"namespace": ns, "kind": kind, "name": name, "issues": issues})
    except Exception as exc:
        return {"error": f"Error auditando seguridad de workloads: {exc}"}

    return {
        "summary": {"workloads_audited": total_audited, "workloads_with_issues": len(findings)},
        "findings": findings[:20],
    }


def audit_requests_limits():
    """
    Análisis profundo de la configuración de requests y limits en Deployments/StatefulSets/DaemonSets:
    - Ausencia de requests o limits (CPU/memoria).
    - Configuraciones inválidas o peligrosas: request > limit, memory limit ausente (riesgo de OOM
      que degrada el nodo), CPU limit presente (posible throttling), ratios limit/request
      desproporcionados (dimensionamiento errático).
    - Clasificación de QoS (Guaranteed / Burstable / BestEffort) por workload.
    """
    clients = _get_k8s_clients()
    missing = []
    misconfigured = []
    qos_distribution = {"Guaranteed": 0, "Burstable": 0, "BestEffort": 0}
    total = 0

    try:
        for kind, ns, name, _replicas, spec, _selector in _iter_workloads(clients):
            total += 1
            qos = _qos_class(spec.containers)
            qos_distribution[qos] = qos_distribution.get(qos, 0) + 1

            for c in spec.containers:
                cr, mr, cl, ml = _container_res(c)
                res = c.resources
                req = (res.requests if res else None) or {}
                lim = (res.limits if res else None) or {}

                lacks = []
                if "cpu" not in req:
                    lacks.append("cpu_request")
                if "memory" not in req:
                    lacks.append("memory_request")
                if "cpu" not in lim:
                    lacks.append("cpu_limit")
                if "memory" not in lim:
                    lacks.append("memory_limit")
                if lacks:
                    missing.append({
                        "namespace": ns, "kind": kind, "workload": name, "container": c.name,
                        "missing": lacks,
                        "risk": "Sin reservas/límites el scheduler no puede planificar bien y hay riesgo de noisy-neighbor u OOM.",
                    })

                problems = []
                if cr and cl and cr > cl:
                    problems.append(f"CPU request ({cr:.0f}m) > limit ({cl:.0f}m): configuración inválida.")
                if mr and ml and mr > ml:
                    problems.append(f"Memory request ({_to_gib(mr)}Gi) > limit ({_to_gib(ml)}Gi): configuración inválida.")
                if "memory" not in lim:
                    problems.append("Sin memory limit: un pico de memoria puede provocar OOM del nodo y desalojos en cascada.")
                if "cpu" in lim:
                    problems.append("CPU limit definido: puede introducir CPU throttling; valorar quitar el limit de CPU y confiar en requests.")
                if cr and cl and cl / max(cr, 1e-9) > 8:
                    problems.append(f"Ratio CPU limit/request ≈ {cl / cr:.1f}x (>8x): dimensionamiento errático.")
                if mr and ml and ml / max(mr, 1e-9) > 4:
                    problems.append(f"Ratio memoria limit/request ≈ {ml / mr:.1f}x (>4x): dimensionamiento errático.")

                if problems:
                    misconfigured.append({
                        "namespace": ns, "kind": kind, "workload": name, "container": c.name,
                        "problems": problems,
                    })
    except Exception as exc:
        return {"error": f"Error auditando requests/limits: {exc}"}

    return {
        "summary": {"workloads_audited": total, "qos_distribution": qos_distribution},
        "missing_requests_or_limits": missing[:20],
        "misconfigured_requests_or_limits": misconfigured[:20],
    }


def audit_resource_efficiency():
    """
    Eficiencia de recursos y dimensionamiento (right-sizing):
    - Right-sizing por workload: uso REAL (metrics.k8s.io) vs requests declarados. Detecta
      sobre-aprovisionamiento (reserva desperdiciada) e infra-aprovisionamiento (riesgo de
      throttling/OOM).
    - Namespaces sin ResourceQuota ni LimitRange.
    - Pods en estados anómalos (CrashLoopBackOff, ImagePullBackOff, OOMKilled, ExitCode != 0).
    """
    clients = _get_k8s_clients()
    rightsizing = []
    unhealthy_pods = []
    namespaces_without_governance = []

    try:
        pods = clients["core"].list_pod_for_all_namespaces().items
        pod_metrics = _metrics_pods(clients)

        # 1. Pods no saludables
        for pod in pods:
            ns = pod.metadata.namespace
            if ns in SYSTEM_NAMESPACES:
                continue
            for cs in (pod.status.container_statuses or []):
                waiting = cs.state.waiting
                terminated = cs.state.terminated
                if waiting and waiting.reason in ("CrashLoopBackOff", "ImagePullBackOff", "ErrImagePull", "CreateContainerConfigError"):
                    unhealthy_pods.append({
                        "namespace": ns, "pod_name": pod.metadata.name, "status": waiting.reason,
                        "restart_count": cs.restart_count, "reason": (waiting.message or waiting.reason)[:200],
                    })
                elif terminated and (terminated.exit_code != 0 or terminated.reason == "OOMKilled"):
                    unhealthy_pods.append({
                        "namespace": ns, "pod_name": pod.metadata.name,
                        "status": terminated.reason or f"ExitCode-{terminated.exit_code}",
                        "restart_count": cs.restart_count,
                        "reason": f"Terminado con exit code {terminated.exit_code}",
                    })

        # 2. Right-sizing por workload (uso real medio por réplica vs request por réplica)
        if pod_metrics:
            for kind, ns, name, _replicas, spec, selector in _iter_workloads(clients):
                req_cpu = req_mem = 0.0
                for c in spec.containers:
                    cr, mr, _, _ = _container_res(c)
                    req_cpu += cr
                    req_mem += mr
                if req_cpu == 0 and req_mem == 0:
                    continue  # sin requests no hay reserva que comparar (lo cubre audit_requests_limits)

                matched = _match_running_pods(pods, ns, selector)
                usages = [pod_metrics.get((ns, p.metadata.name)) for p in matched]
                usages = [u for u in usages if u]
                if not usages:
                    continue
                avg_cpu = sum(u["cpu_m"] for u in usages) / len(usages)
                avg_mem = sum(u["mem_b"] for u in usages) / len(usages)

                flags = []
                if req_cpu and avg_cpu < 0.30 * req_cpu:
                    flags.append(f"CPU sobre-aprovisionada: uso medio {avg_cpu:.0f}m vs request {req_cpu:.0f}m ({_pct(avg_cpu, req_cpu)}%).")
                if req_mem and avg_mem < 0.40 * req_mem:
                    flags.append(f"Memoria sobre-aprovisionada: uso medio {_to_gib(avg_mem)}Gi vs request {_to_gib(req_mem)}Gi ({_pct(avg_mem, req_mem)}%).")
                if req_cpu and avg_cpu > 0.95 * req_cpu:
                    flags.append(f"CPU infra-aprovisionada: uso medio {avg_cpu:.0f}m ≈/> request {req_cpu:.0f}m ({_pct(avg_cpu, req_cpu)}%). Riesgo de throttling.")
                if req_mem and avg_mem > 0.90 * req_mem:
                    flags.append(f"Memoria infra-aprovisionada: uso medio {_to_gib(avg_mem)}Gi cerca del request {_to_gib(req_mem)}Gi ({_pct(avg_mem, req_mem)}%). Riesgo de OOM.")

                if flags:
                    rightsizing.append({
                        "namespace": ns, "kind": kind, "workload": name,
                        "replicas_sampled": len(usages), "flags": flags,
                    })

        # 3. Gobernanza: namespaces sin ResourceQuota y/o LimitRange
        quotas = clients["core"].list_resource_quota_for_all_namespaces().items
        ns_with_quota = {q.metadata.namespace for q in quotas}
        try:
            lrs = clients["core"].list_limit_range_for_all_namespaces().items
            ns_with_lr = {lr.metadata.namespace for lr in lrs}
        except Exception:
            ns_with_lr = set()

        for n in clients["core"].list_namespace().items:
            nm = n.metadata.name
            if nm in SYSTEM_NAMESPACES:
                continue
            missing_gov = []
            if nm not in ns_with_quota:
                missing_gov.append("ResourceQuota")
            if nm not in ns_with_lr:
                missing_gov.append("LimitRange")
            if missing_gov:
                namespaces_without_governance.append({"namespace": nm, "missing": missing_gov})
    except Exception as exc:
        return {"error": f"Error auditando eficiencia de recursos: {exc}"}

    result = {
        "rightsizing_findings": rightsizing[:20],
        "namespaces_without_governance": namespaces_without_governance[:15],
        "unhealthy_pods": unhealthy_pods[:20],
    }
    if not pod_metrics:
        result["note_metrics"] = "metrics.k8s.io no disponible: no se pudo calcular el right-sizing por uso real."
    return result


def audit_node_utilization():
    """
    Eficiencia de nodos worker: compara CAPACIDAD ASIGNABLE (allocatable) frente a
    RESERVAS (suma de resources.requests de los pods programados) y frente a la CARGA REAL
    (metrics.k8s.io). Detecta sobrecompromiso de limits, reservas desperdiciadas
    (allocatable reservada pero infrautilizada) e infra-reservas (uso real por encima de la reserva).
    """
    clients = _get_k8s_clients()

    try:
        nodes = clients["core"].list_node().items
        pods = clients["core"].list_pod_for_all_namespaces().items
    except Exception as exc:
        return {"error": f"Error listando nodos/pods: {exc}"}

    node_usage = _metrics_nodes(clients)

    # Agregar requests/limits de los pods activos por nodo
    agg = {}
    for pod in pods:
        if not pod.spec or not pod.spec.node_name:
            continue
        phase = pod.status.phase if pod.status else ""
        if phase in ("Succeeded", "Failed"):
            continue
        node = pod.spec.node_name
        eff = _pod_effective_resources(pod)
        a = agg.setdefault(node, {"cpu_req": 0.0, "mem_req": 0.0, "cpu_lim": 0.0, "mem_lim": 0.0, "pods": 0})
        a["cpu_req"] += eff["cpu_req_m"]
        a["mem_req"] += eff["mem_req_b"]
        a["cpu_lim"] += eff["cpu_lim_m"]
        a["mem_lim"] += eff["mem_lim_b"]
        a["pods"] += 1

    per_node = []
    overcommitted = []
    wasted_reservation = []
    under_reserved = []
    metrics_available = bool(node_usage)

    for node in nodes:
        name = node.metadata.name
        labels = node.metadata.labels or {}
        is_master = ("node-role.kubernetes.io/master" in labels
                     or "node-role.kubernetes.io/control-plane" in labels)
        if is_master:
            continue  # foco en workers (donde vive la carga de aplicación)

        alloc = node.status.allocatable or {}
        alloc_cpu = _parse_cpu_millicores(alloc.get("cpu"))
        alloc_mem = _parse_mem_bytes(alloc.get("memory"))
        a = agg.get(name, {"cpu_req": 0.0, "mem_req": 0.0, "cpu_lim": 0.0, "mem_lim": 0.0, "pods": 0})
        usage = node_usage.get(name, {})
        used_cpu = usage.get("cpu_m")
        used_mem = usage.get("mem_b")

        entry = {
            "node": name,
            "pods": a["pods"],
            "allocatable": {"cpu_m": round(alloc_cpu), "memory_gib": _to_gib(alloc_mem)},
            "requests_reserved": {
                "cpu_m": round(a["cpu_req"]), "memory_gib": _to_gib(a["mem_req"]),
                "cpu_pct": _pct(a["cpu_req"], alloc_cpu), "memory_pct": _pct(a["mem_req"], alloc_mem),
            },
            "limits": {
                "cpu_m": round(a["cpu_lim"]), "memory_gib": _to_gib(a["mem_lim"]),
                "cpu_pct": _pct(a["cpu_lim"], alloc_cpu), "memory_pct": _pct(a["mem_lim"], alloc_mem),
            },
        }
        if metrics_available and used_cpu is not None:
            entry["actual_usage"] = {
                "cpu_m": round(used_cpu), "memory_gib": _to_gib(used_mem),
                "cpu_pct": _pct(used_cpu, alloc_cpu), "memory_pct": _pct(used_mem, alloc_mem),
            }
        per_node.append(entry)

        # Señales de eficiencia / riesgo
        if _pct(a["cpu_lim"], alloc_cpu) > 150 or _pct(a["mem_lim"], alloc_mem) > 150:
            overcommitted.append({
                "node": name,
                "cpu_limit_pct": _pct(a["cpu_lim"], alloc_cpu),
                "memory_limit_pct": _pct(a["mem_lim"], alloc_mem),
                "risk": "Suma de limits muy por encima del allocatable: contención de recursos y OOM/throttling bajo carga.",
            })
        if _pct(a["cpu_req"], alloc_cpu) > 90 or _pct(a["mem_req"], alloc_mem) > 90:
            under_reserved.append({
                "node": name,
                "cpu_request_pct": _pct(a["cpu_req"], alloc_cpu),
                "memory_request_pct": _pct(a["mem_req"], alloc_mem),
                "risk": "Reservas cercanas al 100% del allocatable: nuevos pods podrían quedar Pending (Unschedulable).",
            })
        if metrics_available and used_cpu is not None:
            # Reserva desperdiciada: se reserva mucho pero se usa poco
            if a["cpu_req"] > 0 and used_cpu < 0.40 * a["cpu_req"] and _pct(a["cpu_req"], alloc_cpu) > 40:
                wasted_reservation.append({
                    "node": name, "resource": "cpu",
                    "reserved_pct": _pct(a["cpu_req"], alloc_cpu), "used_pct": _pct(used_cpu, alloc_cpu),
                    "insight": "CPU reservada muy por encima del uso real: recompactar requests liberaría capacidad de scheduling.",
                })
            if a["mem_req"] > 0 and used_mem is not None and used_mem < 0.50 * a["mem_req"] and _pct(a["mem_req"], alloc_mem) > 40:
                wasted_reservation.append({
                    "node": name, "resource": "memory",
                    "reserved_pct": _pct(a["mem_req"], alloc_mem), "used_pct": _pct(used_mem, alloc_mem),
                    "insight": "Memoria reservada muy por encima del uso real: ajustar requests mejora la densidad del clúster.",
                })
            # Infra-reserva: se usa más de lo reservado (requests demasiado bajos)
            if a["cpu_req"] > 0 and used_cpu > 1.20 * a["cpu_req"]:
                under_reserved.append({
                    "node": name, "resource": "cpu",
                    "reserved_pct": _pct(a["cpu_req"], alloc_cpu), "used_pct": _pct(used_cpu, alloc_cpu),
                    "risk": "Uso real de CPU por encima de lo reservado: requests infravalorados, scheduling poco fiable.",
                })

    result = {
        "metrics_available": metrics_available,
        "per_node": per_node,
        "overcommitted_nodes": overcommitted[:10],
        "wasted_reservation": wasted_reservation[:10],
        "under_reserved_or_saturated": under_reserved[:10],
    }
    if not metrics_available:
        result["note_metrics"] = "metrics.k8s.io no disponible: se reporta reserva (requests) vs allocatable, sin carga real."
    return result


def audit_storage_and_pvcs():
    """
    Almacenamiento persistente:
    - Inventario de PVCs (capacidad, fase, StorageClass, accessModes) y % de LLENADO REAL
      (kubelet Summary API), avisando de los que superan el 75% (warning) y el 90% (crítico).
    - PVCs en fase Pending o Lost (aprovisionamiento fallido).
    - PVCs huérfanos (Bound pero no montados por ningún pod activo).
    - PersistentVolumes en estado Released o Failed (fugas de capacidad / limpieza pendiente).
    """
    clients = _get_k8s_clients()
    core = clients["core"]

    near_full = []
    pending_or_lost = []
    orphaned = []
    pv_issues = []
    inventory_summary = {"total_pvcs": 0, "bound": 0, "pending": 0, "lost": 0, "total_requested_gib": 0.0}

    try:
        pvcs = core.list_persistent_volume_claim_for_all_namespaces().items
        pods = core.list_pod_for_all_namespaces().items
    except Exception as exc:
        return {"error": f"Error listando PVCs/pods: {exc}"}

    usage = _pvc_usage_via_kubelet(clients)

    # PVCs efectivamente montados por algún pod activo
    mounted = set()
    for pod in pods:
        phase = pod.status.phase if pod.status else ""
        if phase in ("Succeeded", "Failed"):
            continue
        for vol in (pod.spec.volumes or []):
            if vol.persistent_volume_claim:
                mounted.add((pod.metadata.namespace, vol.persistent_volume_claim.claim_name))

    for pvc in pvcs:
        ns = pvc.metadata.namespace
        name = pvc.metadata.name
        phase = pvc.status.phase if pvc.status else "Unknown"
        req = (pvc.spec.resources.requests or {}) if pvc.spec and pvc.spec.resources else {}
        cap_bytes = _parse_mem_bytes(req.get("storage"))
        sc = pvc.spec.storage_class_name if pvc.spec else None
        access_modes = list(pvc.spec.access_modes or []) if pvc.spec else []

        inventory_summary["total_pvcs"] += 1
        inventory_summary["total_requested_gib"] += _to_gib(cap_bytes)
        if phase == "Bound":
            inventory_summary["bound"] += 1
        elif phase == "Pending":
            inventory_summary["pending"] += 1
        elif phase == "Lost":
            inventory_summary["lost"] += 1

        if phase in ("Pending", "Lost"):
            pending_or_lost.append({
                "namespace": ns, "pvc": name, "phase": phase,
                "storage_class": sc, "requested_gib": _to_gib(cap_bytes),
                "access_modes": access_modes,
                "risk": "Aprovisionamiento fallido: workloads bloqueados a la espera de volumen.",
            })

        if phase == "Bound" and (ns, name) not in mounted:
            orphaned.append({
                "namespace": ns, "pvc": name, "requested_gib": _to_gib(cap_bytes),
                "storage_class": sc,
                "insight": "PVC Bound sin pod que lo monte: posible fuga de coste de almacenamiento.",
            })

        u = usage.get((ns, name))
        if u and u.get("capacity_bytes"):
            used_b = float(u.get("used_bytes") or 0)
            cap_b = float(u.get("capacity_bytes") or 0)
            fill = _pct(used_b, cap_b)
            if fill >= 75:
                near_full.append({
                    "namespace": ns, "pvc": name,
                    "used_gib": _to_gib(used_b), "capacity_gib": _to_gib(cap_b),
                    "fill_pct": fill,
                    "severity_hint": "critica" if fill >= 90 else "alta",
                    "risk": "Cerca de saturación: riesgo de fallos de escritura y caída de aplicaciones al llenarse.",
                })

    # PersistentVolumes con estado problemático
    try:
        for pv in core.list_persistent_volume().items:
            ph = pv.status.phase if pv.status else "Unknown"
            if ph in ("Released", "Failed"):
                pv_issues.append({
                    "pv": pv.metadata.name, "phase": ph,
                    "storage_class": pv.spec.storage_class_name if pv.spec else None,
                    "reclaim_policy": pv.spec.persistent_volume_reclaim_policy if pv.spec else None,
                    "insight": "PV Released/Failed: capacidad retenida sin uso; revisar reclaimPolicy y limpieza.",
                })
    except Exception:
        pass

    inventory_summary["total_requested_gib"] = round(inventory_summary["total_requested_gib"], 2)

    result = {
        "inventory_summary": inventory_summary,
        "near_full_pvcs": sorted(near_full, key=lambda x: -x["fill_pct"])[:20],
        "pending_or_lost_pvcs": pending_or_lost[:15],
        "orphaned_pvcs": orphaned[:15],
        "problematic_persistent_volumes": pv_issues[:15],
    }
    if not usage:
        result["note_usage"] = ("Uso real de PVCs no disponible (kubelet Summary API inaccesible; "
                                "requiere el verbo RBAC 'nodes/proxy'). Se reporta capacidad y fase, sin % de llenado.")
    return result


def audit_resilience_and_probes():
    """
    Resiliencia y alta disponibilidad:
    Workloads con réplica única (SPOF), ausencia de liveness/readiness/startup probes,
    y falta de PodDisruptionBudgets (PDBs) que protejan durante drenados o upgrades de nodos.
    """
    clients = _get_k8s_clients()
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
                    "namespace": ns, "kind": "Deployment", "name": name, "replicas": 1,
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
                        "namespace": ns, "workload": name, "container": c.name, "missing": missing,
                        "impact": "El router y kubelet no pueden verificar la salud del contenedor.",
                    })

        try:
            pdbs = clients["policy"].list_pod_disruption_budget_for_all_namespaces().items
            namespaces_with_pdbs = {p.metadata.namespace for p in pdbs}
            seen = set()
            for dep in deps:
                ns = dep.metadata.namespace
                if ns in SYSTEM_NAMESPACES or ns in namespaces_with_pdbs or ns in seen:
                    continue
                seen.add(ns)
                missing_pdbs.append({
                    "namespace": ns,
                    "impact": "Namespace sin ningún PDB: pods desalojables simultáneamente durante drenados o upgrades de nodos.",
                })
        except Exception:
            pass
    except Exception as exc:
        return {"error": f"Error auditando resiliencia: {exc}"}

    return {
        "single_replica_workloads": single_replicas[:15],
        "missing_probes": missing_probes[:20],
        "missing_pod_disruption_budgets": missing_pdbs[:15],
    }


def audit_routes_and_networking():
    """
    Exposición de red y rutas en OpenShift:
    Rutas sin TLS, rutas con insecureEdgeTerminationPolicy permisivo (HTTP permitido),
    y namespaces de aplicación sin NetworkPolicies (tráfico este-oeste desprotegido).
    """
    clients = _get_k8s_clients()
    routes_findings = []
    ns_without_netpols = []

    try:
        routes_list = clients["custom"].list_cluster_custom_object(
            group="route.openshift.io", version="v1", plural="routes",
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
                    "namespace": ns, "route_name": name, "host": host, "tls_configured": False,
                    "issue": "Ruta pública sin encriptación TLS (HTTP plano)",
                    "remediation": "Configurar TLS Edge/Reencrypt con certificado.",
                })
            else:
                insecure_policy = tls.get("insecureEdgeTerminationPolicy")
                if insecure_policy in ("Allow", "None", None) and tls.get("termination") == "edge":
                    routes_findings.append({
                        "namespace": ns, "route_name": name, "host": host, "tls_configured": True,
                        "termination": tls.get("termination"),
                        "insecure_edge_policy": insecure_policy or "Allow (default)",
                        "issue": "insecureEdgeTerminationPolicy permite tráfico HTTP sin forzar redirección HTTPS",
                        "remediation": "Establecer insecureEdgeTerminationPolicy en 'Redirect'.",
                    })
    except Exception as exc:
        routes_findings.append({"note": f"No se pudieron auditar OpenShift Routes: {exc}"})

    try:
        netpols = clients["networking"].list_network_policy_for_all_namespaces().items
        ns_with_netpol = {np.metadata.namespace for np in netpols}
        for n in clients["core"].list_namespace().items:
            nm = n.metadata.name
            if nm not in SYSTEM_NAMESPACES and nm not in ns_with_netpol:
                ns_without_netpols.append({
                    "namespace": nm, "issue": "Sin NetworkPolicy activa",
                    "risk": "Tráfico este-oeste no segmentado entre pods.",
                })
    except Exception as exc:
        ns_without_netpols.append({"note": f"No se pudieron auditar NetworkPolicies: {exc}"})

    return {
        "routes_security": routes_findings[:20],
        "namespaces_without_network_policies": ns_without_netpols[:15],
    }


def audit_rbac_hygiene():
    """
    Higiene de RBAC:
    ClusterRoleBindings con privilegios excesivos (cluster-admin/admin asignado a ServiceAccounts
    por defecto o grupos amplios) y ClusterRoles con permisos comodín ('*') en recursos sensibles.
    """
    clients = _get_k8s_clients()
    findings = []
    wildcards = []

    try:
        crbs = clients["rbac"].list_cluster_role_binding().items
        for crb in crbs:
            role_ref = crb.role_ref.name
            if role_ref in ("cluster-admin", "admin", "edit"):
                for subj in (crb.subjects or []):
                    if subj.kind == "ServiceAccount" and subj.name == "default":
                        findings.append({
                            "binding_name": crb.metadata.name, "role": role_ref,
                            "subjects": [{"kind": subj.kind, "name": subj.name, "namespace": subj.namespace}],
                            "issue": f"La ServiceAccount 'default' de '{subj.namespace}' tiene el rol '{role_ref}'.",
                            "risk": "Cualquier pod sin SA explícita hereda permisos elevados.",
                        })
                    elif subj.kind == "Group" and subj.name in ("system:authenticated", "system:unauthenticated"):
                        findings.append({
                            "binding_name": crb.metadata.name, "role": role_ref,
                            "subjects": [{"kind": subj.kind, "name": subj.name}],
                            "issue": f"El rol '{role_ref}' está asignado al grupo '{subj.name}'.",
                            "risk": "Acceso masivo o anónimo no deseado a privilegios del clúster.",
                        })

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
        "high_risk_cluster_role_bindings": findings[:15],
        "wildcard_roles": wildcards[:15],
    }


# --------------------------------------------------------------------------- #
# REGISTRO DE TOOLS PARA EL MODELO LLM (Anthropic Schema)
# --------------------------------------------------------------------------- #
TOOLS = [
    {
        "name": "get_cluster_overview",
        "description": "Versión de OpenShift 4.16 (ClusterVersion, updates disponibles), salud de los ClusterOperators (Degraded/Available/Progressing) y estado de nodos: Ready, presión (disco/memoria/PID), capacidad y allocatable de CPU/memoria, más el total de capacidad de los nodos worker.",
        "input_schema": {"type": "object", "properties": {}},
    },
    {
        "name": "audit_workload_security",
        "description": "Escanea Deployments, StatefulSets y DaemonSets en busca de riesgos: privileged: true, hostPID/hostNetwork/hostIPC, ejecución como root (UID 0), falta de readOnlyRootFilesystem, capacidades Linux peligrosas y uso de la ServiceAccount 'default'.",
        "input_schema": {"type": "object", "properties": {}},
    },
    {
        "name": "audit_requests_limits",
        "description": "Análisis PROFUNDO de la configuración de requests y limits en Deployments/StatefulSets/DaemonSets: ausencia de requests/limits, configuraciones inválidas o peligrosas (request>limit, sin memory limit → riesgo OOM del nodo, CPU limit → throttling, ratios limit/request desproporcionados) y clasificación de QoS (Guaranteed/Burstable/BestEffort).",
        "input_schema": {"type": "object", "properties": {}},
    },
    {
        "name": "audit_resource_efficiency",
        "description": "Right-sizing y estados anómalos: compara el uso REAL (metrics.k8s.io) frente a los requests de cada workload para detectar sobre e infra-aprovisionamiento (recursos mal optimizados), namespaces sin ResourceQuota ni LimitRange, y pods en CrashLoopBackOff/ImagePullBackOff/OOMKilled.",
        "input_schema": {"type": "object", "properties": {}},
    },
    {
        "name": "audit_node_utilization",
        "description": "Eficiencia de nodos worker: compara allocatable vs RESERVAS (suma de resources.requests de los pods programados) vs CARGA REAL (metrics.k8s.io). Detecta sobrecompromiso de limits, reservas desperdiciadas (reservado pero infrautilizado) e infra-reservas (uso real por encima de la reserva) y riesgo de nodos no planificables.",
        "input_schema": {"type": "object", "properties": {}},
    },
    {
        "name": "audit_storage_and_pvcs",
        "description": "Almacenamiento persistente: inventario de PVCs con capacidad, fase y StorageClass, y % de LLENADO REAL (kubelet Summary API) avisando de los que superan 75%/90%; PVCs Pending/Lost, PVCs huérfanos (Bound sin pod que los monte) y PersistentVolumes Released/Failed.",
        "input_schema": {"type": "object", "properties": {}},
    },
    {
        "name": "audit_resilience_and_probes",
        "description": "Detecta workloads críticos con réplica única (SPOF), contenedores sin livenessProbe/readinessProbe/startupProbe, y ausencia de PodDisruptionBudgets (PDB).",
        "input_schema": {"type": "object", "properties": {}},
    },
    {
        "name": "audit_routes_and_networking",
        "description": "Audita OpenShift Routes (rutas sin TLS o con insecureEdgeTerminationPolicy permisivo) y namespaces sin NetworkPolicies (aislamiento este-oeste).",
        "input_schema": {"type": "object", "properties": {}},
    },
    {
        "name": "audit_rbac_hygiene",
        "description": "Analiza bindings de RBAC de alto riesgo (cluster-admin/admin asignado a SA default o grupos amplios) y ClusterRoles con verbos y recursos comodín ('*') sobre recursos sensibles (secrets, pods/exec).",
        "input_schema": {"type": "object", "properties": {}},
    },
]

TOOL_FUNCS = {
    "get_cluster_overview": get_cluster_overview,
    "audit_workload_security": audit_workload_security,
    "audit_requests_limits": audit_requests_limits,
    "audit_resource_efficiency": audit_resource_efficiency,
    "audit_node_utilization": audit_node_utilization,
    "audit_storage_and_pvcs": audit_storage_and_pvcs,
    "audit_resilience_and_probes": audit_resilience_and_probes,
    "audit_routes_and_networking": audit_routes_and_networking,
    "audit_rbac_hygiene": audit_rbac_hygiene,
}
