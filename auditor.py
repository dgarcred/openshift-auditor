"""
OpenShift Auditor v0.2 — Agente inteligente de auditoría para OpenShift 4.16+ / Kubernetes (solo lectura).

Flujo Agéntico (inspirado en la arquitectura de Sophia):
  1. Preflight: se verifica la conexión REAL con el clúster. Sin conectividad, se aborta (no hay modo mock).
  2. Le damos al modelo (Claude) el objetivo de auditar el clúster y las herramientas read-only.
  3. El modelo decide autónomamente qué herramienta invocar en cada paso.
  4. Ejecutamos la herramienta contra el clúster y le devolvemos los datos estructurados.
  5. Repite el loop hasta recopilar evidencia concluyente y emite el informe estructurado en JSON.
  6. Parseamos y renderizamos un informe profesional en Markdown en la carpeta reports/.

Uso:
    python auditor.py                         # Audita el clúster activo (kubeconfig/in-cluster)
    python auditor.py --output mi-informe.md  # Guarda en una ruta personalizada
    OPENSHIFT_AUDITOR_MODEL=claude-opus-4-8 python auditor.py

Requisitos:
    - Sesión activa contra el clúster: 'oc login ...' o KUBECONFIG apuntando al clúster.
    - ANTHROPIC_API_KEY en el entorno o en un archivo .env.
"""

import argparse
import json
import os
import sys
from datetime import datetime

# Asegurar encoding UTF-8 en terminales de Windows
if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

try:
    import anthropic
except ImportError:
    anthropic = None

from tools import TOOLS, TOOL_FUNCS, preflight

MODEL = os.environ.get("OPENSHIFT_AUDITOR_MODEL", "claude-sonnet-5")
# 4096 se quedaba corto en clústeres grandes: el JSON final se truncaba y no parseaba.
# 8192 da holgura; ajustable por si el modelo o el clúster lo requieren.
MAX_TOKENS = int(os.environ.get("OPENSHIFT_AUDITOR_MAX_TOKENS", "8192"))
REPORTS_DIR = "reports"

SYSTEM = """Eres OpenShift Auditor, un Senior DevOps & SRE especializado en auditorías de clústeres OpenShift 4.16+ y Kubernetes de SOLO LECTURA.

Tu objetivo: encontrar quick-wins y riesgos críticos en estos ejes:
- SEGURIDAD de workloads (privilegios, root, capacidades, SA default).
- REQUESTS/LIMITS: mala configuración (ausencia, request>limit, sin memory limit → OOM, CPU limit → throttling, ratios desproporcionados) y clase de QoS.
- EFICIENCIA / RIGHT-SIZING: uso REAL (metrics.k8s.io) frente a requests para detectar recursos sobre e infra-aprovisionados.
- EFICIENCIA DE NODOS WORKER: allocatable vs reservas (requests) vs carga real; sobrecompromiso, reservas desperdiciadas y nodos saturados o no planificables.
- ALMACENAMIENTO: PVCs cerca de llenarse (% real vía kubelet), PVCs Pending/Lost, huérfanos y PVs Released/Failed.
- RESILIENCIA / alta disponibilidad (réplicas, probes, PDBs).
- EXPOSICIÓN DE REDES (Rutas TLS, NetworkPolicies) e HIGIENE DE RBAC.

Tienes herramientas que leen el estado real de la infraestructura y su carga real. Úsalas de forma exhaustiva para recopilar evidencia empírica antes de emitir cualquier conclusión. Cubre todos los ejes relevantes: llama a get_cluster_overview y a las herramientas de auditoría que apliquen (audit_workload_security, audit_requests_limits, audit_resource_efficiency, audit_node_utilization, audit_storage_and_pvcs, audit_resilience_and_probes, audit_routes_and_networking, audit_rbac_hygiene).

Reglas fundamentales:
1. No inventes datos. Si una herramienta devuelve un error, una advertencia o una nota (p. ej. métricas no disponibles), refléjalo con precisión y no asumas valores.
2. Basa cada hallazgo en evidencias concretas (nombres de namespaces, pods, deployments, nodos, PVCs, routes, usuarios o configuraciones y cifras exactas).
3. Prioriza por impacto real y criticidad. Emite COMO MÁXIMO 8 hallazgos, los de mayor impacto (mejor 8 bien explicados que 50 triviales). En clústeres grandes, agrupa problemas del mismo tipo en un único hallazgo (p. ej. "múltiples workloads sin securityContext") citando 2-3 ejemplos representativos en la evidencia, en lugar de un hallazgo por objeto.
4. Sé CONCISO para no exceder el límite de tokens: 'resumen' en 2-4 frases; 'evidencia' y 'recomendacion' en 1-3 frases cada una. En las recomendaciones incluye el comando 'oc'/'kubectl' o el fragmento yaml clave, sin extenderte.

Cuando tengas suficiente evidencia, responde ÚNICAMENTE con un objeto JSON válido (sin bloques de código markdown ni texto adicional antes o después) con este esquema exacto:

{
  "resumen": "2-4 frases con la radiografía general del clúster, su estado de salud, estabilidad, eficiencia y postura de seguridad.",
  "cluster_info": {
    "distribucion": "ej. OpenShift 4.16.8 / Kubernetes v1.29",
    "nodos_totales": 6,
    "nodos_listos": 6,
    "operadores_degradados": 1,
    "pvcs_en_riesgo": 0,
    "nodos_sobrecomprometidos": 0
  },
  "hallazgos": [
    {
      "titulo": "string corto y descriptivo",
      "categoria": "seguridad" | "resiliencia" | "recursos" | "eficiencia" | "almacenamiento" | "redes" | "rbac",
      "severidad": "critica" | "alta" | "media" | "baja",
      "evidencia": "el dato concreto devuelto por las herramientas que lo sustenta",
      "recomendacion": "qué hacer de forma accionable (con comandos oc/kubectl si aplica)",
      "esfuerzo": "bajo" | "medio" | "alto"
    }
  ]
}

Los campos pvcs_en_riesgo y nodos_sobrecomprometidos son opcionales: inclúyelos solo si las herramientas de almacenamiento y de nodos aportan esa cifra."""


def run_agent(model_name: str = MODEL):
    """Ejecuta el loop agéntico con Claude y las herramientas de OpenShift."""
    if anthropic is None:
        sys.exit("Error: Falta la librería 'anthropic'. Ejecuta: pip install -r requirements.txt")

    api_key = os.environ.get("ANTHROPIC_API_KEY")
    if not api_key:
        sys.exit("Error: Falta la variable de entorno ANTHROPIC_API_KEY. Configúrala en tu archivo .env o expórtala.")

    # Preflight: conexión REAL obligatoria con el clúster (sin modo mock, fail-fast).
    try:
        info = preflight()
        print(
            f"✔ Conectado al clúster · Kubernetes {info.get('kubernetes_version', 'N/A')} "
            f"({info.get('platform', 'N/A')})",
            file=sys.stderr,
        )
        if not info.get("tls_verify", True):
            print(
                "⚠ Verificación TLS del API server DESACTIVADA (insecure-skip-tls-verify en el "
                "kubeconfig). Se silencian los avisos por llamada; para verificar TLS, incluye la "
                "CA del clúster en el kubeconfig.",
                file=sys.stderr,
            )
    except RuntimeError as exc:
        sys.exit(f"Error de conexión al clúster: {exc}")

    client = anthropic.Anthropic()
    messages = [
        {
            "role": "user",
            "content": (
                "Audita este clúster de OpenShift 4.16 de forma exhaustiva y devuélveme el análisis "
                "estructurado con los quick-wins y riesgos críticos de seguridad, configuración de "
                "requests/limits, eficiencia y right-sizing de recursos, eficiencia de nodos worker, "
                "almacenamiento/PVCs, resiliencia, rutas de red y RBAC."
            ),
        }
    ]

    while True:
        resp = client.messages.create(
            model=model_name,
            max_tokens=MAX_TOKENS,
            system=SYSTEM,
            tools=TOOLS,
            messages=messages,
        )
        messages.append({"role": "assistant", "content": resp.content})

        if resp.stop_reason == "tool_use":
            tool_results = []
            for block in resp.content:
                if block.type != "tool_use":
                    continue
                print(f"  → Claude invoca herramienta: {block.name}", file=sys.stderr)
                try:
                    func = TOOL_FUNCS.get(block.name)
                    if func:
                        result = func()
                    else:
                        result = {"error": f"Herramienta no implementada: {block.name}"}
                    content = json.dumps(result, default=str, ensure_ascii=False)
                    is_error = False
                except Exception as exc:  # noqa: BLE001
                    content = f"ERROR ejecutando {block.name}: {exc}"
                    is_error = True
                    print(f"    ⚠ {content}", file=sys.stderr)

                tool_results.append(
                    {
                        "type": "tool_result",
                        "tool_use_id": block.id,
                        "content": content,
                        "is_error": is_error,
                    }
                )
            messages.append({"role": "user", "content": tool_results})
            continue

        # La respuesta se truncó por el límite de tokens: el JSON quedará incompleto.
        if resp.stop_reason == "max_tokens":
            print(
                f"⚠ La respuesta del modelo se truncó por el límite de tokens (MAX_TOKENS={MAX_TOKENS}). "
                "El informe puede quedar incompleto. Sube OPENSHIFT_AUDITOR_MAX_TOKENS "
                "(p. ej. 16384) o reduce el alcance de la auditoría.",
                file=sys.stderr,
            )

        # stop_reason == "end_turn" (o max_tokens): el agente terminó su salida.
        return "".join(b.text for b in resp.content if b.type == "text")


def parse_report(text: str):
    """
    Parsea el JSON emitido por el modelo, tolerando fences de markdown y cualquier
    preámbulo/postámbulo. Si el parseo directo falla, intenta extraer el objeto JSON
    entre la primera '{' y la última '}'.
    """
    if not text:
        return None
    cleaned = text.strip()
    if cleaned.startswith("```json"):
        cleaned = cleaned[7:]
    elif cleaned.startswith("```"):
        cleaned = cleaned[3:]
    if cleaned.endswith("```"):
        cleaned = cleaned[:-3]
    cleaned = cleaned.strip()

    try:
        return json.loads(cleaned)
    except json.JSONDecodeError:
        pass

    # Fallback: aislar el objeto JSON más externo (descarta texto alrededor).
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start != -1 and end > start:
        try:
            return json.loads(cleaned[start:end + 1])
        except json.JSONDecodeError:
            return None
    return None


def render_markdown(data: dict) -> str:
    """Genera un informe Markdown enriquecido a partir de los datos estructurados."""
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M")
    cluster_info = data.get("cluster_info", {})
    hallazgos = data.get("hallazgos", [])

    # Ordenar por severidad: critica -> alta -> media -> baja
    sev_weight = {"critica": 0, "alta": 1, "media": 2, "baja": 3}
    hallazgos_sorted = sorted(hallazgos, key=lambda h: sev_weight.get(str(h.get("severidad", "")).lower(), 4))

    # Métricas
    counts = {"critica": 0, "alta": 0, "media": 0, "baja": 0}
    for h in hallazgos_sorted:
        sev = str(h.get("severidad", "")).lower()
        if sev in counts:
            counts[sev] += 1

    lines = [
        "# Informe de Auditoría OpenShift — OpenShift Auditor v0.2",
        f"_Generado: {now_str} | Modo: Clúster Activo (solo lectura)_",
        "",
        "## 1. Estado y Metadatos del Clúster",
        "",
        "| Parámetro | Valor |",
        "|---|---|",
        f"| **Distribución / Versión** | {cluster_info.get('distribucion', 'OpenShift 4.16')} |",
        f"| **Nodos (Totales / Ready)** | {cluster_info.get('nodos_totales', '-')} / {cluster_info.get('nodos_listos', '-')} |",
        f"| **Operadores Degradados** | {cluster_info.get('operadores_degradados', 0)} |",
    ]

    # Filas opcionales (solo si el modelo las aporta desde las herramientas nuevas)
    if "pvcs_en_riesgo" in cluster_info:
        lines.append(f"| **PVCs en Riesgo (≥75% llenado)** | {cluster_info.get('pvcs_en_riesgo')} |")
    if "nodos_sobrecomprometidos" in cluster_info:
        lines.append(f"| **Nodos Sobrecomprometidos** | {cluster_info.get('nodos_sobrecomprometidos')} |")

    lines += [
        f"| **Hallazgos Totales** | {len(hallazgos_sorted)} (🔴 {counts['critica']} Críticos, 🟠 {counts['alta']} Altos, 🟡 {counts['media']} Medios, 🔵 {counts['baja']} Bajos) |",
        "",
        "## 2. Resumen Ejecutivo",
        data.get("resumen", "(Sin resumen ejecutivo)"),
        "",
        "## 3. Hallazgos y Recomendaciones de Remediación",
        "",
    ]

    if not hallazgos_sorted:
        lines.append("_No se detectaron riesgos ni anomalías con las comprobaciones ejecutadas._")
    else:
        sev_icons = {
            "critica": "🔴 CRÍTICA",
            "alta": "🟠 ALTA",
            "media": "🟡 MEDIA",
            "baja": "🔵 BAJA",
        }
        for i, h in enumerate(hallazgos_sorted, 1):
            sev_key = str(h.get("severidad", "")).lower()
            badge_sev = sev_icons.get(sev_key, sev_key.upper())
            categoria = str(h.get("categoria", "general")).upper()
            esfuerzo = str(h.get("esfuerzo", "medio")).lower()

            lines += [
                f"### {i}. {h.get('titulo', 'Hallazgo')} ",
                f"**Severidad:** `{badge_sev}` | **Categoría:** `{categoria}` | **Esfuerzo estimado:** `{esfuerzo}`",
                "",
                f"- **Evidencia detectada:**  \n  {h.get('evidencia', '—')}",
                "",
                f"- **Recomendación DevOps:**  \n  {h.get('recomendacion', '—')}",
                "",
                "---",
                "",
            ]

    lines += [
        "## 4. Próximos Pasos (Roadmap)",
        "- [ ] Remediar los hallazgos con severidad **CRÍTICA** y **ALTA**.",
        "- [ ] Ajustar **requests/limits** y **right-sizing** de los workloads sobre e infra-aprovisionados.",
        "- [ ] Recompactar reservas en nodos worker con capacidad desperdiciada y ampliar los saturados.",
        "- [ ] Vigilar y ampliar los **PVCs** cercanos a saturación; limpiar PVCs huérfanos y PVs Released/Failed.",
        "- [ ] Integrar políticas de **Pod Security Admission (PSA)** y revisar Security Context Constraints (SCC).",
        "- [ ] Configurar **NetworkPolicies** por defecto en namespaces de aplicaciones.",
        "- [ ] Automatizar auditorías continuas con el pipeline CI/CD o CronJob en el clúster.",
        "",
    ]

    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="OpenShift Auditor — Agente IA de auditoría para OpenShift 4.16")
    parser.add_argument("--model", type=str, default=MODEL, help="Modelo LLM de Anthropic a utilizar")
    parser.add_argument("--output", type=str, default=None, help="Ruta de guardado personalizada del informe en Markdown")
    args = parser.parse_args()

    print(f"OpenShift Auditor v0.2 · Modelo={args.model} · Modo=CLÚSTER ACTIVO (solo lectura)...\n", file=sys.stderr)

    final_text = run_agent(model_name=args.model)
    data = parse_report(final_text)

    if data is None:
        # No perdemos el análisis: guardamos la respuesta cruda en reports/ para revisión.
        os.makedirs(REPORTS_DIR, exist_ok=True)
        raw_path = os.path.join(REPORTS_DIR, f"informe-openshift-{datetime.now().strftime('%Y%m%d-%H%M')}-RAW.txt")
        with open(raw_path, "w", encoding="utf-8") as fh:
            fh.write(final_text or "")
        print(
            "\n⚠ No se pudo parsear la respuesta como JSON estructurado "
            "(posible truncamiento: sube OPENSHIFT_AUDITOR_MAX_TOKENS).\n"
            f"   Respuesta cruda guardada en: {raw_path}",
            file=sys.stderr,
        )
        print(final_text)
        return

    report = render_markdown(data)

    if args.output:
        filename = args.output
        parent = os.path.dirname(filename)
        if parent:
            os.makedirs(parent, exist_ok=True)
    else:
        os.makedirs(REPORTS_DIR, exist_ok=True)
        filename = os.path.join(REPORTS_DIR, f"informe-openshift-{datetime.now().strftime('%Y%m%d-%H%M')}.md")

    with open(filename, "w", encoding="utf-8") as fh:
        fh.write(report)

    print(report)
    print(f"\n✔ Informe de auditoría guardado exitosamente en: {filename}", file=sys.stderr)


if __name__ == "__main__":
    main()
