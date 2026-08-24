"""
OpenShift Auditor v0.1 — Agente inteligente de auditoría para OpenShift 4.16+ / Kubernetes (solo lectura).

Flujo Agéntico (inspirado en la arquitectura de Sophia):
  1. Le damos al modelo (Claude) el objetivo de auditar el clúster y las herramientas read-only.
  2. El modelo decide autónomamente qué herramienta invocar en cada paso.
  3. Ejecutamos la herramienta en el clúster (o mock) y le devolvemos los datos estructurados.
  4. Repite el loop hasta recopilar evidencia concluyente y emite el informe estructurado en JSON.
  5. Parseamos y renderizamos un informe profesional en Markdown con recomendaciones DevOps.

Uso:
    python auditor.py                         # Ejecuta con el clúster activo o auto-fallback a mock
    python auditor.py --mock                  # Fuerza el modo Mock de prueba (sin clúster)
    python auditor.py --output mi-informe.md  # Guarda en archivo personalizado
    OPENSHIFT_AUDITOR_MODEL=claude-opus-4-8 python auditor.py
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

from tools import TOOLS, TOOL_FUNCS

MODEL = os.environ.get("OPENSHIFT_AUDITOR_MODEL", "claude-sonnet-5")
MAX_TOKENS = 4096

SYSTEM = """Eres OpenShift Auditor, un Senior DevOps & SRE especializado en auditorías de clústeres OpenShift 4.16+ y Kubernetes de SOLO LECTURA.

Tu objetivo: encontrar quick-wins y riesgos críticos de SEGURIDAD, RESILIENCIA (alta disponibilidad), EFICIENCIA/RECURSOS, EXPOSICIÓN DE REDES (Rutas TLS, NetworkPolicies) e HIGIENE DE RBAC.

Tienes a tu disposición herramientas que leen el estado real de la infraestructura (ClusterOperators, Workloads, Pods, Quotas, Routes, RBAC). Úsalas para recopilar evidencia empírica antes de emitir cualquier conclusión.

Reglas fundamentales:
1. No inventes datos. Si una herramienta devuelve un error o advertencia, refléjalo con precisión.
2. Basa cada hallazgo en evidencias concretas (nombres de namespaces, pods, deployments, routes, usuarios o configuraciones exactas).
3. Prioriza por impacto real y criticidad para el negocio y la estabilidad del clúster (mejor 5-7 hallazgos de alto impacto bien explicados con remediación que una lista de 50 advertencias triviales).
4. En las recomendaciones, sé muy concreto: incluye cambios de manifiesto yaml o comandos de 'oc' / 'kubectl' cuando aporte valor DevOps.

Cuando tengas suficiente evidencia, responde ÚNICAMENTE con un objeto JSON válido (sin bloques ```json ni texto adicional antes o después) con este esquema exacto:

{
  "resumen": "2-4 frases con la radiografía general del clúster, su estado de salud, estabilidad y postura de seguridad.",
  "cluster_info": {
    "distribucion": "ej. OpenShift 4.16.8 / Kubernetes v1.29",
    "nodos_totales": 6,
    "nodos_listos": 6,
    "operadores_degradados": 1
  },
  "hallazgos": [
    {
      "titulo": "string corto y descriptivo",
      "categoria": "seguridad" | "resiliencia" | "recursos" | "redes" | "rbac",
      "severidad": "critica" | "alta" | "media" | "baja",
      "evidencia": "el dato concreto devuelto por las herramientas que lo sustenta",
      "recomendacion": "qué hacer de forma accionable (con comandos oc/kubectl si aplica)",
      "esfuerzo": "bajo" | "medio" | "alto"
    }
  ]
}"""


def run_agent(model_name: str = MODEL):
    """Ejecuta el loop agéntico con Claude y las herramientas de OpenShift."""
    if anthropic is None:
        sys.exit("Error: Falta la librería 'anthropic'. Ejecuta: pip install -r requirements.txt")

    api_key = os.environ.get("ANTHROPIC_API_KEY")
    if not api_key:
        sys.exit("Error: Falta la variable de entorno ANTHROPIC_API_KEY. Configúrala en tu archivo .env o expórtala.")

    client = anthropic.Anthropic()
    messages = [
        {
            "role": "user",
            "content": "Audita este clúster de OpenShift 4.16 y devuélveme el análisis estructurado con los quick-wins y riesgos críticos de seguridad, resiliencia, recursos, rutas de red y RBAC.",
        }
    ]
    print(f"Mensaje enviado a claude: {messages}")
    exit(1)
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

        # stop_reason == "end_turn": El agente completó su auditoría
        return "".join(b.text for b in resp.content if b.type == "text")


def parse_report(text: str):
    """Limpia fences de código markdown y parsea el JSON emitido por el modelo."""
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
        "# Informe de Auditoría OpenShift — OpenShift Auditor v0.1",
        f"_Generado: {now_str} | Modo: {'Simulado / Mock' if os.environ.get('MOCK_CLUSTER') == 'true' else 'Clúster Activo'}_",
        "",
        "## 1. Estado y Metadatos del Clúster",
        "",
        "| Parámetro | Valor |",
        "|---|---|",
        f"| **Distribución / Versión** | {cluster_info.get('distribucion', 'OpenShift 4.16')} |",
        f"| **Nodos (Totales / Ready)** | {cluster_info.get('nodos_totales', '-')} / {cluster_info.get('nodos_listos', '-')} |",
        f"| **Operadores Degradados** | {cluster_info.get('operadores_degradados', 0)} |",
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
        "- [ ] Integrar políticas de **Pod Security Admission (PSA)** y revisar Security Context Constraints (SCC).",
        "- [ ] Configurar **NetworkPolicies** por defecto en namespaces de aplicaciones.",
        "- [ ] Automatizar auditorías continuas con el pipeline CI/CD o CronJob en el clúster.",
        "",
    ]

    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="OpenShift Auditor — Agente IA de auditoría para OpenShift 4.16")
    parser.add_argument("--mock", action="store_true", help="Fuerza la ejecución con datos mockeados de OpenShift 4.16")
    parser.add_argument("--model", type=str, default=MODEL, help="Modelo LLM de Anthropic a utilizar")
    parser.add_argument("--output", type=str, default=None, help="Ruta de guardado personalizada del informe en Markdown")
    args = parser.parse_args()

    if args.mock:
        os.environ["MOCK_CLUSTER"] = "true"

    mode_label = "MOCK SIMULADO (OpenShift 4.16)" if os.environ.get("MOCK_CLUSTER") == "true" else "CLÚSTER ACTIVO"
    print(f"OpenShift Auditor v0.1 · Modelo={args.model} · Modo={mode_label}...\n", file=sys.stderr)

    final_text = run_agent(model_name=args.model)
    data = parse_report(final_text)

    if data is None:
        print("\n⚠ No se pudo parsear la respuesta como JSON estructurado. Respuesta cruda:\n", file=sys.stderr)
        print(final_text)
        return

    report = render_markdown(data)
    filename = args.output or f"informe-openshift-{datetime.now().strftime('%Y%m%d-%H%M')}.md"
    with open(filename, "w", encoding="utf-8") as fh:
        fh.write(report)

    print(report)
    print(f"\n✔ Informe de auditoría guardado exitosamente en: {filename}", file=sys.stderr)


if __name__ == "__main__":
    main()
