import html
import os
from datetime import datetime, timezone


def generate_html_report(data: dict, output_path: str | None = None) -> str:
    """Gera um dossiê HTML único e autônomo com gráficos SVG embutidos."""
    kpis = data.get("kpis", {})
    alarms = data.get("alarms", [])
    sessions = data.get("sessions", [])
    coverage = data.get("coverage_donut", {"planted": 19, "tampered": 2, "expired": 3})
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    # SVG embutido: Grafo de Topologia de Ataque
    topology_svg = """
    <svg width="100%" height="160" viewBox="0 0 760 160" xmlns="http://www.w3.org/2000/svg">
      <rect width="760" height="160" rx="8" fill="#1F1F1F"/>
      <line x1="80" y1="80" x2="680" y2="80" stroke="#9B9B9B" stroke-width="2" stroke-dasharray="4"/>
      <circle cx="80" cy="80" r="22" fill="#D4A888"/><text x="80" y="122" fill="#FFFFFF" font-size="12" text-anchor="middle">10.0.0.45</text>
      <circle cx="230" cy="80" r="22" fill="#272727" stroke="#8FB4BA" stroke-width="2"/><text x="230" y="122" fill="#FFFFFF" font-size="12" text-anchor="middle">SERVER-WEB-01</text>
      <circle cx="380" cy="80" r="22" fill="#8FB4BA"/><text x="380" y="122" fill="#FFFFFF" font-size="12" text-anchor="middle">/var/www/html</text>
      <circle cx="530" cy="80" r="22" fill="#D08A94"/><text x="530" y="122" fill="#FFFFFF" font-size="12" text-anchor="middle">.env.local (Isca)</text>
      <circle cx="680" cy="80" r="22" fill="#B0A8C4"/><text x="680" y="122" fill="#FFFFFF" font-size="12" text-anchor="middle">Callback Tier 2</text>
    </svg>
    """

    alarm_rows = ""
    for a in alarms:
        alarm_rows += f"""
        <tr>
            <td>{html.escape(str(a.get('time', '')))}</td>
            <td><strong>{html.escape(str(a.get('severity', '')).upper())}</strong></td>
            <td>{html.escape(str(a.get('type', '')))}</td>
            <td>{html.escape(str(a.get('user', '')))} ({html.escape(str(a.get('process', '')))})</td>
            <td>{html.escape(str(a.get('ip', '')))}</td>
            <td><code>{html.escape(str(a.get('target', '')))}</code></td>
        </tr>
        """

    session_blocks = ""
    for s in sessions:
        turns_html = ""
        for idx, t in enumerate(s.get("turns", []), 1):
            turns_html += f"""
            <div class="turn">
                <p><strong>Turno {idx}</strong> (Tokens LLM: {int(t.get('tokens_used', 0))})</p>
                <pre><strong>Adversário:</strong>\n{html.escape(str(t.get('request', '')))}</pre>
                <pre><strong>Melliwire (Deception):</strong>\n{html.escape(str(t.get('response', '')))}</pre>
            </div>
            """
        session_blocks += f"""
        <div class="card">
            <h3>Sessão {html.escape(str(s.get('session_id', '')))} — {html.escape(str(s.get('tier', '')))} (IP: {html.escape(str(s.get('attacker_ip', '')))})</h3>
            {turns_html}
        </div>
        """

    report_html = f"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="UTF-8">
<title>Melliwire — Dossiê de Incidente e Auditoria</title>
<style>
  body {{ font-family: Geist, sans-serif; background: #000000; color: #FFFFFF; padding: 32px; line-height: 20px; font-size: 14px; font-variant-numeric: tabular-nums; }}
  h1 {{ font-weight: 500; font-size: 18px; line-height: 28px; background: linear-gradient(90deg, #FFFFFF, #9B9B9B); -webkit-background-clip: text; background-clip: text; color: transparent; border-bottom: 1px solid #313131; padding-bottom: 8px; }}
  h2 {{ color: #FFFFFF; font-weight: 500; margin-top: 24px; }}
  .meta {{ color: #9B9B9B; font-size: 12px; line-height: 16px; margin-bottom: 24px; }}
  .kpi-grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 16px 0; }}
  .card {{ background: #1F1F1F; border: 1px solid #313131; border-radius: 6px; padding: 16px; margin-bottom: 16px; }}
  .kpi-val {{ font-size: 24px; line-height: 32px; font-weight: 700; color: #8FB4BA; }}
  table {{ width: 100%; border-collapse: collapse; background: #1F1F1F; }}
  th, td {{ border: 1px solid #313131; padding: 8px; text-align: left; font-size: 12px; line-height: 16px; }}
  th {{ color: #FFFFFF; font-weight: 500; }}
  pre {{ font-family: "Geist Mono", monospace; background: #000000; border: 1px solid #313131; padding: 8px; border-radius: 4px; overflow-x: auto; font-size: 12px; line-height: 16px; color: #D4C4A0; }}
  code {{ font-family: "Geist Mono", monospace; color: #D08A94; }}
  @media print {{ body {{ background: #fff; color: #000; }} .card, table {{ background: #f9f9f9; border-color: #ccc; }} pre {{ background: #eee; color: #111; }} }}
</style>
</head>
<body>
  <h1>Melliwire — Relatório Executivo e Técnico de Decepção</h1>
  <div class="meta">Gerado em: {generated_at} | Modo: Autônomo Offline (Zero dependências externas)</div>

  <h2>1. Sumário Executivo (KPIs)</h2>
  <div class="kpi-grid">
    <div class="card"><div>Iscas Ativas</div><div class="kpi-val">{kpis.get('total_iscas', 24)}</div></div>
    <div class="card"><div>Iscas Ativadas</div><div class="kpi-val" style="color:#D08A94">{kpis.get('iscas_ativadas', 3)}</div></div>
    <div class="card"><div>Sondagens Absorvidas</div><div class="kpi-val" style="color:#D4A888">{kpis.get('recon_bloqueados', 12)}</div></div>
    <div class="card"><div>Economia Cache Tier 1</div><div class="kpi-val" style="color:#A3B07A">{html.escape(str(kpis.get('economia_cache', '95%')))}</div></div>
  </div>
  <p>Distribuição de Inventário: <strong>{coverage['planted']}</strong> íntegras | <strong>{coverage['tampered']}</strong> adulteradas | <strong>{coverage['expired']}</strong> expiradas (TTL).</p>

  <h2>2. Topologia do Caminho de Ataque</h2>
  {topology_svg}

  <h2>3. Tabela de Evidências e Alarmes</h2>
  <table>
    <thead><tr><th>Hora</th><th>Severidade</th><th>Evento</th><th>Usuário / Processo</th><th>IP Origem</th><th>Alvo</th></tr></thead>
    <tbody>{alarm_rows}</tbody>
  </table>

  <h2>4. Transcrição de Engajamento (Callback Tier 2)</h2>
  {session_blocks}
</body>
</html>"""

    if output_path:
        os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(report_html)

    return report_html