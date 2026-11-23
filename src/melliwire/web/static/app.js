let currentTab = 'panorama';
let shownTab = null;
let severityFilter = 'all';

// Proteção anti-XSS para textos que vêm da API
function escapeHtml(str) {
    if (str === null || str === undefined) return '';
    return String(str)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

// Extrai o token de sessão gerado pelo server.py na URL (?token=...)
function getSessionToken() {
    const urlParams = new URLSearchParams(window.location.search);
    return urlParams.get('token') || '';
}

// Garante envio de credenciais e token em todas as chamadas GET/POST
async function fetchSecure(url, options = {}) {
    const token = getSessionToken();
    const headers = { ...(options.headers || {}) };
    if (token) {
        headers['X-Session-Token'] = token;
    }

    const separator = url.includes('?') ? '&' : '?';
    const finalUrl = token ? `${url}${separator}token=${encodeURIComponent(token)}` : url;

    return fetch(finalUrl, {
        credentials: 'same-origin',
        ...options,
        headers,
    });
}

// Trunca caminhos longos do Windows (HarddiskVolume, UNC, 8.3) preservando tooltip completo
function renderPath(path) {
    if (!path || path === '-') return '-';
    const safe = escapeHtml(path);
    return `<code title="${safe}" style="display:inline-block; max-width:250px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; vertical-align:bottom;">${safe}</code>`;
}

// Troca de abas
function openTab(tabName) {
    currentTab = tabName;
    document.querySelectorAll('.tab-btn').forEach(btn => {
        btn.classList.toggle('active', btn.dataset.tab === tabName);
    });
    renderCurrentTab();
}

// Envio de ações (Aprovar / Ack) com sessão e proteção CSRF
async function postAction(url) {
    await fetchSecure(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
    });
    renderCurrentTab();
}

// Renderiza a aba atual
async function renderCurrentTab() {
    const area = document.getElementById('content-area');
    const badge = document.getElementById('status-badge');

    try {
        if (currentTab === 'panorama') {
            const [panRes, anaRes] = await Promise.all([
                fetchSecure('/api/v1/panorama'),
                fetchSecure('/api/v1/analytics')
            ]);
            if (!panRes.ok || !anaRes.ok) throw new Error('Falha na API');
            const pan = await panRes.json();
            const ana = await anaRes.json();
            const k = pan.kpis;

            area.innerHTML = `
                <div class="card" style="display:flex; justify-content:space-between; flex-wrap:wrap; gap:10px;">
                    <span><strong>1. Mapeamento:</strong> <span style="color:var(--accent-green)">● ${escapeHtml(pan.pipeline_status.mapping)}</span></span>
                    <span><strong>2. Plantio:</strong> <span style="color:var(--accent-green)">● ${escapeHtml(pan.pipeline_status.planting)}</span></span>
                    <span><strong>3. Detecção Host:</strong> <span style="color:var(--accent-green)">● ${escapeHtml(pan.pipeline_status.detection)}</span></span>
                    <span><strong>4. Callback LLM:</strong> <span style="color:var(--accent-green)">● ${escapeHtml(pan.pipeline_status.engagement)}</span></span>
                </div>

                <div style="display:grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap:16px; margin-bottom:24px;">
                    <div class="card"><div style="color:var(--fg-muted)">Iscas Plantadas</div><div style="font-size:24px; line-height:32px; color:var(--accent-blue)">${k.total_iscas}</div></div>
                    <div class="card"><div style="color:var(--fg-muted)">Iscas Ativadas</div><div style="font-size:24px; line-height:32px; color:var(--accent-pink)">${k.iscas_ativadas}</div></div>
                    <div class="card"><div style="color:var(--fg-muted)">Sondagens (Recon)</div><div style="font-size:24px; line-height:32px; color:var(--accent-orange)">${k.recon_bloqueados}</div></div>
                    <div class="card"><div style="color:var(--fg-muted)">Turnos Tier 2 (LLM)</div><div style="font-size:24px; line-height:32px; color:var(--accent-purple)">${k.sessoes_tier2_llm}</div></div>
                    <div class="card"><div style="color:var(--fg-muted)">Economia Cache Tier 1</div><div style="font-size:24px; line-height:32px; color:var(--accent-green)">${escapeHtml(k.economia_cache)}</div></div>
                    <div class="card"><div style="color:var(--fg-muted)">Cota Tokens LLM</div><div style="font-size:20px; line-height:28px; color:var(--accent-yellow)">${k.consumo_tokens_llm} / ${k.teto_tokens_llm}</div></div>
                </div>

                <div style="display:grid; grid-template-columns: 2fr 1fr; gap:24px;">
                    <div class="card">
                        <h3 style="margin-bottom:12px">Série Temporal de Eventos (Timeline)</h3>
                        <div id="timeline-chart"></div>
                        <div style="font-size:12px; color:var(--fg-muted); margin-top:8px;">
                            <span style="color:var(--accent-blue)">■ Recon</span> &nbsp;
                            <span style="color:var(--accent-yellow)">■ Leitura</span> &nbsp;
                            <span style="color:var(--accent-pink)">■ Adulteração</span> &nbsp;
                            <span style="color:var(--accent-purple)">■ Callback</span>
                        </div>
                    </div>
                    <div class="card">
                        <h3 style="margin-bottom:12px">Estado da Cobertura</h3>
                        <div id="donut-chart"></div>
                        <div style="font-size:12px; color:var(--fg-muted); text-align:center;">
                            <span style="color:var(--accent-green)">● Íntegras</span> &nbsp;
                            <span style="color:var(--accent-pink)">● Tocadas</span> &nbsp;
                            <span>● Expiradas</span>
                        </div>
                    </div>
                </div>

                <div class="card">
                    <h3 style="margin-bottom:12px">Grafo de Topologia e Caminho de Ataque</h3>
                    <div id="topology-graph"></div>
                </div>

                <div class="card">
                    <h3 style="margin-bottom:12px">Saúde dos Hosts Enrolados (SACL & Heartbeat)</h3>
                    ${ana.host_health.map(h => `
                        <div style="display:flex; justify-content:space-between; padding:8px 0; border-bottom:1px solid var(--bg-hover);">
                            <span><code>${escapeHtml(h.hostname)}</code></span>
                            <span>Heartbeat: ${escapeHtml(h.last_heartbeat)}</span>
                            <span>Auditoria: ${escapeHtml(h.audit)}</span>
                            <span class="${h.status === 'online' ? 'status-online' : h.status === 'blind' ? 'status-blind' : 'status-offline'}" style="padding:2px 8px; border-radius:4px; font-size:12px;">${escapeHtml(h.status).toUpperCase()}</span>
                        </div>
                    `).join('')}
                </div>
            `;

            if (window.renderAllCharts) {
                window.renderAllCharts(ana);
            }

        } else if (currentTab === 'mapa') {
            const res = await fetchSecure('/api/v1/heatmap');
            if (!res.ok) throw new Error('Falha na API');
            const data = await res.json();

            area.innerHTML = `
                <div class="card">
                    <h3 style="margin-bottom:12px">Mapa de Superfície de Ataque & Zonas Aprovadas (MapDigest)</h3>
                    ${data.tree.map(node => {
                        const color = node.status === 'isca_tocada' ? 'var(--accent-pink)'
                                    : node.status === 'recon_burst' ? 'var(--accent-orange)'
                                    : 'var(--accent-green)';
                        return `
                            <div style="padding:12px; margin-bottom:8px; background:var(--bg-base); border-left:4px solid ${color}; border-radius:4px; display:flex; justify-content:space-between; align-items:center;">
                                <div>
                                    ${renderPath(node.path)}
                                    <div style="font-size:12px; color:var(--fg-muted); margin-top:4px;">${escapeHtml(node.note)}</div>
                                </div>
                                <div style="text-align:right; font-size:12px;">
                                    <div>Zona: <strong>${escapeHtml(node.zone)}</strong></div>
                                    <div style="color:${color}; font-weight:bold;">${escapeHtml(node.status).toUpperCase()}</div>
                                </div>
                            </div>
                        `;
                    }).join('')}
                </div>
            `;

        } else if (currentTab === 'codigo') {
            const res = await fetchSecure('/api/v1/repo-map');
            if (!res.ok) throw new Error('Falha na API');
            const data = await res.json();
            const form = document.getElementById('repo-map-form');
            if (!form || form.parentElement !== area) {
                area.innerHTML = `
                    <form id="repo-map-form" class="card repo-map-form">
                        <input id="repo-map-path" type="text" spellcheck="false" autocomplete="off" placeholder="C:\\repo">
                        <button type="submit" class="btn">Mapear</button>
                        <p id="repo-map-status"></p>
                    </form>
                    <div id="repo-map-body"></div>
                `;
                document.getElementById('repo-map-form').addEventListener('submit', async (event) => {
                    event.preventDefault();
                    const input = document.getElementById('repo-map-path');
                    await fetchSecure('/api/v1/repo-map', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ path: input ? input.value : '' }),
                    });
                    renderCurrentTab();
                });
            }
            paintRepoMap(data);

        } else if (currentTab === 'iscas') {
            const [tokRes, almRes] = await Promise.all([
                fetchSecure('/api/v1/tokens'),
                fetchSecure('/api/v1/alarms')
            ]);
            if (!tokRes.ok || !almRes.ok) throw new Error('Falha na API');
            const tokData = await tokRes.json();
            const almData = await almRes.json();
            const filteredAlarms = severityFilter === 'all'
                ? almData.alarms
                : almData.alarms.filter(a => a.severity === severityFilter);

            area.innerHTML = `
                ${tokData.drafts && tokData.drafts.length ? `
                <div class="card" style="border-color:var(--accent-yellow);">
                    <h3 style="color:var(--accent-yellow); margin-bottom:10px;">Propostas Estáticas Aguardando Aprovação (Draft)</h3>
                    ${tokData.drafts.map(d => `
                        <div style="display:flex; justify-content:space-between; align-items:center; padding:8px 0;">
                            <div>${renderPath(d.path)} (${escapeHtml(d.kind)}) — <span style="color:var(--fg-muted)">${escapeHtml(d.reason)}</span></div>
                            <button onclick="postAction('/api/v1/drafts/approve/${escapeHtml(d.id)}')" class="btn-approve">Aprovar Plantio</button>
                        </div>
                    `).join('')}
                </div>` : ''}

                <div class="card">
                    <h3 style="margin-bottom:12px">Inventário de Iscas Ativas & TTL</h3>
                    <table style="width:100%; border-collapse:collapse; text-align:left;">
                        <thead><tr style="border-bottom:1px solid var(--bg-hover); color:var(--fg-muted);"><th>ID</th><th>Classe</th><th>Caminho</th><th>Origem</th><th>Estado</th><th>Expira em</th></tr></thead>
                        <tbody>
                            ${tokData.tokens ? tokData.tokens.map(t => `
                                <tr style="border-bottom:1px solid var(--bg-hover);">
                                    <td style="padding:8px 0;"><code>${escapeHtml(t.id)}</code></td>
                                    <td>${escapeHtml(t.kind)}</td>
                                    <td>${renderPath(t.path)}</td>
                                    <td>${escapeHtml(t.origin)}</td>
                                    <td style="color:${t.state === 'tampered' ? 'var(--accent-pink)' : 'var(--accent-green)'}">${escapeHtml(t.state)}</td>
                                    <td>${escapeHtml(t.expires_at || 'Permanente')}</td>
                                </tr>
                            `).join('') : ''}
                        </tbody>
                    </table>
                </div>

                <div class="card">
                    <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:10px;">
                        <h3>Linha do Tempo de Alarmes</h3>
                        <div>
                            Filtro:
                            <button onclick="severityFilter='all';renderCurrentTab()" class="tab-btn" style="padding:4px 8px;">Todos</button>
                            <button onclick="severityFilter='high';renderCurrentTab()" class="tab-btn" style="padding:4px 8px; color:var(--accent-pink)">High</button>
                            <button onclick="severityFilter='medium';renderCurrentTab()" class="tab-btn" style="padding:4px 8px; color:var(--accent-orange)">Medium</button>
                            <button onclick="severityFilter='low';renderCurrentTab()" class="tab-btn" style="padding:4px 8px; color:var(--accent-blue)">Low</button>
                        </div>
                    </div>
                    <table style="width:100%; border-collapse:collapse; text-align:left;">
                        <thead><tr style="border-bottom:1px solid var(--bg-hover); color:var(--fg-muted);"><th>Data/Hora</th><th>Sev.</th><th>Origem / Tipo</th><th>Usuário / Processo</th><th>IP</th><th>Alvo</th><th>Ação</th></tr></thead>
                        <tbody>
                            ${filteredAlarms.map(a => {
                                const isBlind = a.origin === 'blind';
                                const isSelftest = a.origin === 'selftest';
                                const originColor = isBlind ? 'var(--accent-pink)' : isSelftest ? 'var(--accent-purple)' : 'var(--fg-muted)';
                                const user = escapeHtml(a.user_name || a.user || '-');
                                const proc = escapeHtml(a.process_name || a.process || '-');
                                const pid = a.process_id ? ` (${escapeHtml(a.process_id)})` : '';

                                return `
                                <tr style="border-bottom:1px solid var(--bg-hover);">
                                    <td style="padding:8px 0;">${escapeHtml(a.occurred_at || a.time)}</td>
                                    <td style="color:${a.severity === 'high' ? 'var(--accent-pink)' : a.severity === 'medium' ? 'var(--accent-orange)' : 'var(--accent-blue)'}">${escapeHtml(a.severity).toUpperCase()}</td>
                                    <td>
                                        <div style="color:${originColor}; font-weight:${isBlind || isSelftest ? 'bold' : 'normal'}">${escapeHtml(a.origin || 'file')}</div>
                                        <div style="font-size:11px; color:var(--fg-muted)">${escapeHtml(a.kind || a.type)}</div>
                                    </td>
                                    <td>${user} / ${proc}${pid}</td>
                                    <td>${escapeHtml(a.remote_addr || a.ip || '-')}</td>
                                    <td>${renderPath(a.object_name || a.target || '-')}</td>
                                    <td>${a.state === 'acknowledged' ? '<span style="color:var(--fg-muted)">Reconhecido</span>' : `<button onclick="postAction('/api/v1/alarms/ack/${escapeHtml(a.id)}')" class="btn-ack">Ack</button>`}</td>
                                </tr>
                                `;
                            }).join('')}
                        </tbody>
                    </table>
                </div>
            `;

        } else if (currentTab === 'sessoes') {
            const res = await fetchSecure('/api/v1/sessions');
            if (!res.ok) throw new Error('Falha na API');
            const data = await res.json();

            area.innerHTML = data.sessions.map(s => {
                const tierLabel = (s.tier || '').includes('tier2_llm') ? 'Tier 2 (LLM Stateful)' : 'Tier 1 (Cache / Scanner)';
                return `
                    <div class="card">
                        <div style="display:flex; justify-content:space-between; margin-bottom:12px; border-bottom:1px solid var(--bg-hover); padding-bottom:8px;">
                            <span><strong>Sessão:</strong> <code>${escapeHtml(s.session_id || s.id)}</code> — <span style="color:var(--accent-purple)">${escapeHtml(tierLabel)}</span></span>
                            <span>IP Atacante: <code>${escapeHtml(s.attacker_ip || s.remote_addr)}</code> | Início: ${escapeHtml(s.started_at || s.created_at)}</span>
                        </div>
                        ${s.turns.map((t, i) => `
                            <div style="display:grid; grid-template-columns: 1fr 1fr; gap:12px; margin-bottom:12px;">
                                <div>
                                    <div style="font-size:12px; color:var(--accent-pink); margin-bottom:4px;">Turno ${i + 1} — Requisição do Adversário</div>
                                    <pre style="white-space:pre-wrap; padding:10px;">${escapeHtml(t.request)}</pre>
                                </div>
                                <div>
                                    <div style="font-size:12px; color:var(--accent-green); margin-bottom:4px;">Resposta Simulada (Tokens LLM: ${t.tokens_used})</div>
                                    <pre style="white-space:pre-wrap; padding:10px;">${escapeHtml(t.response)}</pre>
                                </div>
                            </div>
                        `).join('')}
                    </div>
                `;
            }).join('');
        }

        badge.className = 'status-online';
        badge.textContent = 'Servidor: Online';
        playEntrance(area);
    } catch (err) {
        badge.className = 'status-offline';
        badge.textContent = 'Servidor: Offline';
    }
}

// Polling a cada 3 segundos, conforme a arquitetura
setInterval(renderCurrentTab, 3000);
renderCurrentTab();

function paintRepoMap(data) {
    const status = document.getElementById('repo-map-status');
    const body = document.getElementById('repo-map-body');
    if (status) status.textContent = data.status || '';
    if (!body) return;
    const signature = JSON.stringify({
        empty: data.empty,
        message: data.message,
        sections: data.sections,
        holes: data.holes,
        calls: data.calls,
    });
    if (body.dataset.signature === signature) return;
    body.dataset.signature = signature;
    if (data.empty) {
        body.innerHTML = `<div class="card">${escapeHtml(data.message)}</div>`;
        return;
    }
    body.innerHTML = `
        <div class="card">
            <h3 style="margin-bottom:8px">Quem chama quem</h3>
            <p style="color:var(--fg-muted)">Quem chama fica à esquerda. O número ao lado de cada grupo é a prioridade de proteção.</p>
            <div id="call-map" class="call-map"></div>
        </div>
        <div style="display:grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap:16px;">
            ${data.sections.map(section => `
                <div class="card">
                    <h3 style="margin-bottom:8px">${escapeHtml(section.title)}  ${section.score}</h3>
                    ${section.lines.map(line => `<div style="font-family:var(--font-mono); white-space:pre;">${escapeHtml(line)}</div>`).join('')}
                </div>
            `).join('')}
        </div>
        ${data.holes.length ? `
        <div class="card" style="border-color:var(--accent-orange);">
            <h3 style="margin-bottom:8px; color:var(--accent-orange)">Holes</h3>
            ${data.holes.map(line => `<div>${escapeHtml(line)}</div>`).join('')}
        </div>` : ''}
    `;
    if (window.renderCallMap) window.renderCallMap('call-map', data.calls);
}

function playEntrance(area) {
    if (shownTab === currentTab) return;
    shownTab = currentTab;
    if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
        area.classList.remove('is-entering');
        return;
    }
    area.classList.remove('is-entering');
    void area.offsetWidth;
    area.classList.add('is-entering');
}

document.getElementById('content-area').addEventListener('animationend', (event) => {
    if (event.animationName !== 'card-rise') return;
    const area = event.currentTarget;
    const running = area.getAnimations({ subtree: true }).some(
        (anim) => anim.animationName === 'card-rise' && anim.playState === 'running'
    );
    if (!running) area.classList.remove('is-entering');
});