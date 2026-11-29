let currentTab = 'panorama';
let shownTab = null;
let severityFilter = 'all';
let showRemovedAndAck = false;
let showBlindAlarms = false;
let iscasFlight = false;
let iscasAgain = false;
let iscasSubmit = false;
let iscasEpoch = 0;

function iscasChecked() {
    const area = document.getElementById('content-area');
    return !!(area && area.querySelector('[data-isca-form] input[type="checkbox"]:checked'));
}

function iscasHold() {
    return iscasSubmit || iscasChecked();
}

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

    const res = await fetch(finalUrl, {
        credentials: 'same-origin',
        ...options,
        headers,
    });
    // #region agent log
    if (!res.ok) {
        fetch('http://127.0.0.1:7429/ingest/49b508fb-a4a4-4f01-88d6-f297291eeb76',{method:'POST',headers:{'Content-Type':'application/json','X-Debug-Session-Id':'313380'},body:JSON.stringify({sessionId:'313380',runId:'run1',hypothesisId:'H1,H2,H4,H5',location:'app.js:fetchSecure',message:'non-ok API response',data:{url:finalUrl,method:options.method||'GET',status:res.status,contentType:res.headers.get('content-type')||''},timestamp:Date.now()})}).catch(()=>{});
    }
    // #endregion
    return res;
}

// Trunca caminhos longos do Windows (HarddiskVolume, UNC, 8.3) preservando tooltip completo
function renderPath(path, wide = false) {
    if (!path || path === '-') return '-';
    const safe = escapeHtml(path);
    const cls = wide ? 'path-truncate path-truncate--wide' : 'path-truncate';
    return `<code class="${cls}" title="${safe}">${safe}</code>`;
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
async function renderCurrentTab(options) {
    const force = !!(options && options.force);
    const iscas = currentTab === 'iscas';
    if (iscas) {
        if (iscasFlight) {
            if (force) iscasAgain = true;
            return;
        }
        if (!force && iscasHold()) {
            return;
        }
        iscasFlight = true;
    }
    const epoch = iscasEpoch;
    const area = document.getElementById('content-area');
    const badge = document.getElementById('status-badge');
    let bump = null;
    if (iscas && area) {
        bump = (event) => {
            const target = event.target;
            if (!target || !target.matches) return;
            if (event.type === 'change' && target.matches('[data-isca-form] input[type="checkbox"]')) iscasEpoch += 1;
            if (event.type === 'submit' && target.matches('[data-isca-form]')) iscasEpoch += 1;
        };
        area.addEventListener('change', bump, true);
        area.addEventListener('submit', bump, true);
    }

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

                <div class="grid-2-1">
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
                    ${ana.host_health.map(h => {
                        let auditText = h.audit || 'desconhecido';
                        try {
                            if (typeof auditText === 'string' && auditText.trim().startsWith('{')) {
                                const parsed = JSON.parse(auditText);
                                const saclState = String(parsed.sacl || (h.sacl_ok ? 'ok' : 'degraded')).toUpperCase();
                                const count = Number(parsed.sacl_tokens_count || 0);
                                const missing = Array.isArray(parsed.sacl_missing_tokens) ? parsed.sacl_missing_tokens.length : 0;
                                const parts = [`SACL: ${saclState} (${count} ok${missing ? `, ${missing} sem SACL` : ''})`];
                                if (parsed.gpo_drift || h.gpo_drift) parts.push('GPO Drift');
                                auditText = parts.join(' · ');
                            }
                        } catch (_) {}
                        const isDegraded = h.status === 'online' && (h.sacl_ok === false || h.gpo_drift === true);
                        const badgeClass = isDegraded ? 'status-blind' : (h.status === 'online' ? 'status-online' : h.status === 'blind' ? 'status-blind' : 'status-offline');
                        const badgeLabel = isDegraded ? 'DEGRADADO' : String(h.status || '').toUpperCase();
                        return `
                        <div style="display:flex; flex-wrap:wrap; justify-content:space-between; gap:12px; align-items:center; padding:8px 0; border-bottom:1px solid var(--bg-hover);">
                            <span style="min-width:0;"><code>${escapeHtml(h.hostname)}</code></span>
                            <span>Heartbeat: ${escapeHtml(h.last_heartbeat)}</span>
                            <span style="min-width:0;">Auditoria: ${escapeHtml(auditText)}</span>
                            <span class="${badgeClass}" style="padding:2px 8px; border-radius:4px; font-size:12px; flex-shrink:0;">${escapeHtml(badgeLabel)}</span>
                        </div>
                    `;
                    }).join('')}
                </div>
            `;

            if (window.renderAllCharts) {
                window.renderAllCharts(ana);
            }

        } else if (currentTab === 'mapa') {
            const res = await fetchSecure('/api/v1/heatmap');
            if (!res.ok) throw new Error('Falha na API');
            const data = await res.json();
            const tree = Array.isArray(data.tree) ? data.tree : [];

            area.innerHTML = `
                <div class="card">
                    <h3 style="margin-bottom:12px">Mapa de Superfície de Ataque & Zonas Aprovadas (MapDigest)</h3>
                    ${tree.length ? tree.map(node => {
                        const color = node.status === 'isca_tocada' ? 'var(--accent-pink)'
                                    : node.status === 'recon_burst' ? 'var(--accent-orange)'
                                    : 'var(--accent-green)';
                        return `
                            <div style="padding:12px; margin-bottom:8px; background:var(--bg-base); border-left:4px solid ${color}; border-radius:4px; display:flex; justify-content:space-between; align-items:center; gap:12px;">
                                <div style="min-width:0; flex:1;">
                                    ${renderPath(node.path, true)}
                                    <div style="font-size:12px; color:var(--fg-muted); margin-top:4px; overflow-wrap:anywhere;">${escapeHtml(node.note)}</div>
                                </div>
                                <div style="text-align:right; font-size:12px; flex-shrink:0;">
                                    <div>Zona: <strong>${escapeHtml(node.zone)}</strong></div>
                                    <div style="color:${color}; font-weight:bold;">${escapeHtml(node.status).toUpperCase()}</div>
                                </div>
                            </div>
                        `;
                    }).join('') : '<p style="color:var(--fg-muted);">Nenhuma área ou zona mapeada ainda.</p>'}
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
            const tokUrl = showRemovedAndAck ? '/api/v1/tokens' : '/api/v1/tokens?exclude_removed=1';
            const almParams = new URLSearchParams({ limit: '50' });
            if (!showRemovedAndAck) {
                almParams.set('state', 'new');
                almParams.set('hide_removed', '1');
            }
            if (!showBlindAlarms) {
                almParams.set('exclude_origins', 'blind,selftest');
            }
            const almUrl = `/api/v1/alarms?${almParams.toString()}`;

            const [tokRes, almRes, spotRes] = await Promise.all([
                fetchSecure(tokUrl),
                fetchSecure(almUrl),
                fetchSecure('/api/v1/bait-spots')
            ]);
            if (!tokRes.ok || !almRes.ok || !spotRes.ok) throw new Error('Falha na API');
            const tokData = await tokRes.json();
            const almData = await almRes.json();
            const spotData = await spotRes.json();
            const tokens = Array.isArray(tokData.tokens) ? tokData.tokens : [];
            const drafts = Array.isArray(tokData.drafts) ? tokData.drafts : [];
            const alarms = Array.isArray(almData.alarms) ? almData.alarms : [];
            const filteredAlarms = severityFilter === 'all'
                ? alarms
                : alarms.filter(a => a.severity === severityFilter);
            const places = Array.isArray(spotData.places) ? spotData.places : [];
            if (currentTab !== 'iscas' || iscasEpoch !== epoch) {
                return;
            }

            area.innerHTML = `
                <div class="card" style="border-color:var(--accent-yellow);">
                    <h3 style="color:var(--accent-yellow); margin-bottom:10px;">Propostas Estáticas Aguardando Aprovação (Draft)</h3>
                    <p style="color:var(--fg-muted); margin-bottom:8px;">Marque as iscas que devem ser plantadas. Sem seleção, nada é aprovado.</p>
                    ${drafts.length ? drafts.map(draftCard).join('') : '<p style="color:var(--fg-muted);">Nenhuma sugestão de isca.</p>'}
                </div>
                ${placesCard(places)}

                <div class="card">
                    <h3 style="margin-bottom:12px">Inventário de Iscas Ativas & TTL</h3>
                    ${tokens.length ? `
                    <div class="table-wrap">
                        <table>
                            <thead><tr style="border-bottom:1px solid var(--bg-hover); color:var(--fg-muted);"><th>ID</th><th>Classe</th><th>Caminho</th><th>Origem</th><th>Estado</th><th>Expira em</th></tr></thead>
                            <tbody>
                                ${tokens.map(t => `
                                    <tr style="border-bottom:1px solid var(--bg-hover);">
                                        <td><code class="path-truncate" style="max-width:160px;" title="${escapeHtml(t.id)}">${escapeHtml(t.id)}</code></td>
                                        <td>${escapeHtml(t.kind)}</td>
                                        <td>${renderPath(t.path)}</td>
                                        <td>${escapeHtml(t.origin)}</td>
                                        <td style="color:${t.state === 'tampered' ? 'var(--accent-pink)' : t.state === 'removed' ? 'var(--fg-muted)' : 'var(--accent-green)'}">${escapeHtml(t.state)}</td>
                                        <td>${escapeHtml(t.expires_at || 'Permanente')}</td>
                                    </tr>
                                `).join('')}
                            </tbody>
                        </table>
                    </div>` : '<p style="color:var(--fg-muted);">Nenhuma isca ativa encontrada.</p>'}
                </div>

                <div class="card">
                    <div style="display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:12px; margin-bottom:10px;">
                        <h3>Linha do Tempo de Alarmes</h3>
                        <div class="filter-bar">
                            <span>Filtro:</span>
                            <button onclick="severityFilter='all';renderCurrentTab({force:true})" class="tab-btn${severityFilter === 'all' ? ' active' : ''}" style="padding:4px 8px;">Todos</button>
                            <button onclick="severityFilter='high';renderCurrentTab({force:true})" class="tab-btn${severityFilter === 'high' ? ' active' : ''}" style="padding:4px 8px; color:var(--accent-pink)">High</button>
                            <button onclick="severityFilter='medium';renderCurrentTab({force:true})" class="tab-btn${severityFilter === 'medium' ? ' active' : ''}" style="padding:4px 8px; color:var(--accent-orange)">Medium</button>
                            <button onclick="severityFilter='low';renderCurrentTab({force:true})" class="tab-btn${severityFilter === 'low' ? ' active' : ''}" style="padding:4px 8px; color:var(--accent-blue)">Low</button>
                            <label class="filter-toggle">
                                <input type="checkbox" id="toggle-removed-ack" ${showRemovedAndAck ? 'checked' : ''}>
                                Mostrar removidos/reconhecidos
                            </label>
                            <label class="filter-toggle">
                                <input type="checkbox" id="toggle-blind-alarms" ${showBlindAlarms ? 'checked' : ''}>
                                Mostrar eventos blind/sistema
                            </label>
                        </div>
                    </div>
                    ${filteredAlarms.length ? `
                    <div class="table-wrap">
                        <table>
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
                                        <td>${escapeHtml(a.occurred_at || a.time)}</td>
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
                    </div>` : '<p style="color:var(--fg-muted);">Nenhum alarme encontrado para os filtros ativos.</p>'}
                </div>
            `;
            const toggleRemoved = document.getElementById('toggle-removed-ack');
            if (toggleRemoved) {
                toggleRemoved.addEventListener('change', (event) => {
                    showRemovedAndAck = !!event.target.checked;
                    renderCurrentTab({ force: true });
                });
            }
            const toggleBlind = document.getElementById('toggle-blind-alarms');
            if (toggleBlind) {
                toggleBlind.addEventListener('change', (event) => {
                    showBlindAlarms = !!event.target.checked;
                    renderCurrentTab({ force: true });
                });
            }
            bindIscaForms(area);

        } else if (currentTab === 'sessoes') {
            const res = await fetchSecure('/api/v1/sessions');
            if (!res.ok) throw new Error('Falha na API');
            const data = await res.json();
            const sessions = Array.isArray(data.sessions) ? data.sessions : [];

            if (!sessions.length) {
                area.innerHTML = `
                    <div class="card">
                        <h3 style="margin-bottom:8px">Sessões de Engajamento</h3>
                        <p style="color:var(--fg-muted);">Nenhuma sessão de engajamento registrada ainda.</p>
                    </div>
                `;
            } else {
                area.innerHTML = sessions.map(s => {
                    const tierLabel = (s.tier || '').includes('tier2_llm') ? 'Tier 2 (LLM Stateful)' : 'Tier 1 (Cache / Scanner)';
                    const turns = Array.isArray(s.turns) ? s.turns : [];
                    return `
                        <div class="card">
                            <div style="display:flex; flex-wrap:wrap; justify-content:space-between; gap:8px; margin-bottom:12px; border-bottom:1px solid var(--bg-hover); padding-bottom:8px;">
                                <span style="min-width:0;"><strong>Sessão:</strong> <code>${escapeHtml(s.session_id || s.id)}</code> — <span style="color:var(--accent-purple)">${escapeHtml(tierLabel)}</span></span>
                                <span style="min-width:0;">IP Atacante: <code>${escapeHtml(s.attacker_ip || s.remote_addr)}</code> | Início: ${escapeHtml(s.started_at || s.created_at)}</span>
                            </div>
                            ${turns.map((t, i) => `
                                <div class="grid-1-1">
                                    <div style="min-width:0;">
                                        <div style="font-size:12px; color:var(--accent-pink); margin-bottom:4px;">Turno ${i + 1} — Requisição do Adversário</div>
                                        <pre style="white-space:pre-wrap; overflow-wrap:anywhere; word-break:break-word; padding:10px;">${escapeHtml(t.request)}</pre>
                                    </div>
                                    <div style="min-width:0;">
                                        <div style="font-size:12px; color:var(--accent-green); margin-bottom:4px;">Resposta Simulada (Tokens LLM: ${t.tokens_used})</div>
                                        <pre style="white-space:pre-wrap; overflow-wrap:anywhere; word-break:break-word; padding:10px;">${escapeHtml(t.response)}</pre>
                                    </div>
                                </div>
                            `).join('')}
                        </div>
                    `;
                }).join('');
            }
        }

        badge.className = 'status-online';
        badge.textContent = 'Servidor: Online';
        playEntrance(area);
    } catch (err) {
        // #region agent log
        fetch('http://127.0.0.1:7429/ingest/49b508fb-a4a4-4f01-88d6-f297291eeb76',{method:'POST',headers:{'Content-Type':'application/json','X-Debug-Session-Id':'313380'},body:JSON.stringify({sessionId:'313380',runId:'run1',hypothesisId:'H5',location:'app.js:renderCurrentTab:catch',message:'renderCurrentTab error',data:{tab:currentTab,error:String(err&&err.message||err)},timestamp:Date.now()})}).catch(()=>{});
        // #endregion
        badge.className = 'status-offline';
        badge.textContent = 'Servidor: Offline';
    } finally {
        if (bump && area) {
            area.removeEventListener('change', bump, true);
            area.removeEventListener('submit', bump, true);
        }
        if (iscas) {
            iscasFlight = false;
            if (iscasAgain && currentTab === 'iscas') {
                iscasAgain = false;
                renderCurrentTab({force: true});
            } else {
                iscasAgain = false;
            }
        }
    }
}

// Polling a cada 3 segundos, conforme a arquitetura
// #region agent log
(() => {
    const nav = (performance.getEntriesByType && performance.getEntriesByType('navigation')[0]) || {};
    fetch('http://127.0.0.1:7429/ingest/49b508fb-a4a4-4f01-88d6-f297291eeb76',{method:'POST',headers:{'Content-Type':'application/json','X-Debug-Session-Id':'313380'},body:JSON.stringify({sessionId:'313380',runId:'run1',hypothesisId:'H1,H2,H3,H5',location:'app.js:boot',message:'console page boot',data:{pathname:location.pathname,hasToken:location.search.includes('token='),navType:nav.type||'unknown'},timestamp:Date.now()})}).catch(()=>{});
})();
// #endregion
setInterval(() => {
    if (currentTab === 'iscas' && (iscasHold() || iscasFlight)) return;
    renderCurrentTab();
}, 3000);
renderCurrentTab();

function iscaLabel(item) {
    if (item.create) return 'Criar arquivo aqui';
    if (item.kind === 'folders') return 'Pasta existente';
    return 'Arquivo existente';
}

function iscaLine(item, showKind) {
    const kind = showKind && item.kind ? ` (${escapeHtml(item.kind)})` : '';
    const detail = item.reason ? ` — <span style="color:var(--fg-muted)">${escapeHtml(item.reason)}</span>` : '';
    const text = `<span style="min-width:0; overflow-wrap:anywhere;">${renderPath(item.path, true)}${kind} — ${escapeHtml(iscaLabel(item))}${detail}</span>`;
    if (!item.create) {
        return `<div style="display:flex; gap:12px; align-items:center; padding:8px 0; min-width:0;">${text}</div>`;
    }
    const id = `isca-${showKind ? 'd' : 'p'}-${escapeHtml(item.index ?? item.path)}`;
    return `<div style="display:flex; gap:12px; align-items:center; padding:8px 0; min-width:0;">
        <input id="${id}" type="checkbox" style="flex-shrink:0;" data-index="${escapeHtml(item.index ?? '')}" data-path="${escapeHtml(item.path)}" aria-label="${escapeHtml(item.path)}">
        <label for="${id}" style="min-width:0; flex:1;">${text}</label>
    </div>`;
}

function draftCard(draft) {
    const items = Array.isArray(draft.items) ? draft.items : [];
    const button = items.some(item => item.create)
        ? '<button type="submit" class="btn-approve" disabled>Aprovar Plantio</button>'
        : '';
    return `<form data-isca-form="draft" data-id="${escapeHtml(draft.id)}" style="padding:8px 0; border-top:1px solid var(--bg-hover);">
        <div style="color:var(--fg-muted); margin-bottom:4px;">${escapeHtml(draft.reason || '')}</div>
        ${items.map(item => iscaLine(item, true)).join('')}
        ${button}
    </form>`;
}

function placesCard(places) {
    const lines = places.length
        ? places.map(item => iscaLine(item, false)).join('')
        : '<p>Mapeie uma pasta para ver onde criar um arquivo novo.</p>';
    const button = places.some(item => item.create)
        ? '<button type="submit" class="btn-approve" disabled>Aprovar Plantio</button>'
        : '';
    return `<div class="card">
        <h3 style="margin-bottom:8px">Lugares para criar arquivo</h3>
        <p style="color:var(--fg-muted); margin-bottom:8px;">Arquivo ou pasta que já existe fica de referência. Marque onde criar o arquivo novo.</p>
        <form data-isca-form="places">
            ${lines}
            ${button}
        </form>
    </div>`;
}

function bindIscaForms(area) {
    area.querySelectorAll('[data-isca-form]').forEach(form => {
        const button = form.querySelector('button');
        const sync = () => {
            if (button) button.disabled = !form.querySelector('input[type="checkbox"]:checked');
        };
        form.addEventListener('change', sync);
        form.addEventListener('click', (event) => {
            const pressed = form.querySelector('button');
            if (!pressed || event.target !== pressed) return;
        }, true);
        form.addEventListener('submit', async (event) => {
            event.preventDefault();
            const boxes = [...form.querySelectorAll('input[type="checkbox"]:checked')];
            if (!boxes.length) {
                return;
            }
            iscasEpoch += 1;
            iscasSubmit = true;
            if (button) button.disabled = true;
            const draft = form.dataset.iscaForm === 'draft';
            const url = draft
                ? `/api/v1/drafts/approve/${encodeURIComponent(form.dataset.id)}`
                : '/api/v1/bait-spots/apply';
            const body = draft
                ? {indexes: boxes.map(box => Number(box.dataset.index))}
                : {paths: boxes.map(box => box.dataset.path)};
            try {
                const res = await fetchSecure(url, {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify(body),
                });
                if (!res.ok) {
                    sync();
                    return;
                }
                if (iscasFlight) iscasAgain = true;
                else await renderCurrentTab({force: true});
            } finally {
                iscasSubmit = false;
            }
        });
        sync();
    });
}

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
                    ${section.lines.map(line => `<div style="font-family:var(--font-mono); white-space:pre-wrap; overflow-wrap:anywhere;">${escapeHtml(line)}</div>`).join('')}
                </div>
            `).join('')}
        </div>
        ${data.holes.length ? `
        <div class="card" style="border-color:var(--accent-orange);">
            <h3 style="margin-bottom:8px; color:var(--accent-orange)">Holes</h3>
            ${data.holes.map(line => `<div style="overflow-wrap:anywhere;">${escapeHtml(line)}</div>`).join('')}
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