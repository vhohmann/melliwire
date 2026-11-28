/**
 * Melliwire - Gerador de Gráficos Nativos (SVG Puro)
 * Renderiza gráficos sem dependências externas.
 */

function escapeSvg(str) {
    if (str === null || str === undefined) return '';
    return String(str)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

// Encurta caminhos longos do Windows preservando o final mais relevante (arquivo/pasta)
function truncateLabel(text, maxLen = 20) {
    const raw = String(text || '');
    if (raw.length <= maxLen) return raw;
    const parts = raw.split(/[\\/]/).filter(Boolean);
    const tail = parts.length > 1 ? parts[parts.length - 1] : raw;
    if (tail.length <= maxLen - 2) {
        return `…/${tail}`;
    }
    return `${raw.slice(0, maxLen - 1)}…`;
}

// 1. Histograma Temporal (Timeline)
function renderTimelineChart(containerId, events) {
    const container = document.getElementById(containerId);
    if (!container) return;

    const list = Array.isArray(events) ? events : [];
    const height = 250;
    const padding = 40;
    const barWidth = 30;
    const barSpacing = 54;
    const width = Math.max(600, padding * 2 + 20 + list.length * barSpacing);

    if (!list.length) {
        container.innerHTML = `<svg width="100%" height="${height}" viewBox="0 0 600 ${height}">
            <text x="300" y="${height / 2}" fill="var(--fg-muted)" font-size="13" text-anchor="middle">Sem eventos registrados na janela atual.</text>
        </svg>`;
        return;
    }

    const totals = list.map(e =>
        Number(e.recon || 0) +
        Number(e.file || 0) +
        Number(e.tamper || 0) +
        Number(e.callback || 0) +
        Number(e.blind || 0) +
        Number(e.selftest || 0)
    );
    const maxVal = Math.max(...totals, 10);
    const scaleY = (height - padding * 2) / maxVal;

    let svg = `<svg width="100%" height="${height}" viewBox="0 0 ${width} ${height}">`;

    // Eixos X e Y
    svg += `<line x1="${padding}" y1="${height - padding}" x2="${width - padding}" y2="${height - padding}" stroke="var(--fg-muted)" stroke-width="1" />`;
    svg += `<line x1="${padding}" y1="${padding}" x2="${padding}" y2="${height - padding}" stroke="var(--fg-muted)" stroke-width="1" />`;

    list.forEach((item, index) => {
        const x = padding + 20 + (index * barSpacing);
        let currentY = height - padding;

        const drawRect = (rawVal, color, label) => {
            const val = Number(rawVal || 0);
            if (val <= 0) return '';
            const h = val * scaleY;
            currentY -= h;
            return `<rect x="${x}" y="${currentY}" width="${barWidth}" height="${h}" fill="${color}">
                <title>${escapeSvg(label)}: ${val} (${escapeSvg(item.time)})</title>
            </rect>`;
        };

        // Ordem de empilhamento: recon, file, tamper, callback, blind, selftest
        svg += drawRect(item.recon, 'var(--accent-blue)', 'Recon');
        svg += drawRect(item.file, 'var(--accent-yellow)', 'Leitura');
        svg += drawRect(item.tamper, 'var(--accent-pink)', 'Adulteração');
        svg += drawRect(item.callback, 'var(--accent-purple)', 'Callback');
        svg += drawRect(item.blind, 'var(--accent-orange)', 'Blind');
        svg += drawRect(item.selftest, 'var(--accent-green)', 'Selftest');

        svg += `<text x="${x + barWidth / 2}" y="${height - padding + 20}" fill="var(--fg-muted)" font-size="12" text-anchor="middle">${escapeSvg(item.time)}</text>`;
    });

    svg += '</svg>';
    container.innerHTML = svg;
}

// 2. Gráfico de Rosca (Cobertura Donut)
function renderDonutChart(containerId, coverage) {
    const container = document.getElementById(containerId);
    if (!container) return;

    const cov = coverage || {};
    const planted = Number(cov.planted || 0);
    const tampered = Number(cov.tampered || 0);
    const expired = Number(cov.expired || 0);
    const total = planted + tampered + expired;

    const width = 250;
    const height = 250;
    const cx = width / 2;
    const cy = height / 2;
    const radius = 80;
    const strokeWidth = 30;
    const circumference = 2 * Math.PI * radius;

    let currentOffset = 0;
    let svg = `<svg width="100%" height="${height}" viewBox="0 0 ${width} ${height}">`;

    // Anel-base para manter a forma quando o banco estiver vazio
    svg += `<circle cx="${cx}" cy="${cy}" r="${radius}" fill="transparent" stroke="var(--bg-hover)" stroke-width="${strokeWidth}" />`;

    const drawSegment = (val, color, label) => {
        if (val <= 0 || total <= 0) return '';
        const dasharray = `${(val / total) * circumference} ${circumference}`;
        const dashoffset = -currentOffset;
        currentOffset += (val / total) * circumference;

        return `<circle cx="${cx}" cy="${cy}" r="${radius}" fill="transparent" stroke="${color}" stroke-width="${strokeWidth}" stroke-dasharray="${dasharray}" stroke-dashoffset="${dashoffset}" transform="rotate(-90 ${cx} ${cy})">
            <title>${escapeSvg(label)}: ${val}</title>
        </circle>`;
    };

    svg += drawSegment(planted, 'var(--accent-green)', 'Íntegras');
    svg += drawSegment(tampered, 'var(--accent-pink)', 'Tocadas');
    svg += drawSegment(expired, 'var(--fg-muted)', 'Expiradas');

    svg += `<text x="${cx}" y="${cy}" fill="var(--fg-main)" font-size="24" text-anchor="middle" dominant-baseline="middle">${total}</text>`;
    svg += `<text x="${cx}" y="${cy + 20}" fill="var(--fg-muted)" font-size="12" text-anchor="middle" dominant-baseline="middle">Tokens</text>`;

    svg += '</svg>';
    container.innerHTML = svg;
}

// Cor de nó conforme tipo/origem (incluindo blind e selftest)
function resolveNodeColor(node) {
    if (node.color) return node.color;
    const origin = String(node.origin || node.status || '').toLowerCase();
    const kind = String(node.kind || node.type || node.role || '').toLowerCase();

    if (origin === 'blind' || kind === 'blind') return 'var(--accent-orange)';
    if (origin === 'selftest' || kind === 'selftest') return 'var(--accent-purple)';
    if (kind.includes('ip') || kind.includes('attacker') || kind.includes('remote')) return 'var(--accent-orange)';
    if (kind.includes('host')) return 'var(--bg-hover)';
    if (kind.includes('zone') || kind.includes('dir') || kind.includes('path')) return 'var(--accent-blue)';
    if (kind.includes('token') || kind.includes('isca') || kind.includes('canary')) return 'var(--accent-pink)';
    if (kind.includes('callback') || kind.includes('llm') || kind.includes('session')) return 'var(--accent-purple)';
    return 'var(--accent-blue)';
}

// 3. Grafo de Topologia Dinâmico (Node-Link)
function renderTopologyGraph(containerId, topology) {
    const container = document.getElementById(containerId);
    if (!container) return;

    const rawNodes = (topology && Array.isArray(topology.nodes)) ? topology.nodes : [];
    const rawLinks = (topology && Array.isArray(topology.links || topology.edges))
        ? (topology.links || topology.edges)
        : [];

    const width = 800;

    if (!rawNodes.length) {
        const height = 240;
        container.innerHTML = `<svg width="100%" height="${height}" viewBox="0 0 ${width} ${height}">
            <text x="${width / 2}" y="${height / 2}" fill="var(--fg-muted)" font-size="13" text-anchor="middle">Nenhuma trilha de ataque ou topologia ativa registrada ainda.</text>
        </svg>`;
        return;
    }

    // Posiciona nós automaticamente se o backend não enviar coordenadas x/y
    const colOrder = ['ip', 'host', 'zone', 'token', 'callback'];
    const buckets = new Map();

    const getColumnIndex = (node, idx) => {
        if (typeof node.col === 'number') return node.col;
        const kind = String(node.kind || node.type || node.role || '').toLowerCase();
        if (kind.includes('ip') || kind.includes('attacker')) return 0;
        if (kind.includes('host')) return 1;
        if (kind.includes('zone') || kind.includes('dir')) return 2;
        if (kind.includes('token') || kind.includes('isca')) return 3;
        if (kind.includes('callback') || kind.includes('llm') || kind.includes('session')) return 4;
        return Math.min(idx, colOrder.length - 1);
    };

    rawNodes.forEach((n, idx) => {
        const col = getColumnIndex(n, idx);
        if (!buckets.has(col)) buckets.set(col, []);
        buckets.get(col).push(n);
    });

    const maxNodesInColumn = Math.max(1, ...Array.from(buckets.values(), g => g.length));
    const height = Math.max(240, maxNodesInColumn * 72 + 40);

    const sortedCols = Array.from(buckets.keys()).sort((a, b) => a - b);
    const colSpan = sortedCols.length > 1 ? (width - 140) / (sortedCols.length - 1) : 0;

    const positionedNodes = [];
    const nodeById = new Map();

    sortedCols.forEach((colKey, colPos) => {
        const group = buckets.get(colKey);
        const rowSpan = height / (group.length + 1);
        group.forEach((n, rowIdx) => {
            const x = typeof n.x === 'number' ? n.x : Math.round(70 + colPos * colSpan);
            const y = typeof n.y === 'number' ? n.y : Math.round(rowSpan * (rowIdx + 1));
            const fullLabel = n.label || n.path || n.name || n.id;
            const item = {
                id: String(n.id),
                fullLabel: String(fullLabel),
                shortLabel: truncateLabel(fullLabel, 18),
                color: resolveNodeColor(n),
                origin: String(n.origin || n.status || '').toLowerCase(),
                x,
                y,
            };
            positionedNodes.push(item);
            nodeById.set(item.id, item);
        });
    });

    let svg = `<svg width="100%" height="${height}" viewBox="0 0 ${width} ${height}">`;

    // Desenha conexões (Curvas Bezier)
    rawLinks.forEach(l => {
        const fromId = String(l.from ?? l.source ?? (Array.isArray(l) ? l[0] : ''));
        const toId = String(l.to ?? l.target ?? (Array.isArray(l) ? l[1] : ''));
        const source = nodeById.get(fromId);
        const target = nodeById.get(toId);
        if (!source || !target) return;

        const ctrlX1 = source.x + (target.x - source.x) / 2;
        const isDashed = l.origin === 'blind' || l.origin === 'selftest';
        const dashAttr = isDashed ? ' stroke-dasharray="5,4"' : '';

        svg += `<path d="M ${source.x} ${source.y} C ${ctrlX1} ${source.y}, ${ctrlX1} ${target.y}, ${target.x} ${target.y}" fill="transparent" stroke="var(--fg-muted)" stroke-width="2"${dashAttr} />`;
    });

    // Desenha nós com tooltip completo para caminhos Windows
    positionedNodes.forEach(n => {
        const isSpecial = n.origin === 'blind' || n.origin === 'selftest';
        const strokeAttr = isSpecial ? `stroke="${n.color}" stroke-dasharray="4,2"` : 'stroke="var(--bg-base)"';
        svg += `<g>
            <title>${escapeSvg(n.fullLabel)}${n.origin ? ` [${escapeSvg(n.origin.toUpperCase())}]` : ''}</title>
            <circle cx="${n.x}" cy="${n.y}" r="24" fill="${n.color}" ${strokeAttr} stroke-width="3" />
            <text x="${n.x}" y="${n.y + 38}" fill="var(--fg-main)" font-size="11" font-family="var(--font-mono)" text-anchor="middle">${escapeSvg(n.shortLabel)}</text>
        </g>`;
    });

    svg += '</svg>';
    container.innerHTML = svg;
}

// Diagrama de chamadas: quem chama fica à esquerda.
function renderCallMap(containerId, calls) {
    const container = document.getElementById(containerId);
    if (!container) return;
    const columns = (calls && calls.columns) || [];
    const edges = (calls && calls.edges) || [];
    if (!columns.length) {
        container.textContent = 'None in this repo.';
        return;
    }
    const charW = 7.4;
    const padX = 14;
    const padY = 10;
    const gapX = 64;
    const gapY = 18;
    const boxH = 18 + padY * 2;
    const boxes = {};
    let x = 16;
    let bottom = 16;
    columns.forEach((column) => {
        const widths = column.map((name) => Math.ceil(String(name).length * charW) + padX * 2);
        let y = 16;
        column.forEach((name, i) => {
            boxes[name] = { x, y, w: widths[i], h: boxH };
            y += boxH + gapY;
        });
        bottom = Math.max(bottom, y);
        x += (widths.length ? Math.max(...widths) : 0) + gapX;
    });
    const width = Math.max(x - gapX + 16, 240);
    const height = Math.max(bottom, 64);
    let svg = `<svg width="${width}" height="${height}" role="img" aria-label="Calls">`;
    svg += '<defs><marker id="call-arrow" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto"><path d="M0,0 L7,3 L0,6" fill="var(--fg-muted)" /></marker></defs>';
    edges.forEach((edge) => {
        const caller = boxes[edge[0]];
        const callee = boxes[edge[1]];
        if (!caller || !callee) return;
        const y1 = caller.y + caller.h / 2;
        const y2 = callee.y + callee.h / 2;
        svg += `<line x1="${caller.x + caller.w}" y1="${y1}" x2="${callee.x - 2}" y2="${y2}" stroke="var(--fg-muted)" stroke-width="1.5" marker-end="url(#call-arrow)" />`;
    });
    columns.flat().forEach((name) => {
        const box = boxes[name];
        svg += `<rect x="${box.x}" y="${box.y}" width="${box.w}" height="${box.h}" rx="2" fill="var(--bg-base)" stroke="#9B9B9B" />`;
        svg += `<text x="${box.x + box.w / 2}" y="${box.y + box.h / 2}" fill="var(--fg-main)" font-size="12" font-family="var(--font-ui)" text-anchor="middle" dominant-baseline="middle">${escapeSvg(name)}</text>`;
    });
    svg += '</svg>';
    container.innerHTML = svg;
}

window.renderCallMap = renderCallMap;

// Expõe a função de renderização geral para ser chamada pelo app.js
window.renderAllCharts = function(analyticsData) {
    const data = analyticsData || {};
    if (document.getElementById('timeline-chart')) {
        renderTimelineChart('timeline-chart', data.timeline_events);
    }
    if (document.getElementById('donut-chart')) {
        renderDonutChart('donut-chart', data.coverage_donut);
    }
    if (document.getElementById('topology-graph')) {
        renderTopologyGraph('topology-graph', data.topology);
    }
};