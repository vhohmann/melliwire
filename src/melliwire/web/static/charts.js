/**
 * Melliwire - Gerador de Gráficos Nativos (SVG Puro)
 * Renderiza gráficos sem dependências externas.
 */

// 1. Histograma Temporal (Timeline)
function renderTimelineChart(containerId, events) {
    const container = document.getElementById(containerId);
    if (!container) return;
    
    // Configurações do SVG
    const width = 600;
    const height = 250;
    const padding = 40;
    const barWidth = 30;
    const barSpacing = 50;
    
    // Encontra o valor máximo para a escala Y
    const maxVal = Math.max(...events.map(e => e.recon + e.file + e.tamper + e.callback), 10);
    const scaleY = (height - padding * 2) / maxVal;
    
    let svg = `<svg width="100%" height="${height}" viewBox="0 0 ${width} ${height}">`;
    
    // Eixos X e Y
    svg += `<line x1="${padding}" y1="${height - padding}" x2="${width - padding}" y2="${height - padding}" stroke="var(--fg-muted)" stroke-width="1" />`;
    svg += `<line x1="${padding}" y1="${padding}" x2="${padding}" y2="${height - padding}" stroke="var(--fg-muted)" stroke-width="1" />`;
    
    events.forEach((item, index) => {
        const x = padding + 20 + (index * barSpacing);
        let currentY = height - padding;
        
        // Função auxiliar para empilhar as barras
        const drawRect = (val, color) => {
            if (val === 0) return '';
            const h = val * scaleY;
            currentY -= h;
            return `<rect x="${x}" y="${currentY}" width="${barWidth}" height="${h}" fill="${color}" />`;
        };
        
        // Empilha as barras na ordem: recon (azul), file (amarelo), tamper (vermelho), callback (roxo)
        svg += drawRect(item.recon, 'var(--accent-blue)');
        svg += drawRect(item.file, 'var(--accent-yellow)');
        svg += drawRect(item.tamper, 'var(--accent-pink)');
        svg += drawRect(item.callback, 'var(--accent-purple)');
        
        // Rótulo de tempo (Eixo X)
        svg += `<text x="${x + barWidth/2}" y="${height - padding + 20}" fill="var(--fg-muted)" font-size="12" text-anchor="middle">${item.time}</text>`;
    });
    
    svg += '</svg>';
    container.innerHTML = svg;
}

// 2. Gráfico de Rosca (Cobertura Donut)
function renderDonutChart(containerId, coverage) {
    const container = document.getElementById(containerId);
    if (!container) return;

    const width = 250;
    const height = 250;
    const cx = width / 2;
    const cy = height / 2;
    const radius = 80;
    const strokeWidth = 30;
    const circumference = 2 * Math.PI * radius;
    
    const total = coverage.planted + coverage.tampered + coverage.expired;
    let currentOffset = 0;
    
    let svg = `<svg width="100%" height="${height}" viewBox="0 0 ${width} ${height}">`;
    
    const drawSegment = (val, color) => {
        if (val === 0) return '';
        const dasharray = `${(val / total) * circumference} ${circumference}`;
        const dashoffset = -currentOffset;
        currentOffset += (val / total) * circumference;
        
        return `<circle cx="${cx}" cy="${cy}" r="${radius}" fill="transparent" stroke="${color}" stroke-width="${strokeWidth}" stroke-dasharray="${dasharray}" stroke-dashoffset="${dashoffset}" transform="rotate(-90 ${cx} ${cy})" />`;
    };
    
    svg += drawSegment(coverage.planted, 'var(--accent-green)');
    svg += drawSegment(coverage.tampered, 'var(--accent-pink)');
    svg += drawSegment(coverage.expired, 'var(--fg-muted)');
    
    // Texto central
    svg += `<text x="${cx}" y="${cy}" fill="var(--fg-main)" font-size="24" text-anchor="middle" dominant-baseline="middle">${total}</text>`;
    svg += `<text x="${cx}" y="${cy + 20}" fill="var(--fg-muted)" font-size="12" text-anchor="middle" dominant-baseline="middle">Tokens</text>`;
    
    svg += '</svg>';
    container.innerHTML = svg;
}

// 3. Grafo de Topologia (Node-Link de 5 Colunas)
function renderTopologyGraph(containerId) {
    const container = document.getElementById(containerId);
    if (!container) return;

    const width = 800;
    const height = 200;
    
    // Configuração dos Nós (Posições X, Y)
    const nodes = [
        { id: 'ip', label: '10.0.0.45', x: 50, y: 100, color: 'var(--accent-orange)' },
        { id: 'host', label: 'SERVER-01', x: 200, y: 100, color: 'var(--bg-hover)' },
        { id: 'dir', label: '/var/www', x: 400, y: 50, color: 'var(--accent-blue)' },
        { id: 'isca', label: '.env.local', x: 600, y: 100, color: 'var(--accent-pink)' },
        { id: 'callback', label: 'Tier 2 (LLM)', x: 750, y: 100, color: 'var(--accent-purple)' }
    ];
    
    const links = [
        { from: 'ip', to: 'host' },
        { from: 'host', to: 'dir' },
        { from: 'dir', to: 'isca' },
        { from: 'isca', to: 'callback' }
    ];
    
    let svg = `<svg width="100%" height="${height}" viewBox="0 0 ${width} ${height}">`;
    
    // Desenha as Linhas de Conexão (Curvas Bezier)
    links.forEach(l => {
        const source = nodes.find(n => n.id === l.from);
        const target = nodes.find(n => n.id === l.to);
        
        // Controle da curva para suavidade
        const ctrlX1 = source.x + (target.x - source.x) / 2;
        const ctrlY1 = source.y;
        const ctrlX2 = ctrlX1;
        const ctrlY2 = target.y;
        
        svg += `<path d="M ${source.x} ${source.y} C ${ctrlX1} ${ctrlY1}, ${ctrlX2} ${ctrlY2}, ${target.x} ${target.y}" fill="transparent" stroke="var(--fg-muted)" stroke-width="2" />`;
    });
    
    // Desenha os Nós (Círculos e Rótulos)
    nodes.forEach(n => {
        svg += `<circle cx="${n.x}" cy="${n.y}" r="25" fill="${n.color}" stroke="var(--bg-base)" stroke-width="3" />`;
        svg += `<text x="${n.x}" y="${n.y + 40}" fill="var(--fg-main)" font-size="12" text-anchor="middle">${n.label}</text>`;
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
        svg += `<text x="${box.x + box.w / 2}" y="${box.y + box.h / 2}" fill="var(--fg-main)" font-size="12" font-family="var(--font-ui)" text-anchor="middle" dominant-baseline="middle">${escapeHtml(name)}</text>`;
    });
    svg += '</svg>';
    container.innerHTML = svg;
}

window.renderCallMap = renderCallMap;

// Expõe a função de renderização geral para ser chamada pelo app.js
window.renderAllCharts = function(analyticsData) {
    if (document.getElementById('timeline-chart')) {
        renderTimelineChart('timeline-chart', analyticsData.timeline_events);
    }
    if (document.getElementById('donut-chart')) {
        renderDonutChart('donut-chart', analyticsData.coverage_donut);
    }
    if (document.getElementById('topology-graph')) {
        renderTopologyGraph('topology-graph');
    }
};