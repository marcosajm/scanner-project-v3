// ==================== Estado Global ====================
const appState = {
  scans: [],               // lista de scans (obtida de /scan/list)
  lastResult: null,        // último resultado obtido (parseado)
  scanIdInput: null,       // referência ao input de ID (preenchido após criar scan)
};

// ==================== API Service ====================
async function callDaemon(path, options = {}) {
  const url = 'http://127.0.0.1:8080' + path;
  const opt = Object.assign({
    headers: { 'Content-Type': 'application/json' }
  }, options);
  const resp = await fetch(url, opt);
  const text = await resp.text();
  if (!resp.ok) throw new Error(`HTTP ${resp.status}: ${text}`);
  return text;
}

// ==================== Componente: LogPanel ====================
class LogPanel {
  constructor(elementId) {
    this.el = document.getElementById(elementId);
  }
  log(msg, isError = false) {
    const prefix = isError ? '❌ ' : '📡 ';
    this.el.textContent += prefix + msg + '\n';
    this.el.scrollTop = this.el.scrollHeight;
  }
  clear() { this.el.textContent = ''; }
}

const daemonLog = new LogPanel('daemon-output');
const wasmLog = new LogPanel('wasm-output');

// ==================== Componente: ScanList ====================
class ScanList {
  constructor() {
    this.tbody = document.getElementById('scan-list');
    this.emptyDiv = document.getElementById('scan-list-empty');
    this.refreshButton = document.getElementById('refresh-list');
    this.refreshButtonBottom = document.getElementById('refresh-list-bottom');
    this.init();
  }

  init() {
    this.refreshButton.addEventListener('click', () => this.fetchAndRender());
    this.refreshButtonBottom.addEventListener('click', () => this.fetchAndRender());
    // Auto-refresh a cada 5 segundos
    setInterval(() => this.fetchAndRender(), 5000);
    this.fetchAndRender();
  }

  async fetchAndRender() {
    try {
      const text = await callDaemon('/scan/list', { method: 'GET' });
      const json = JSON.parse(text);
      if (!json.scans || !Array.isArray(json.scans)) throw new Error('Resposta inválida');
      appState.scans = json.scans;
      this.render();
    } catch (e) {
      this.tbody.innerHTML = `<tr><td colspan="8" style="color:#ef4444;">Erro: ${e.message}</td></tr>`;
      this.emptyDiv.style.display = 'none';
    }
  }

  render() {
    if (appState.scans.length === 0) {
      this.tbody.innerHTML = '';
      this.emptyDiv.style.display = 'block';
      return;
    }
    this.emptyDiv.style.display = 'none';
    let html = '';
    appState.scans.forEach(scan => {
      const stateClass = 
        scan.state === 'running' ? 'badge-running' :
        scan.state === 'done' ? 'badge-done' :
        scan.state === 'pending' ? 'badge-pending' : 'badge-error';
      const startTime = scan.start_time ? new Date(scan.start_time * 1000).toLocaleString() : '-';
      html += `<tr>
        <td>${scan.id}</td>
        <td>${scan.target}</td>
        <td>${scan.scan_type}</td>
        <td>${scan.ports || '-'}</td>
        <td>${scan.timing || 'T3'}</td>
        <td><span class="badge ${stateClass}">${scan.state}</span></td>
        <td>${startTime}</td>
        <td><button class="btn-secondary view-scan" data-id="${scan.id}" style="padding:6px 12px;"><i class="fas fa-eye"></i> Ver</button></td>
      </tr>`;
    });
    this.tbody.innerHTML = html;
    // Adiciona eventos aos botões "Ver"
    document.querySelectorAll('.view-scan').forEach(btn => {
      btn.addEventListener('click', () => {
        const id = btn.dataset.id;
        document.getElementById('scan-id-input').value = id;
        resultViewer.fetchResult(id);
      });
    });
  }
}

// ==================== Componente: ResultViewer ====================
class ResultViewer {
  constructor() {
    this.displayDiv = document.getElementById('result-display');
    this.contentDiv = document.getElementById('result-content');
    this.idInput = document.getElementById('scan-id-input');
    this.checkBtn = document.getElementById('check-status');
    this.getBtn = document.getElementById('get-result');
    this.init();
  }

  init() {
    this.checkBtn.addEventListener('click', () => this.checkStatus());
    this.getBtn.addEventListener('click', () => this.fetchResult());
  }

  async checkStatus() {
    const id = parseInt(this.idInput.value, 10);
    if (!id) { daemonLog.log('ID inválido', true); return; }
    try {
      const text = await callDaemon(`/scan/status?id=${id}`, { method: 'GET' });
      daemonLog.log(`Status do scan ${id}:\n${text}`);
    } catch (e) {
      daemonLog.log(`Erro: ${e.message}`, true);
    }
  }

  async fetchResult(id = null) {
    const scanId = id || parseInt(this.idInput.value, 10);
    if (!scanId) { daemonLog.log('ID inválido', true); return; }
    try {
      const text = await callDaemon(`/scan/result?id=${scanId}`, { method: 'GET' });
      daemonLog.log(`Resultado do scan ${scanId}:\n${text}`);
      try {
        appState.lastResult = JSON.parse(text);
        this.renderResult(appState.lastResult);
      } catch (e) {
        appState.lastResult = null;
        this.displayDiv.style.display = 'none';
        daemonLog.log('Resultado não é JSON válido', true);
      }
    } catch (e) {
      daemonLog.log(`Erro: ${e.message}`, true);
    }
  }

  renderResult(data) {
    this.displayDiv.style.display = 'block';
    if (!data || !data.type) {
      this.contentDiv.innerHTML = '<p style="color:#ef4444;">Formato desconhecido.</p>';
      return;
    }
    let html = '';
    switch (data.type) {
      case 'ports':
        html = '<h4>Hosts e portas abertas</h4>';
        if (data.hosts?.length) {
          data.hosts.forEach(h => {
            html += `<div class="host-item"><div class="host-ip"><i class="fas fa-server"></i> ${h.ip}</div><div class="port-list">`;
            if (h.ports?.length) h.ports.forEach(p => html += `<span class="port-tag">${p}</span>`);
            else html += '<span style="color:#64748b;">Nenhuma porta</span>';
            html += '</div></div>';
          });
        } else html += '<p>Nenhum host encontrado.</p>';
        break;
      case 'version':
        html = '<h4>Serviços detectados</h4>';
        if (data.hosts?.length) {
          data.hosts.forEach(h => {
            html += `<div class="host-item"><div class="host-ip">${h.ip}</div><div>`;
            if (h.services && Object.keys(h.services).length) {
              for (let [port, svc] of Object.entries(h.services)) {
                html += `<span class="service-tag">${port}: ${svc}</span> `;
              }
            } else html += '<span>Nenhum serviço</span>';
            html += '</div></div>';
          });
        } else html += '<p>Nenhum host.</p>';
        break;
      case 'os':
        html = `<h4>SO detectado</h4><p><strong>Detalhes:</strong> ${data.os_details || 'N/A'}<br><strong>Acurácia:</strong> ${data.accuracy || 'N/A'}<br><strong>Hosts:</strong> ${data.hosts?.join(', ') || 'N/A'}</p>`;
        break;
      case 'nse':
        html = '<h4>Scripts NSE</h4>';
        if (data.results?.length) {
          data.results.forEach(r => {
            const stateClass = r.state === 'VULNERABLE' ? 'state-vuln' : 'state-safe';
            html += `<div class="script-item"><span class="script-name">${r.script}</span> <span class="script-state ${stateClass}">${r.state}</span><div>${r.details}</div></div>`;
          });
        } else html += '<p>Nenhum resultado.</p>';
        break;
      default:
        html = '<pre>' + JSON.stringify(data, null, 2) + '</pre>';
    }
    this.contentDiv.innerHTML = html;
  }
}

// ==================== Componente: WasmAnalyzer ====================
class WasmAnalyzer {
  constructor() {
    this.btn = document.getElementById('process-result');
    this.statsDiv = document.getElementById('stats-output');
    this.hostsSpan = document.getElementById('stat-hosts');
    this.portsSpan = document.getElementById('stat-ports');
    this.scoreSpan = document.getElementById('stat-score');
    this.calcScore = null;
    this.initWasm();
    this.btn.addEventListener('click', () => this.analyze());
  }

  initWasm() {
    const interval = setInterval(() => {
      if (typeof Module !== 'undefined' && Module.cwrap) {
        clearInterval(interval);
        this.calcScore = Module.cwrap('calc_score', 'number', ['number', 'number']);
        wasmLog.log('✅ WASM carregado.');
      }
    }, 100);
  }

  analyze() {
    if (!this.calcScore) {
      wasmLog.log('WASM não carregado ainda.', true);
      return;
    }
    if (!appState.lastResult) {
      wasmLog.log('Nenhum resultado em memória. Faça GET /scan/result primeiro.', true);
      return;
    }
    try {
      let hostCount = 0, totalPorts = 0;
      const r = appState.lastResult;
      if (r.type === 'ports' && Array.isArray(r.hosts)) {
        hostCount = r.hosts.length;
        totalPorts = r.hosts.reduce((acc, h) => acc + (h.ports?.length || 0), 0);
      } else if (r.type === 'version' && Array.isArray(r.hosts)) {
        hostCount = r.hosts.length;
        totalPorts = r.hosts.reduce((acc, h) => acc + (h.services ? Object.keys(h.services).length : 0), 0);
      } else {
        // fallback
        if (r.hosts) hostCount = Array.isArray(r.hosts) ? r.hosts.length : 1;
        if (r.ports) totalPorts = r.ports.length;
      }
      const score = this.calcScore(hostCount, totalPorts);
      this.hostsSpan.textContent = hostCount;
      this.portsSpan.textContent = totalPorts;
      this.scoreSpan.textContent = score;
      this.statsDiv.style.display = 'grid';
      wasmLog.log(`Análise: Hosts=${hostCount}, Portas=${totalPorts}, Score=${score}`);
    } catch (e) {
      wasmLog.log(`Erro: ${e.message}`, true);
    }
  }
}

// ==================== Componente: ScanForm (base abstrata) ====================
class BaseScanForm {
  constructor(containerId) {
    this.container = document.getElementById(containerId);
    this.targetInput = null;
    this.scanTypeSel = null;
    this.portsInput = null;
    this.timingSel = null;
    this.startBtn = null;
  }

  // Métodos a serem implementados pelas subclasses
  render() {}
  getPayload() {}
  async startScan() {
    const payload = this.getPayload();
    daemonLog.log(`📤 Enviando scan: ${JSON.stringify(payload)}`);
    try {
      const text = await callDaemon('/scan', { method: 'POST', body: JSON.stringify(payload) });
      daemonLog.log(`✅ Resposta:\n${text}`);
      try {
        const json = JSON.parse(text);
        if (json.ok && typeof json.id === 'number') {
          document.getElementById('scan-id-input').value = json.id;
          scanList.fetchAndRender(); // atualiza lista
        }
      } catch (_) {}
    } catch (e) {
      daemonLog.log(`❌ Erro: ${e.message}`, true);
    }
  }
}

// ==================== Componente: ScanFormFree ====================
class ScanFormFree extends BaseScanForm {
  constructor(containerId) {
    super(containerId);
    this.render();
  }

  render() {
    this.container.innerHTML = `
      <div class="card">
        <h2><i class="fas fa-pen"></i> Modo Livre</h2>
        <div class="form-group">
          <label>Alvo (Target)</label>
          <input type="text" id="free-target" value="192.168.1.0/24" placeholder="ex: 192.168.1.0/24">
        </div>
        <div class="form-group">
          <label>Tipo de Scan</label>
          <select id="free-scan-type">
            <option value="syn">SYN (-sS)</option>
            <option value="tcp">TCP Connect (-sT)</option>
            <option value="udp">UDP (-sU)</option>
            <option value="ping">Ping Sweep (-sn)</option>
            <option value="version">Version (-sV)</option>
            <option value="os">OS (-O)</option>
            <option value="vuln">Vulnerabilidades</option>
          </select>
        </div>
        <div class="form-group">
          <label>Portas</label>
          <input type="text" id="free-ports" placeholder="ex: 22,80,443">
        </div>
        <div class="form-group">
          <label>Timing</label>
          <select id="free-timing">
            <option value="">Padrão (T3)</option>
            <option value="T0">T0</option><option value="T1">T1</option><option value="T2">T2</option>
            <option value="T4">T4</option><option value="T5">T5</option>
          </select>
        </div>
        <button class="btn btn-primary" id="free-start"><i class="fas fa-play"></i> Iniciar Scan</button>
      </div>
    `;
    this.targetInput = document.getElementById('free-target');
    this.scanTypeSel = document.getElementById('free-scan-type');
    this.portsInput = document.getElementById('free-ports');
    this.timingSel = document.getElementById('free-timing');
    this.startBtn = document.getElementById('free-start');
    this.startBtn.addEventListener('click', () => this.startScan());
  }

  getPayload() {
    return {
      targets: [this.targetInput.value.trim() || '192.168.1.0/24'],
      scan_type: this.scanTypeSel.value,
      ports: (this.portsInput.value || '').trim(),
      timing: this.timingSel.value
    };
  }
}

// ==================== Componente: ScanFormGuided ====================
class ScanFormGuided extends BaseScanForm {
  constructor(containerId) {
    super(containerId);
    this.previewSpan = null;
    this.helpDiv = null;
    this.render();
  }

  render() {
    this.container.innerHTML = `
      <div class="card">
        <h2><i class="fas fa-magic"></i> Modo Guiado</h2>
        <div class="form-group">
          <label>Tipo de Scan <i class="fas fa-question-circle tooltip-icon" title="Cada tipo usa flags diferentes."></i></label>
          <select id="guided-scan-type">
            <option value="syn">SYN (-sS) - Rápido e furtivo</option>
            <option value="tcp">TCP Connect (-sT) - Completo</option>
            <option value="udp">UDP (-sU) - Serviços UDP</option>
            <option value="ping">Ping Sweep (-sn) - Descobrir hosts ativos</option>
            <option value="null">NULL (-sN)</option>
            <option value="fin">FIN (-sF)</option>
            <option value="xmss">XMAS (-sX)</option>
            <option value="ack">ACK (-sA)</option>
            <option value="version">Version (-sV)</option>
            <option value="os">OS (-O)</option>
            <option value="vuln">Vulnerabilidades (--script=vuln)</option>
            <option value="scripts">Scripts padrão (--script=default)</option>
            <option value="brute">Força bruta (--script=brute)</option>
          </select>
          <div id="guided-help" class="help-box"></div>
        </div>
        <div class="form-group">
          <label>Alvo</label>
          <input type="text" id="guided-target" value="192.168.1.0/24" placeholder="ex: 192.168.1.0/24">
          <span class="example-link" id="load-example-target">📋 Usar exemplo</span>
        </div>
        <div class="form-group" id="guided-ports-group">
          <label>Portas</label>
          <input type="text" id="guided-ports" placeholder="ex: 22,80,443">
          <div id="ports-warning" class="validation-warning"></div>
          <span class="example-link" id="load-example-ports">📋 Sugestão</span>
        </div>
        <div class="form-group">
          <label>Timing</label>
          <select id="guided-timing">
            <option value="">Padrão (T3)</option>
            <option value="T0">T0 - Paranóico</option>
            <option value="T1">T1 - Furtivo</option>
            <option value="T2">T2 - Educado</option>
            <option value="T4">T4 - Agressivo</option>
            <option value="T5">T5 - Insano</option>
          </select>
        </div>
        <div class="command-preview" id="nmap-preview">nmap -sS 192.168.1.0/24</div>
        <button class="btn btn-primary" id="guided-start"><i class="fas fa-play"></i> Iniciar Scan</button>
      </div>
    `;
    this.targetInput = document.getElementById('guided-target');
    this.scanTypeSel = document.getElementById('guided-scan-type');
    this.portsInput = document.getElementById('guided-ports');
    this.timingSel = document.getElementById('guided-timing');
    this.startBtn = document.getElementById('guided-start');
    this.previewSpan = document.getElementById('nmap-preview');
    this.helpDiv = document.getElementById('guided-help');
    this.portsWarning = document.getElementById('ports-warning');

    // Eventos para preview
    this.scanTypeSel.addEventListener('change', () => this.updateHelpAndPreview());
    this.targetInput.addEventListener('input', () => this.updateHelpAndPreview());
    this.portsInput.addEventListener('input', () => this.updateHelpAndPreview());
    this.timingSel.addEventListener('change', () => this.updateHelpAndPreview());

    // Exemplos
    document.getElementById('load-example-target').addEventListener('click', () => {
      this.targetInput.value = 'scanme.nmap.org';
      this.updateHelpAndPreview();
    });
    document.getElementById('load-example-ports').addEventListener('click', () => {
      this.portsInput.value = '22,80,443,8080';
      this.updateHelpAndPreview();
    });

    this.startBtn.addEventListener('click', () => this.startScan());
    this.updateHelpAndPreview(); // inicial
  }

  updateHelpAndPreview() {
    const type = this.scanTypeSel.value;
    const target = this.targetInput.value.trim() || '<alvo>';
    const ports = this.portsInput.value.trim();
    const timing = this.timingSel.value;

    // Ajuda
    let helpHtml = '', flags = '', portsRequired = true;
    switch (type) {
      case 'syn': helpHtml = '<strong>SYN scan (-sS)</strong>: stealth, rápido.'; flags = '-sS'; break;
      case 'tcp': helpHtml = '<strong>TCP Connect (-sT)</strong>: completo.'; flags = '-sT'; break;
      case 'udp': helpHtml = '<strong>UDP (-sU)</strong>: lento.'; flags = '-sU'; break;
      case 'ping': helpHtml = '<strong>Ping Sweep (-sn)</strong>: apenas descoberta.'; flags = '-sn'; portsRequired = false; break;
      case 'null': helpHtml = '<strong>NULL (-sN)</strong>: evasão.'; flags = '-sN'; break;
      case 'fin': helpHtml = '<strong>FIN (-sF)</strong>'; flags = '-sF'; break;
      case 'xmss': helpHtml = '<strong>XMAS (-sX)</strong>'; flags = '-sX'; break;
      case 'ack': helpHtml = '<strong>ACK (-sA)</strong>: mapeia firewall.'; flags = '-sA'; break;
      case 'version': helpHtml = '<strong>Version (-sV)</strong>: detecta serviços.'; flags = '-sV'; break;
      case 'os': helpHtml = '<strong>OS (-O)</strong>: detecta SO.'; flags = '-O'; break;
      case 'vuln': helpHtml = '<strong>Vuln (--script=vuln)</strong>: busca vulnerabilidades.'; flags = '--script=vuln'; break;
      case 'scripts': helpHtml = '<strong>Default scripts</strong>'; flags = '--script=default'; break;
      case 'brute': helpHtml = '<strong>Brute force</strong>'; flags = '--script=brute'; break;
    }
    this.helpDiv.innerHTML = helpHtml;

    // Mostrar/esconder campo portas
    const portsGroup = document.getElementById('guided-ports-group');
    portsGroup.style.display = portsRequired ? 'block' : 'none';

    // Validação de portas
    if (ports && !/^[0-9,\-]+$/.test(ports)) {
      this.portsWarning.textContent = '⚠️ Formato inválido. Use apenas números, vírgulas e hífen.';
    } else {
      this.portsWarning.textContent = '';
    }

    // Preview
    let cmd = 'nmap';
    if (flags) cmd += ' ' + flags;
    if (ports && portsRequired) {
      const cleanPorts = ports.replace(/\s+/g, '');
      if (cleanPorts) cmd += ' -p ' + cleanPorts;
    }
    if (timing) cmd += ' ' + timing;
    cmd += ' ' + target;
    this.previewSpan.textContent = cmd;
  }

  getPayload() {
    const type = this.scanTypeSel.value;
    return {
      targets: [this.targetInput.value.trim() || '192.168.1.0/24'],
      scan_type: type,
      ports: (type === 'ping') ? '' : (this.portsInput.value || '').trim(),
      timing: this.timingSel.value
    };
  }
}

// ==================== Inicialização da aplicação ====================
const scanList = new ScanList();
const resultViewer = new ResultViewer();
const wasmAnalyzer = new WasmAnalyzer();

// Instancia os formulários (cada um se renderiza dentro de sua tab)
const freeForm = new ScanFormFree('tab-free');
const guidedForm = new ScanFormGuided('tab-guided');

// Sistema de abas
document.querySelectorAll('.tab-btn').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    const tabId = btn.dataset.tab;
    document.querySelectorAll('.tab-content').forEach(tab => tab.classList.remove('active'));
    document.getElementById(`tab-${tabId}`).classList.add('active');
  });
});