// app.js

const daemonOut    = document.getElementById('daemon-output');
const wasmOut      = document.getElementById('wasm-output');
const scanListOut  = document.getElementById('scan-list');

const targetInput  = document.getElementById('target-input');
const scanTypeSel  = document.getElementById('scan-type');
const portsInput   = document.getElementById('ports-input');
const timingSel    = document.getElementById('timing');

const scanIdInput  = document.getElementById('scan-id-input');

let knownScanIds   = [];
let lastScanResult = null;
let calcScore      = null;

function logDaemon(msg) {
  daemonOut.textContent += msg + "\n";
}

function logWasm(msg) {
  wasmOut.textContent += msg + "\n";
}

function logScanList(msg) {
  scanListOut.textContent = msg;
}

async function callDaemon(path, options = {}) {
  const url = 'http://127.0.0.1:8080' + path;
  const opt = Object.assign({
    headers: { 'Content-Type': 'application/json' }
  }, options);

  const resp = await fetch(url, opt);
  const text = await resp.text();
  return text;
}

// Iniciar novo scan (POST /scan)
document.getElementById('start-scan').onclick = async () => {
  daemonOut.textContent = "";

  const target   = (targetInput.value || "").trim() || "192.168.1.0/24";
  const scanType = (scanTypeSel.value || "syn").trim();
  const ports    = (portsInput.value || "").trim();
  const timing   = (timingSel.value || "").trim(); // "", "T0".. "T5"

  const payload = {
    targets: [target],
    scan_type: scanType,
    ports: ports,
    timing: timing
  };

  try {
    const text = await callDaemon('/scan', {
      method: 'POST',
      body: JSON.stringify(payload)
    });
    logDaemon("POST /scan:\n" + text);

    try {
      const json = JSON.parse(text);
      if (json.ok && typeof json.id === 'number') {
        knownScanIds.push(json.id);
        scanIdInput.value = json.id;
      }
    } catch (e) {
      // ignore parse error
    }
  } catch (e) {
    logDaemon("Erro ao iniciar scan: " + e);
  }
};

// Atualizar lista de scans (GET /scan/list)
document.getElementById('refresh-list').onclick = async () => {
  scanListOut.textContent = "";
  try {
    const text = await callDaemon('/scan/list', { method: 'GET' });
    logScanList(text);

    try {
      const json = JSON.parse(text);
      if (Array.isArray(json.scans)) {
        knownScanIds = json.scans
          .map(s => s.id)
          .filter(id => typeof id === 'number');
      }
    } catch (_) {}
  } catch (e) {
    logScanList("Erro ao obter lista: " + e);
  }
};

// Ver status de um scan (GET /scan/status?id=X)
document.getElementById('check-status').onclick = async () => {
  daemonOut.textContent = "";
  const id = parseInt(scanIdInput.value, 10);
  if (!id) {
    logDaemon("Informe um ID de scan válido.");
    return;
  }
  try {
    const text = await callDaemon(`/scan/status?id=${id}`, { method: 'GET' });
    logDaemon(`GET /scan/status?id=${id}:\n` + text);
  } catch (e) {
    logDaemon("Erro ao obter status: " + e);
  }
};

// Buscar resultado de um scan (GET /scan/result?id=X)
document.getElementById('get-result').onclick = async () => {
  daemonOut.textContent = "";
  const id = parseInt(scanIdInput.value, 10);
  if (!id) {
    logDaemon("Informe um ID de scan válido.");
    return;
  }
  try {
    const text = await callDaemon(`/scan/result?id=${id}`, { method: 'GET' });
    logDaemon(`GET /scan/result?id=${id}:\n` + text);
    try {
      lastScanResult = JSON.parse(text);
    } catch (e) {
      lastScanResult = null;
    }
  } catch (e) {
    logDaemon("Erro ao obter resultado: " + e);
  }
};

// Inicializar WASM (calc_score)
const wasmInterval = setInterval(() => {
  if (typeof Module !== 'undefined' && Module.cwrap) {
    clearInterval(wasmInterval);
    calcScore = Module.cwrap('calc_score', 'number', ['number', 'number']);
  }
}, 100);

// Processar resultado com WASM
document.getElementById('process-result').onclick = () => {
  wasmOut.textContent = "";
  if (!calcScore) {
    logWasm("WASM ainda não carregado.");
    return;
  }
  if (!lastScanResult) {
    logWasm("Sem resultado de scan em memória. Faz GET /scan/result primeiro.");
    return;
  }

  try {
    const hosts = Array.isArray(lastScanResult.hosts) ? lastScanResult.hosts : [];
    const hostCount = hosts.length;
    let totalPorts = 0;

    for (const h of hosts) {
      if (Array.isArray(h.ports)) {
        totalPorts += h.ports.length;
      }
    }

    const score = calcScore(hostCount, totalPorts);
    logWasm(`Hosts: ${hostCount}, Portas: ${totalPorts}, Score (WASM): ${score}`);
  } catch (e) {
    logWasm("Erro ao processar resultado: " + e);
  }
};
