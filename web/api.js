/* HTTP API shim: exposes the same window.api interface the renderer expects. */
(function () {
  'use strict';

  async function request(path, options = {}) {
    const res = await fetch(path, {
      method: options.method || 'GET',
      headers: { 'Content-Type': 'application/json' },
      body: options.body ? JSON.stringify(options.body) : undefined,
    });
    let data;
    try { data = await res.json(); } catch (e) { throw new Error('Invalid response from local server'); }
    if (!res.ok || data.ok === false) throw new Error(data.error || ('HTTP ' + res.status));
    return data;
  }

  const api = {
    getConfig: async () => (await request('/api/config')).config,
    setConfig: async (patch) => (await request('/api/config', { method: 'POST', body: patch })).config,
    getLogs: async () => (await request('/api/logs')).logs || [],
    accessStart: async () => request('/api/access/start', { method: 'POST' }),
    accessRefreshCode: async () => request('/api/access/refresh-code', { method: 'POST' }),
    accessDevices: async () => request('/api/access/devices'),
    accessShare: async (busid, shared, force) =>
      request('/api/access/share', { method: 'POST', body: { busid, shared, force } }),
    accessStop: async () => request('/api/access/stop', { method: 'POST' }),
    usePair: async (address, code, signalUrl) =>
      request('/api/use/pair', { method: 'POST', body: { address, code, signalUrl } }),
    useTestAccess: async (address) =>
      request('/api/use/test', { method: 'POST', body: { address } }),
    useServiceStart: async (id) =>
      request('/api/use/service/start', { method: 'POST', body: { id } }),
    useServiceStop: async (id) =>
      request('/api/use/service/stop', { method: 'POST', body: { id } }),
    getStatus: async () => (await request('/api/status')).status,
    useAttach: async (busid) => request('/api/use/attach', { method: 'POST', body: { busid } }),
    useDetach: async (port) => request('/api/use/detach', { method: 'POST', body: { port } }),
    usePorts: async () => request('/api/use/ports', { method: 'POST' }),
    doctor: async () => request('/api/doctor', { method: 'POST' }),
    getVersion: async () => request('/api/version'),
    updateCheck: async () => request('/api/update/check'),
    updateInstall: async () => request('/api/update', { method: 'POST' }),
    onEvent: (callback) => {
      let lastLogs = 0;
      let lastCode = '';
      let lastDevices = '';
      let lastUseDevices = '';
      let lastServices = '';
      let lastRunning = null;
      const timer = setInterval(async () => {
        try {
          const logs = (await request('/api/logs')).logs || [];
          for (; lastLogs < logs.length; lastLogs++) callback(Object.assign({ type: 'log' }, logs[lastLogs]));
          const status = (await request('/api/status')).status || {};
          if (status.accessRunning !== lastRunning) {
            lastRunning = status.accessRunning;
            callback({ type: 'status', running: !!status.accessRunning, status });
          }
          if (status.pairingCode && status.pairingCode !== lastCode) {
            lastCode = status.pairingCode;
            callback({ type: 'pairing-code', code: lastCode });
          }
          const devices = status.accessDevices || [];
          const sig = JSON.stringify(devices);
          if (sig !== lastDevices) {
            lastDevices = sig;
            callback({ type: 'access-devices', devices });
          }
          const useDevices = status.useDevices || [];
          const useSig = JSON.stringify(useDevices);
          if (useSig !== lastUseDevices) {
            lastUseDevices = useSig;
            callback({ type: 'use-devices', devices: useDevices });
          }
          const servicesSig = JSON.stringify({
            services: status.useServices || [],
            tunnels: status.serviceTunnels || [],
          });
          if (servicesSig !== lastServices) {
            lastServices = servicesSig;
            callback({
              type: 'services',
              services: status.useServices || [],
              tunnels: status.serviceTunnels || [],
            });
          }
        } catch (e) { /* server not ready yet */ }
      }, 2000);
      return () => clearInterval(timer);
    },
  };

  window.api = api;
})();
