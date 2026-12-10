'use strict';

const $ = (sel) => document.querySelector(sel);

const state = {
  config: null,
  role: '',
  accessDevices: [],
  useDevices: [],
  useServices: [],
  serviceTunnels: [],
  logs: [],
  accessRunning: false,
  connected: false,
};

function escapeHtml(value) {
  return String(value == null ? '' : value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function toast(message, type = 'ok') {
  const el = document.createElement('div');
  el.className = 'toast ' + type;
  el.textContent = message;
  $('#toasts').appendChild(el);
  setTimeout(() => el.remove(), 4500);
}

function setStatus(running, text) {
  $('#statusDot').className = 'dot ' + (running ? 'ok' : 'fail');
  $('#statusText').textContent = text;
}

function switchScreen(id) {
  document.querySelectorAll('main .screen').forEach((s) => s.classList.toggle('active', s.id === id));
  document.querySelectorAll('.tab').forEach((t) => t.classList.toggle('active', t.dataset.screen === id));
}

function showShell() {
  $('#roleScreen').classList.remove('active');
  $('#roleScreen').classList.add('hidden');
  $('#appShell').classList.remove('hidden');
}

function enterRole(role) {
  state.role = role;
  showShell();
  const isAccess = role === 'access';
  $('#tabAccess').classList.toggle('hidden', !isAccess);
  $('#tabUse').classList.toggle('hidden', isAccess);
  switchScreen(isAccess ? 'accessScreen' : 'useScreen');
  if (isAccess) startAccess();
}

/* ---------------- Access ---------------- */

function accessAddressText(addresses, port) {
  if (!addresses || !addresses.length) return `0.0.0.0:${port}`;
  return addresses.map((ip) => `${ip}:${port}`).join('   /   ');
}

async function startAccess() {
  $('#accessStatus').textContent = '启动中...';
  const res = await window.api.accessStart();
  if (!res.ok) {
    $('#accessStatus').textContent = '启动失败';
    $('#accessHint').textContent = res.error;
    setStatus(false, '启动失败');
    toast(res.error, 'error');
    return;
  }
  state.accessRunning = true;
  state.accessDevices = res.accessDevices || [];
  renderAccess({
    code: res.pairingCode,
    addresses: res.addresses,
    port: res.listenPort,
    devices: res.accessDevices || [],
    signalState: res.signalState,
    signalEndpoint: res.signalEndpoint,
  });
  setStatus(true, '接入端运行中');
  $('#accessStatus').textContent = '运行中';
  $('#accessHint').textContent = '使用端填入地址与配对码即可直连。';
}

function renderAccess(res) {
  $('#pairingCode').textContent = res.code || '--------';
  $('#accessAddress').textContent = accessAddressText(res.addresses, res.port);
  renderSignalState(res.signalState, res.signalEndpoint);
  state.accessDevices = res.devices || state.accessDevices;
  renderAccessDevices();
}

function renderSignalState(signalState, signalEndpoint) {
  const el = $('#signalState');
  if (!el) return;
  if (!signalState || signalState === 'off') {
    el.textContent = 'Cloudflare 信令：未配置';
    return;
  }
  const label = signalState === 'connected' ? '已注册' : '未连接';
  el.textContent = 'Cloudflare 信令：' + label +
    (signalEndpoint ? '（' + signalEndpoint + '）' : '');
}

function renderAccessDevices() {
  const tbody = $('#accessDeviceRows');
  tbody.innerHTML = '';
  $('#accessEmpty').classList.toggle('hidden', state.accessDevices.length > 0);
  for (const d of state.accessDevices) {
    const tr = document.createElement('tr');

    const share = document.createElement('td');
    const cb = document.createElement('input');
    cb.type = 'checkbox';
    cb.checked = !!d.exported;
    cb.addEventListener('change', () => toggleShare(d, cb));
    share.appendChild(cb);

    const name = document.createElement('td');
    name.innerHTML = '<div class="dev-name">' + escapeHtml(d.product || d.vendor || '未知设备') + '</div>' +
      '<div class="dev-sub">' + escapeHtml(d.vendor || '') +
      (d.serial ? ' · SN ' + escapeHtml(d.serial) : '') + '</div>';

    const busid = document.createElement('td');
    busid.className = 'mono';
    busid.textContent = d.busid;
    const vidpid = document.createElement('td');
    vidpid.innerHTML = '<span class="chip vid">' + escapeHtml(d.vid) + ':' + escapeHtml(d.pid) + '</span>';
    const cls = document.createElement('td');
    cls.innerHTML = '<span class="chip class">' + escapeHtml(d.className || d.class || '-') + '</span>';
    const st = document.createElement('td');
    st.innerHTML = d.exported ? '<span class="chip on">已共享</span>' : '<span class="chip off">未共享</span>';
    if (d.warning) st.title = d.warning;

    tr.append(share, name, busid, vidpid, cls, st);
    tbody.appendChild(tr);
  }
}

async function toggleShare(d, cb) {
  const sensitive = d.className === 'hid' || d.className === 'storage';
  let force = $('#forceShare') && $('#forceShare').checked;
  if (cb.checked && sensitive) {
    force = confirm('该设备是键鼠/存储类，共享可能影响本机。确认强制共享？');
    if (!force) { cb.checked = false; return; }
  }
  cb.disabled = true;
  const res = await window.api.accessShare(d.busid, cb.checked, force);
  cb.disabled = false;
  if (!res.ok) {
    cb.checked = !cb.checked;
    $('#accessHint').textContent = res.error;
    toast(res.error, 'error');
    return;
  }
  state.accessDevices = res.devices || state.accessDevices;
  renderAccessDevices();
  toast(cb.checked ? ('已共享 ' + d.busid) : ('已取消共享 ' + d.busid));
}

/* ---------------- Use ---------------- */

async function pair() {
  const address = $('#accessAddressInput').value.trim();
  const signalUrl = $('#signalUrlInput').value.trim();
  const code = $('#pairCodeInput').value.trim().toUpperCase();
  if (!address && !signalUrl) { toast('请填写接入端地址或 Cloudflare 信令 URL', 'error'); return; }
  if (!/^[A-Z0-9]{8}$/.test(code)) { toast('请输入 8 位配对码', 'error'); return; }
  $('#btnPair').disabled = true;
  $('#pairResult').textContent = '配对中...';
  const res = await window.api.usePair(address, code, signalUrl);
  $('#btnPair').disabled = false;
  if (!res.ok) {
    $('#pairResult').textContent = res.error;
    setStatus(false, '配对失败');
    toast(res.error, 'error');
    return;
  }
  state.connected = true;
  state.useDevices = res.devices || [];
  state.useServices = res.services || [];
  state.serviceTunnels = [];
  renderUseDevices();
  renderServices();
  $('#devicesCard').classList.remove('hidden');
  if (state.useServices.length) $('#servicesCard').classList.remove('hidden');
  $('#pairResult').textContent = signalUrl ? '已通过信令发现并直连' : '已配对';
  setStatus(true, '已连接（直连）');
  toast('配对成功');
}

async function testAccess() {
  const address = $('#accessAddressInput').value.trim();
  if (!address) { toast('请填写接入端地址', 'error'); return; }
  $('#pairResult').textContent = '测试中...';
  const res = await window.api.useTestAccess(address);
  if (res.ok) {
    $('#pairResult').textContent = '连接成功：' + res.address;
    toast('接入端可达');
  } else {
    $('#pairResult').textContent = '连接失败: ' + (res.error || '');
    toast('连接失败', 'error');
  }
}

function renderServices() {
  const list = $('#serviceList');
  if (!list) return;
  list.innerHTML = '';
  if (!state.useServices || !state.useServices.length) {
    list.textContent = '接入端没有检测到 HDC/ADB 服务。';
    $('#servicesCard').classList.add('hidden');
    return;
  }
  $('#servicesCard').classList.remove('hidden');
  for (const service of state.useServices) {
    const running = (state.serviceTunnels || []).find((t) => t.id === service.id);
    const row = document.createElement('div');
    row.className = 'row';
    const label = document.createElement('span');
    label.textContent = service.name + ' (' + service.port + ')';
    const status = document.createElement('span');
    status.className = 'chip ' + (running ? 'on' : 'off');
    status.textContent = running ? ('本地 127.0.0.1:' + running.localPort) : '未启动';
    const btn = document.createElement('button');
    btn.className = 'btn small ' + (running ? 'danger' : 'primary');
    btn.textContent = running ? '停止' : '启动';
    btn.addEventListener('click', () => toggleService(service, running));
    row.append(label, status, btn);
    if (running) {
      const hint = document.createElement('div');
      hint.className = 'muted small';
      hint.textContent = service.id === 'hdc'
        ? '设置 OHOS_HDC_SERVER_PORT=' + running.localPort
        : '设置 ANDROID_ADB_SERVER_PORT=' + running.localPort;
      row.appendChild(hint);
    }
    list.appendChild(row);
  }
}

async function toggleService(service, running) {
  try {
    if (running) {
      await window.api.useServiceStop(service.id);
      toast('已停止 ' + service.name);
    } else {
      const res = await window.api.useServiceStart(service.id);
      toast(service.name + ' 本地端口 ' + res.localPort);
    }
    const status = await window.api.getStatus();
    state.useServices = status.useServices || [];
    state.serviceTunnels = status.serviceTunnels || [];
    renderServices();
  } catch (e) {
    toast(e.message || '操作失败', 'error');
  }
}

function renderUseDevices() {
  const tbody = $('#useDeviceRows');
  tbody.innerHTML = '';
  $('#useEmpty').classList.toggle('hidden', state.useDevices.length > 0);
  for (const d of state.useDevices) {
    const tr = document.createElement('tr');
    const name = document.createElement('td');
    name.innerHTML = '<div class="dev-name">' + escapeHtml(d.product || d.vendor || '未知设备') + '</div>' +
      '<div class="dev-sub">' + escapeHtml(d.vendor || '') +
      (d.serial ? ' · SN ' + escapeHtml(d.serial) : '') + '</div>';
    const busid = document.createElement('td');
    busid.className = 'mono';
    busid.textContent = d.busid;
    const vidpid = document.createElement('td');
    vidpid.innerHTML = '<span class="chip vid">' + escapeHtml(d.vid) + ':' + escapeHtml(d.pid) + '</span>';
    const cls = document.createElement('td');
    cls.innerHTML = '<span class="chip class">' + escapeHtml(d.className || d.class || '-') + '</span>';
    const op = document.createElement('td');
    op.className = 'right';
    const btn = document.createElement('button');
    btn.className = 'btn small primary';
    btn.textContent = '连接';
    btn.addEventListener('click', () => attachDevice(d));
    op.appendChild(btn);
    tr.append(name, busid, vidpid, cls, op);
    tbody.appendChild(tr);
  }
}

async function attachDevice(d) {
  toast('正在连接 ' + d.busid + ' ...');
  const res = await window.api.useAttach(d.busid);
  if (!res.ok) { toast('连接失败: ' + res.error, 'error'); return; }
  let msg = '已连接 ' + d.busid;
  if (res.pnp && res.pnp.length) msg += '\n设备管理器: ' + res.pnp.map((p) => p.FriendlyName).join(', ');
  toast(msg);
}

/* ---------------- Logs ---------------- */

function appendLog(entry) {
  state.logs.push(entry);
  if (state.logs.length > 500) state.logs.shift();
  const box = $('#logBox');
  box.textContent = state.logs.map((l) => '[' + l.ts + '] [' + l.level + '] ' + l.message).join('\n');
  box.scrollTop = box.scrollHeight;
}

/* ---------------- Doctor ---------------- */

async function runDoctor() {
  const list = $('#doctorList');
  list.innerHTML = '<div class="muted">正在检查...</div>';
  const res = await window.api.doctor();
  list.innerHTML = '';
  if (!res.ok) {
    list.innerHTML = '<div class="check-item"><div class="check-detail">' + escapeHtml(res.error) + '</div></div>';
    return;
  }
  for (const c of res.checks) {
    const item = document.createElement('div');
    item.className = 'check-item';
    const icon = c.status === 'ok' ? '✓' : (c.status === 'warn' ? '!' : '✕');
    item.innerHTML = '<div class="check-icon ' + c.status + '">' + icon + '</div>' +
      '<div><div class="check-name">' + escapeHtml(c.name) + '</div>' +
      '<div class="check-detail">' + escapeHtml(c.detail || '') + '</div></div>';
    list.appendChild(item);
  }
}

/* ---------------- Settings ---------------- */

function fillSettings(cfg) {
  $('#cfgRole').value = cfg.role || '';
  $('#cfgListenPort').value = cfg.listenPort || 9443;
  $('#cfgAccessAddress').value = cfg.accessAddress || '';
  $('#cfgSignalUrl').value = cfg.signalUrl || '';
  $('#cfgPublicEndpoint').value = cfg.publicEndpoint || '';
  $('#cfgUsbipExe').value = cfg.usbipExe || '';
  $('#cfgTunnelPort').value = cfg.tunnelPort || 3240;
  $('#cfgControlPort').value = cfg.controlPort || 8322;
}

async function saveSettings() {
  const role = $('#cfgRole').value;
  const cfg = await window.api.setConfig({
    role,
    listenPort: Number($('#cfgListenPort').value) || 9443,
    accessAddress: $('#cfgAccessAddress').value.trim(),
    signalUrl: $('#cfgSignalUrl').value.trim(),
    publicEndpoint: $('#cfgPublicEndpoint').value.trim(),
    usbipExe: $('#cfgUsbipExe').value.trim() || 'usbip.exe',
    tunnelPort: Number($('#cfgTunnelPort').value) || 3240,
    controlPort: Number($('#cfgControlPort').value) || 8322,
  });
  state.config = cfg;
  $('#signalUrlInput').value = cfg.signalUrl || '';
  $('#settingsResult').textContent = '已保存';
  if (role !== state.role) {
    if (role) enterRole(role);
    else location.reload();
  }
}

/* ---------------- Update ---------------- */

let pendingUpdate = null;

async function loadVersion() {
  try {
    const res = await window.api.getVersion();
    $('#versionInfo').textContent = '当前版本：' + res.version;
  } catch (e) {
    $('#versionInfo').textContent = '当前版本：未知';
  }
}

async function checkUpdate() {
  const btn = $('#btnCheckUpdate');
  btn.disabled = true;
  $('#updateResult').textContent = '正在检查 GitHub Releases...';
  try {
    const res = await window.api.updateCheck();
    const update = res.update;
    $('#versionInfo').textContent = '当前版本：' + update.current;
    if (!update.updateAvailable) {
      pendingUpdate = null;
      $('#updateResult').textContent = '已是最新版本 ' + update.latest + '。';
      $('#releaseNotes').classList.add('hidden');
      $('#btnDoUpdate').classList.add('hidden');
      return;
    }
    pendingUpdate = update;
    $('#updateResult').textContent =
      '发现新版本 ' + update.latest + '（当前 ' + update.current + '）。';
    $('#releaseNotes').textContent = update.releaseNotes || '（该版本没有 release note）';
    $('#releaseNotes').classList.remove('hidden');
    if (!update.checksumUrl) {
      $('#updateResult').textContent =
        '发现新版本 ' + update.latest + '，但该版本未提供 SHA256SUMS，请手动下载。';
      $('#btnDoUpdate').classList.add('hidden');
      return;
    }
    $('#btnDoUpdate').classList.remove('hidden');
  } catch (e) {
    $('#updateResult').textContent = '检查失败: ' + (e.message || e);
  } finally {
    btn.disabled = false;
  }
}

async function installUpdate() {
  if (!pendingUpdate || !pendingUpdate.checksumUrl) return;
  const btn = $('#btnDoUpdate');
  btn.disabled = true;
  $('#updateResult').textContent = '正在下载并安装 ' + pendingUpdate.latest + ' ...';
  try {
    const res = await window.api.updateInstall();
    if (!res.updateAvailable) {
      $('#updateResult').textContent = '已是最新版本。';
      return;
    }
    $('#updateResult').textContent = '已安装 ' + res.latest + '，请重启 zusb-bridge 生效。';
    $('#btnDoUpdate').classList.add('hidden');
    setStatus(false, '更新已安装，需重启');
    toast('更新已安装，请重启程序');
  } catch (e) {
    $('#updateResult').textContent = '更新失败: ' + (e.message || e);
    toast(e.message || '更新失败', 'error');
  } finally {
    btn.disabled = false;
  }
}

async function autoCheckUpdate() {
  try {
    const res = await window.api.updateCheck();
    const update = res.update;
    if (!update || !update.updateAvailable) return;
    pendingUpdate = update;
    $('#versionInfo').textContent = '当前版本：' + update.current;
    $('#updateResult').textContent =
      '发现新版本 ' + update.latest + '，可在设置中更新。';
    $('#releaseNotes').textContent = update.releaseNotes || '（该版本没有 release note）';
    $('#releaseNotes').classList.remove('hidden');
    $('#btnDoUpdate').classList.remove('hidden');
    toast('发现新版本 ' + update.latest + '，可在设置中更新');
  } catch (e) {
    // Offline, rate-limited, or air-gapped: the manual check remains available.
  }
}

/* ---------------- Events ---------------- */

function bindEvents() {
  document.querySelectorAll('[data-screen]').forEach((btn) => {
    btn.addEventListener('click', () => switchScreen(btn.dataset.screen));
  });

  $('#btnRoleAccess').addEventListener('click', async () => {
    await window.api.setConfig({ role: 'access' });
    enterRole('access');
  });
  $('#btnRoleUse').addEventListener('click', async () => {
    await window.api.setConfig({ role: 'use' });
    enterRole('use');
  });

  $('#btnCopyCode').addEventListener('click', async () => {
    const code = $('#pairingCode').textContent.trim();
    if (code && code !== '--------') {
      await navigator.clipboard.writeText(code);
      toast('配对码已复制');
    }
  });
  $('#btnCopyAddress').addEventListener('click', async () => {
    const address = $('#accessAddress').textContent.trim();
    if (address && address !== '未启动') {
      await navigator.clipboard.writeText(address.split('   /   ')[0]);
      toast('地址已复制');
    }
  });
  $('#btnRefreshCode').addEventListener('click', async () => {
    const res = await window.api.accessRefreshCode();
    if (res.ok) { $('#pairingCode').textContent = res.code; toast('配对码已刷新'); }
    else toast(res.error, 'error');
  });
  $('#btnAccessRefresh').addEventListener('click', async () => {
    if (!state.accessRunning) { startAccess(); return; }
    const res = await window.api.accessDevices();
    if (res.ok) {
      state.accessDevices = res.devices || [];
      renderAccessDevices();
    } else {
      toast(res.error, 'error');
    }
  });

  $('#btnPair').addEventListener('click', pair);
  $('#btnTestAccess').addEventListener('click', testAccess);
  $('#pairCodeInput').addEventListener('keydown', (e) => { if (e.key === 'Enter') pair(); });

  $('#btnPorts').addEventListener('click', async () => {
    const res = await window.api.usePorts();
    $('#portsOut').textContent = res.output || '（无输出）';
    $('#portsOut').classList.remove('muted');
  });
  $('#btnDetach').addEventListener('click', async () => {
    const port = $('#detachPort').value.trim();
    if (!port) { toast('请输入端口', 'error'); return; }
    const res = await window.api.useDetach(port);
    if (!res.ok) { toast(res.error, 'error'); return; }
    toast('已断开端口 ' + port);
  });

  $('#btnDoctor').addEventListener('click', runDoctor);
  $('#btnSaveSettings').addEventListener('click', saveSettings);
  $('#btnCheckUpdate').addEventListener('click', checkUpdate);
  $('#btnDoUpdate').addEventListener('click', installUpdate);
  $('#btnClearLogs').addEventListener('click', () => { state.logs = []; $('#logBox').textContent = ''; });

  window.api.onEvent((ev) => {
    switch (ev.type) {
      case 'log': appendLog(ev); break;
      case 'status':
        if (ev.running) setStatus(true, state.role === 'access' ? '接入端运行中' : '已连接（直连）');
        else setStatus(false, '未启动');
        if (ev.status) renderSignalState(ev.status.signalState, ev.status.signalEndpoint);
        break;
      case 'pairing-code':
        $('#pairingCode').textContent = ev.code;
        break;
      case 'access-devices':
        state.accessDevices = ev.devices || [];
        renderAccessDevices();
        break;
      case 'use-devices':
        state.useDevices = ev.devices || [];
        renderUseDevices();
        $('#devicesCard').classList.remove('hidden');
        break;
      case 'services':
        state.useServices = ev.services || [];
        state.serviceTunnels = ev.tunnels || [];
        renderServices();
        break;
      case 'open_error':
        toast('打开设备失败: ' + (ev.message || ''), 'error');
        break;
      default: break;
    }
  });
}

async function init() {
  const cfg = await window.api.getConfig();
  state.config = cfg;
  fillSettings(cfg);
  $('#signalUrlInput').value = cfg.signalUrl || '';
  bindEvents();
  const logs = await window.api.getLogs();
  logs.forEach(appendLog);
  loadVersion();
  if (!cfg.role) {
    $('#roleScreen').classList.add('active');
    return;
  }
  enterRole(cfg.role);
  autoCheckUpdate();
}

init();
