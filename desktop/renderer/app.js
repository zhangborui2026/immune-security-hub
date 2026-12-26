'use strict';

/**
 * 渲染进程脚本：移植自 web/console.py 内嵌页面。
 *
 * 安全约定（本项目装完即管理员环境，页面要渲染攻击者可控的 CommandLine /
 * TargetObject / Image）：
 *   · 不使用 innerHTML / outerHTML / insertAdjacentHTML / document.write；
 *   · 所有动态文本一律经 textContent / createTextNode 写入（见 asText 与 makeCell）；
 *   · 所有事件用 addEventListener 绑定（CSP 禁 unsafe-inline，也没有内联 on* 属性）；
 *   · 数据只通过同源 fetch（/api/*，由主进程代理）获取，页面不接触令牌与 Node。
 */

(function () {
  // ---------------- 基础 DOM 工具 ----------------
  var $id = function (id) {
    return document.getElementById(id);
  };

  /** 攻击者可控字段的统一出口：只接受标量，转成字符串后交给 textContent。 */
  var asText = function (value) {
    return value === null || value === undefined ? '' : String(value);
  };

  function clearNode(node) {
    if (!node) return;
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function makeElement(tag, className) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    return node;
  }

  function makeCell(content, className) {
    var td = makeElement('td', className);
    if (content instanceof Node) {
      td.appendChild(content);
    } else {
      // 关键：攻击者可控内容只作为文本节点进入 DOM，绝不会被解析成 HTML。
      td.textContent = asText(content);
    }
    return td;
  }

  function makeRow(cells) {
    var tr = makeElement('tr');
    cells.forEach(function (cell) {
      tr.appendChild(cell);
    });
    return tr;
  }

  function makePill(ok, label, danger) {
    var span = makeElement('span', 'pill ' + (danger ? 'bad' : ok ? 'ok' : 'warn'));
    span.textContent = asText(label);
    return span;
  }

  function makeButton(label, className, handler) {
    var button = makeElement('button', className || '');
    button.type = 'button';
    button.textContent = asText(label);
    button.addEventListener('click', handler);
    return button;
  }

  function makeButtonGroup(definitions) {
    var group = makeElement('span', 'row');
    definitions.forEach(function (definition) {
      group.appendChild(makeButton(definition[0], definition[1], definition[2]));
    });
    return group;
  }

  function setText(id, value) {
    var node = $id(id);
    if (node) node.textContent = asText(value);
  }

  function setBarWidth(id, rawPercent) {
    var node = $id(id);
    if (!node) return;
    var percent = Number(rawPercent);
    if (!isFinite(percent)) percent = 0;
    percent = Math.max(0, Math.min(100, percent));
    node.style.width = percent + '%';
  }

  function showBanner(message) {
    var banner = $id('banner');
    if (!banner) return;
    banner.textContent = asText(message);
    banner.style.display = 'block';
  }

  function hideBanner() {
    var banner = $id('banner');
    if (banner) banner.style.display = 'none';
  }

  // ---------------- 页面状态 ----------------
  var state = {
    booted: false,
    serviceChecked: false,
    service: null,
    serviceDown: true,
    opsFound: true,
    lastStatus: null,
    civ: null,
    pendingSignature: '',
    history: { cpu: [], mem: [] },
  };

  // ---------------- API（同源 fetch，由主进程代理） ----------------
  function buildApiError(status, data, rawText) {
    var err = new Error('');
    err.status = status;
    var detail = data && data.error;
    if (detail && typeof detail === 'object') {
      err.message = asText(detail.message) || 'HTTP ' + status;
      err.code = asText(detail.code);
      err.hint = asText(detail.hint);
    } else {
      err.message = (typeof detail === 'string' && detail) || 'HTTP ' + status;
      if (status === 401) {
        err.hint =
          '写操作需要令牌（X-Aegis-Token）。请用 `npm start -- --token <令牌>` 启动桌面端；令牌只在主进程使用，页面不可见。';
      } else if (!detail && rawText) {
        err.message = 'HTTP ' + status + '：' + rawText.slice(0, 200);
      }
    }
    return err;
  }

  async function apiGetJson(path) {
    var response = await fetch(path, { headers: { Accept: 'application/json' }, cache: 'no-store' });
    var text = await response.text();
    var data = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch (err) {
      data = null;
    }
    if (!response.ok) throw buildApiError(response.status, data, text);
    if (data === null) throw buildApiError(response.status, null, '服务返回了无法解析的 JSON');
    return data;
  }

  async function apiGetText(path) {
    var response = await fetch(path, { headers: { Accept: 'text/plain' }, cache: 'no-store' });
    var text = await response.text();
    if (!response.ok) throw buildApiError(response.status, null, text);
    return text;
  }

  async function apiPostJson(path, payload) {
    var response = await fetch(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify(payload || {}),
      cache: 'no-store',
    });
    var text = await response.text();
    var data = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch (err) {
      data = null;
    }
    if (!response.ok) throw buildApiError(response.status, data, text);
    if (data === null) throw buildApiError(response.status, null, text);
    return data;
  }

  function describeError(err) {
    if (!err) return '未知错误';
    var head = err.message || String(err);
    if (err.code) head += '（' + err.code + '）';
    if (err.status) head += ' [HTTP ' + err.status + ']';
    return err.hint ? head + '\n' + err.hint : head;
  }

  // ---------------- 指标与趋势 ----------------
  function pushHistory(cpu, mem) {
    var history = state.history;
    history.cpu.push(Math.max(0, Math.min(100, Number(cpu) || 0)));
    history.mem.push(Math.max(0, Math.min(100, Number(mem) || 0)));
    while (history.cpu.length > 40) {
      history.cpu.shift();
      history.mem.shift();
    }
    drawSpark();
  }

  function drawSpark() {
    var canvas = $id('spark');
    if (!canvas || !canvas.getContext) return;
    var ctx = canvas.getContext('2d');
    if (!ctx) return;
    var width = canvas.width;
    var height = canvas.height;
    ctx.clearRect(0, 0, width, height);
    var draw = function (series, color) {
      if (series.length < 2) return;
      ctx.beginPath();
      ctx.strokeStyle = color;
      ctx.lineWidth = 2;
      for (var i = 0; i < series.length; i += 1) {
        var x = (i * (width - 4)) / (series.length - 1) + 2;
        var y = height - 2 - (series[i] / 100) * (height - 4);
        if (i) ctx.lineTo(x, y);
        else ctx.moveTo(x, y);
      }
      ctx.stroke();
    };
    draw(state.history.mem, '#1F2933');
    draw(state.history.cpu, '#C17A45');
  }

  function renderMetrics(m) {
    if (!m || m.error) return;
    setText('m-cpu', m.cpu);
    setBarWidth('m-cpu-bar', m.cpu);
    setText('m-mem', m.memPct);
    setBarWidth('m-mem-bar', m.memPct);
    setText('m-mem-note', asText(m.memUsed) + ' / ' + asText(m.memTotal) + ' MB');
    setText('m-disk', m.diskPct);
    setBarWidth('m-disk-bar', m.diskPct);
    setText('m-disk-note', '剩余 ' + asText(m.diskFree) + ' / ' + asText(m.diskTotal) + ' GB');
    setText('m-procs', m.procs);
    pushHistory(m.cpu, m.memPct);
  }

  async function quick() {
    try {
      var metrics = await apiGetJson('/api/metrics');
      renderMetrics(metrics);
    } catch (err) {
      // 服务不可用时由启动检测/覆盖层统一提示，这里不重复刷错误。
    }
  }

  // ---------------- 状态总览 ----------------
  function renderEvents(events) {
    var tbody = $id('t-events');
    if (!tbody) return;
    clearNode(tbody);
    var items = Array.isArray(events) ? events.slice(0, 8) : [];
    if (!items.length) {
      var emptyRow = makeRow([makeCell('暂无事件', 'note')]);
      emptyRow.firstChild.colSpan = 2;
      tbody.appendChild(emptyRow);
      return;
    }
    items.forEach(function (event) {
      tbody.appendChild(makeRow([makeCell(event && event.source, 'mono'), makeCell(event && event.text)]));
    });
  }

  function renderDaemons(daemons, services) {
    var tbody = $id('t-daemon');
    if (!tbody) return;
    clearNode(tbody);
    (Array.isArray(daemons) ? daemons : []).forEach(function (daemon) {
      tbody.appendChild(
        makeRow([
          makeCell(daemon.name),
          makeCell(makePill(Boolean(daemon.alive), daemon.alive ? '在线' : '离线')),
          makeCell((daemon.pids || []).join(','), 'mono'),
          makeCell(
            makeButton('重启', '', function () {
              daemonRestart(daemon.name);
            })
          ),
        ])
      );
    });
    (Array.isArray(services) ? services : []).forEach(function (service) {
      tbody.appendChild(
        makeRow([
          makeCell(asText(service.name) + '（服务）'),
          makeCell(makePill(service.status === 'Running', service.status)),
          makeCell('-', 'mono'),
          makeCell(
            makeButtonGroup([
              ['启动', '', function () { serviceAction('start'); }],
              ['重启', '', function () { serviceAction('restart'); }],
              ['停止', 'danger', function () { serviceAction('stop'); }],
            ])
          ),
        ])
      );
    });
  }

  function renderTasks(tasks) {
    var tbody = $id('t-task');
    if (!tbody) return;
    clearNode(tbody);
    (Array.isArray(tasks) ? tasks : []).forEach(function (task) {
      tbody.appendChild(
        makeRow([
          makeCell(task.name),
          makeCell(task.exists ? makePill(task.state === 'Ready', task.state) : makePill(false, 'missing')),
          makeCell(task.last, 'mono'),
          makeCell(task.next, 'mono'),
          makeCell(task.lastResult === null || task.lastResult === undefined ? '' : task.lastResult, 'mono'),
          makeCell(
            makeButtonGroup([
              ['运行', '', function () { taskAction(task.name, true); }],
              ['停止', 'danger', function () { taskAction(task.name, false); }],
            ])
          ),
        ])
      );
    });
  }

  function renderImmune(immune) {
    var tbody = $id('t-immune');
    if (!tbody) return;
    clearNode(tbody);
    var im = immune || {};
    var entries = [
      ['分类', (im.categories || []).join(', ')],
      ['进程名', im.processNames || 0],
      ['完整路径', im.hardPaths || 0],
      ['路径前缀', im.pathPrefixes || 0],
      ['命令行模式', im.cmdlinePatterns || 0],
      ['绝对禁区', im.forbidden || 0],
    ];
    entries.forEach(function (entry) {
      tbody.appendChild(makeRow([makeCell(entry[0]), makeCell(entry[1], 'mono')]));
    });
  }

  function renderStatus(data) {
    if (!data) return;
    state.lastStatus = data;
    if (data.error) {
      showBanner('状态获取失败：' + asText(data.detail || data.error));
      return;
    }
    state.opsFound = Boolean(data.opsFound);
    if (state.opsFound) {
      hideBanner();
    } else {
      showBanner('未连接：本机未检测到 Aegis-Immune（' + asText(data.opsRoot) + '）。控制台仍可运行，但控制动作不可用。');
    }

    setText('h-host', data.host || '-');
    setText('h-time', data.time || '-');
    if (data.metrics && data.metrics.procs != null) setText('m-procs', data.metrics.procs);

    var daemons = Array.isArray(data.daemons) ? data.daemons : [];
    setText('m-daemon', daemons.filter(function (item) { return item.alive; }).length + ' / ' + daemons.length);
    setText(
      'm-daemon-note',
      daemons
        .map(function (item) {
          return asText(item.name) + (item.alive ? '●' : '○');
        })
        .join(' ')
    );

    var tasks = Array.isArray(data.tasks) ? data.tasks : [];
    setText('m-task', tasks.filter(function (item) { return item.exists; }).length + ' / ' + tasks.length);

    var service = (Array.isArray(data.services) && data.services[0]) || {};
    var serviceCell = $id('m-svc');
    if (serviceCell) {
      clearNode(serviceCell);
      serviceCell.appendChild(
        service.status === 'Running' ? makePill(true, 'Running') : makePill(false, service.status || 'missing')
      );
    }

    var immune = data.immune || {};
    var total = (immune.processNames || 0) + (immune.hardPaths || 0) + (immune.pathPrefixes || 0) + (immune.cmdlinePatterns || 0);
    setText('m-immune', total);
    setText(
      'm-immune-note',
      '进程 ' + (immune.processNames || 0) + ' · 路径 ' + (immune.hardPaths || 0) + ' · 前缀 ' +
        (immune.pathPrefixes || 0) + ' · 命令行 ' + (immune.cmdlinePatterns || 0)
    );

    renderEvents(data.events);
    renderDaemons(data.daemons, data.services);
    renderTasks(data.tasks);
    renderImmune(data.immune);
  }

  async function refresh() {
    try {
      var data = await apiGetJson('/api/status');
      renderStatus(data);
      quick();
      loadAlerts();
    } catch (err) {
      if (state.service && state.service.ok) {
        showBanner('状态读取失败：' + describeError(err));
      }
    }
  }

  // ---------------- 进程 ----------------
  function renderProcs(items) {
    var tbody = $id('t-procs');
    if (!tbody) return;
    clearNode(tbody);
    var list = Array.isArray(items) ? items : [];
    if (!list.length) {
      var emptyRow = makeRow([makeCell('无匹配', 'note')]);
      emptyRow.firstChild.colSpan = 5;
      tbody.appendChild(emptyRow);
      return;
    }
    list.forEach(function (proc) {
      var pathCell = makeCell(proc.path || '-', 'mono ellipsis');
      pathCell.title = asText(proc.path);
      tbody.appendChild(
        makeRow([
          makeCell(proc.name),
          makeCell(proc.pid, 'mono'),
          makeCell(proc.wsMB, 'mono'),
          pathCell,
          makeCell(
            makeButton('结束', 'danger', function () {
              killProc(proc.pid, proc.name);
            })
          ),
        ])
      );
    });
  }

  async function loadProcs() {
    var input = $id('pq');
    var query = input ? String(input.value || '').trim() : '';
    try {
      var data = await apiGetJson('/api/processes?q=' + encodeURIComponent(query));
      renderProcs(data.items);
    } catch (err) {
      // 服务不可用时由覆盖层提示；本地不留白，保留上一次列表。
    }
  }

  // ---------------- 告警 ----------------
  function renderAlerts(data) {
    var tbody = $id('t-alerts');
    if (!tbody) return;
    clearNode(tbody);
    var items = data && Array.isArray(data.items) ? data.items : [];
    var hint = data && data.hint ? asText(data.hint) : '';
    setText('alert-note', items.length ? items.length + ' 条告警（最近）' : hint || '暂无告警');
    if (!items.length) {
      var emptyRow = makeRow([makeCell(hint || '暂无告警', 'note')]);
      emptyRow.firstChild.colSpan = 5;
      tbody.appendChild(emptyRow);
      return;
    }
    items.forEach(function (alert) {
      var time = asText(alert.ts).replace('T', ' ').substring(0, 19);
      var danger = alert.level === 'high';
      tbody.appendChild(
        makeRow([
          makeCell(time, 'mono'),
          makeCell(makePill(danger, alert.level || '-', danger)),
          makeCell(asText(alert.rule) + ' ' + asText(alert.ruleName)),
          makeCell(alert.technique, 'mono'),
          makeCell(alert.detail),
        ])
      );
    });
  }

  async function loadAlerts() {
    try {
      var data = await apiGetJson('/api/alerts?limit=50');
      renderAlerts(data);
    } catch (err) {
      setText('alert-note', '读取失败：' + describeError(err));
    }
  }

  // ---------------- 待确认处置（检测 → 智能体分析 → 用户确认） ----------------
  function notifyPending(items) {
    if (typeof Notification === 'undefined') return;
    var signature = items.map(function (item) { return asText(item.id); }).join('|');
    if (signature === state.pendingSignature) return;
    state.pendingSignature = signature;
    if (!items.length) return;
    try {
      var notification = new Notification('Aegis-Immune 待确认处置', {
        body: '有 ' + items.length + ' 条检测告警等待你确认；确认前不会执行任何动作。'
      });
      notification.onclick = function () { window.focus(); };
    } catch (err) { /* 没有通知权限时依赖页面内待确认面板 */ }
  }

  function renderResponses(data) {
    var tbody = $id('t-responses');
    if (!tbody) return;
    clearNode(tbody);
    var items = data && Array.isArray(data.items) ? data.items : [];
    var error = data && data.error ? asText(data.error) : '';
    notifyPending(items);
    setText('response-note', error || (items.length ? ('待确认 ' + items.length + ' 项，确认前不会执行任何动作') : '无待确认项'));
    if (!items.length) {
      var empty = makeRow([makeCell(error || '暂无待确认项', 'note')]);
      empty.firstChild.colSpan = 6;
      tbody.appendChild(empty);
      return;
    }
    items.forEach(function (item) {
      var alert = item.alert || {};
      var analysis = item.analysis || {};
      var target = asText(item.target_path) || (asText(item.target_image) + (item.target_pid ? ' (PID ' + asText(item.target_pid) + ')' : ''));
      var verdict = asText(analysis.verdict) + (item.analysis_source === 'rule_fallback' ? '（规则降级）' : '');
      var actionText = (item.actions || []).map(function (action) {
        return action === 'kill' ? '终止进程' : (action === 'quarantine' ? '隔离文件' : asText(action));
      }).join(' + ');
      var buttonGroup = makeElement('span', 'row');
      buttonGroup.appendChild(makeButton('确认执行', 'danger', function () { responseApprove(item.id); }));
      buttonGroup.appendChild(makeButton('拒绝', '', function () { responseDeny(item.id); }));
      var time = asText(item.created_at).replace('T', ' ');
      tbody.appendChild(makeRow([
        makeCell(time, 'mono'),
        makeCell(asText(alert.rule) + ' / ' + asText(alert.level)),
        makeCell(target, 'mono'),
        makeCell(verdict),
        makeCell(actionText),
        makeCell(buttonGroup),
      ]));
    });
  }

  async function loadResponses() {
    try {
      var data = await apiGetJson('/api/response/pending');
      renderResponses(data);
    } catch (err) {
      setText('response-note', '待确认处置读取失败：' + describeError(err));
    }
  }

  async function responseApprove(id) {
    if (!confirm('确认对这条告警执行处置？\n这一步会实际终止进程或隔离文件，且可能无法撤销。')) return;
    try {
      var data = await apiPostJson('/api/response/approve', { id: id, confirm: true });
      if (!data || !data.ok) alert('执行失败：' + asText((data && data.error) || '未知错误'));
      loadResponses();
      loadAlerts();
    } catch (err) {
      alert('执行失败：' + describeError(err));
    }
  }

  async function responseDeny(id) {
    try {
      var data = await apiPostJson('/api/response/deny', { id: id });
      if (!data || !data.ok) alert('拒绝操作失败：' + asText((data && data.error) || '未知错误'));
      loadResponses();
    } catch (err) {
      alert('拒绝操作失败：' + describeError(err));
    }
  }

  // ---------------- CIV 免疫诊断 ----------------
  function renderCiv(data) {
    if (!data) return;
    if (!data.ok) {
      setText('civ-out', 'CIV 诊断失败：' + asText(data.error || '未知错误') + '\n' + asText(data.hint));
      var pacifyButton = $id('btn-civ-pacify');
      if (pacifyButton) pacifyButton.disabled = true;
      return;
    }
    state.civ = data;
    var danger = data.stage === 'aids' || data.stage === 'immunodeficiency';

    var summary = $id('civ-summary');
    if (summary) {
      clearNode(summary);
      summary.appendChild(
        makeRow([
          makeCell(makePill(data.stage === 'negative', data.stage_label || data.stage, danger)),
          makeCell(asText(data.index) + '/100（CD4 等效 ' + asText(data.cd4_percent) + '%）', 'mono'),
          makeCell((data.broken || []).join('、') || '无', 'mono'),
          makeCell((data.strains || []).join('、') || '无', 'mono'),
          makeCell(
            asText(data.viral_load) + ' 条证据 / ' + ((data.notes || []).join('；') || '无备注'),
            'mono'
          ),
        ])
      );
    }

    var assets = $id('civ-assets');
    if (assets) {
      clearNode(assets);
      var assetItems = Array.isArray(data.assets) ? data.assets : [];
      if (!assetItems.length) {
        var emptyAssets = makeRow([makeCell('无资产', 'note')]);
        emptyAssets.firstChild.colSpan = 4;
        assets.appendChild(emptyAssets);
      } else {
        assetItems.forEach(function (asset) {
          var evidenceCell = makeCell(asset.evidence || '-', 'mono ellipsis-sm');
          evidenceCell.title = asText(asset.evidence);
          assets.appendChild(
            makeRow([
              makeCell(asset.name || asset.id),
              makeCell(asset.layer_label || asset.layer || ''),
              makeCell(makePill(asset.healthy === true, asset.status || '未探测', asset.healthy === false)),
              evidenceCell,
            ])
          );
        });
      }
    }

    var actionList = $id('civ-actions');
    var pacify = (data.actions && data.actions.pacify) || [];
    if (actionList) {
      clearNode(actionList);
      if (!pacify.length) {
        var emptyActions = makeRow([makeCell('本轮无「抚」动作', 'note')]);
        emptyActions.firstChild.colSpan = 2;
        actionList.appendChild(emptyActions);
      } else {
        pacify.forEach(function (action) {
          actionList.appendChild(makeRow([makeCell(action.key, 'mono'), makeCell(action.reason || '')]));
        });
      }
    }

    var blocked = (data.actions && data.actions.blocked) || [];
    var eradicate = (data.actions && data.actions.eradicate) || [];
    setText(
      'civ-blocked',
      '不剿/待人工：' + blocked.length + ' 项；剿动作：' + eradicate.length + ' 项（仅允许人工在 PowerShell 执行，控制台不提供按钮）'
    );

    var pacifyButtonNode = $id('btn-civ-pacify');
    if (pacifyButtonNode) pacifyButtonNode.disabled = !(data.can_pacify && pacify.length);
    setText(
      'civ-out',
      '诊断时间 ' + asText(data.as_of || '') + '；本轮「抚」' + pacify.length + ' 项' +
        (data.cached ? '（缓存结果，可点「重新诊断」刷新）' : '') + '\n' + ((data.notes || []).join('\n') || '无备注')
    );
  }

  async function loadCiv(force) {
    setText('civ-out', force ? '重新诊断中（只读探针，可能需要数秒）…' : '读取 CIV 诊断…');
    try {
      var data = await apiGetJson('/api/civ' + (force ? '?refresh=1' : ''));
      renderCiv(data);
    } catch (err) {
      setText('civ-out', 'CIV 诊断请求失败：' + describeError(err));
    }
  }

  // ---------------- 写操作 ----------------
  function setOutput(message) {
    setText('out', message);
  }

  async function post(action, payload) {
    setOutput('执行中：' + action + ' …');
    try {
      var data = await apiPostJson('/api/action', Object.assign({ action: action }, payload || {}));
      var ok = Boolean(data && data.ok);
      setOutput((ok ? '✓ ' : '✗ ') + action + '\n\n' + asText((data && (data.output || data.error)) || ''));
      refresh();
      loadProcs();
    } catch (err) {
      setOutput('请求失败：' + describeError(err));
    }
  }

  function killProc(pid, name) {
    if (!confirm('确认结束进程 ' + asText(name) + '（PID ' + asText(pid) + '）？')) return;
    // S4 加固：proc_kill 必须同时提供 pid + name（服务端会用 tasklist 二次校验镜像名）。
    post('proc_kill', { pid: pid, name: name });
  }

  function daemonRestart(name) {
    if (!confirm('确认重启 ' + asText(name) + ' ？')) return;
    post('daemon_restart', { name: name });
  }

  function taskAction(name, run) {
    if (!confirm('确认' + (run ? '运行' : '停止') + '任务 ' + asText(name) + ' ？')) return;
    post(run ? 'task_run' : 'task_end', { name: name });
  }

  function serviceAction(mode) {
    if (!confirm('确认对 WatchdogSvc 执行 ' + asText(mode) + ' ？')) return;
    post('svc_' + mode, {});
  }

  function immune(undo, preview) {
    var input = $id('im-name');
    var name = input ? String(input.value || '').trim() : '';
    if (!name) {
      alert('请填写进程名');
      return;
    }
    if (!undo && !preview && !confirm('确认把 ' + name + ' 加入免疫耐受？')) return;
    var categoryNode = $id('im-cat');
    post('immune', {
      name: name,
      category: categoryNode ? categoryNode.value : '',
      undo: Boolean(undo),
      preview: Boolean(preview),
    });
  }

  function runAction(key) {
    if (!confirm('确认执行 ' + key + ' ？')) return;
    post(key, {});
  }

  function guerrilla(phase) {
    var targetNode = $id('g-target');
    post('guerrilla', { phase: phase, target: targetNode ? String(targetNode.value || '').trim() : '' });
  }

  function sysmonOnce() {
    post('sysmon_once', { minutes: 30 });
    setTimeout(loadAlerts, 4000);
  }

  async function pacifyCiv() {
    if (!state.civ) return;
    var count = ((state.civ.actions && state.civ.actions.pacify) || []).length;
    if (!count) {
      alert('本轮没有可执行的「抚」动作');
      return;
    }
    if (!confirm('将执行 ' + count + ' 项「抚」（修复自身免疫，不包含「剿」）。确认继续？')) return;
    if (prompt('二次确认：请输入 pacify（小写）') !== 'pacify') {
      alert('二次确认失败，未执行');
      return;
    }
    setText('civ-out', '执行「抚」中…');
    try {
      var data = await apiPostJson('/api/civ/pacify', { confirm: 'pacify' });
      setText(
        'civ-out',
        (data.ok ? '✓ ' : '✗ ') + '抚执行结果：成功 ' + ((data.executed || []).length) + ' 条，失败 ' +
          ((data.failed || []).length) + ' 条\n' + asText(data.message) + '\n' +
          (data.receipt && data.receipt.path ? 'AI-CAP 回执：' + asText(data.receipt.path) : '回执错误：' + asText(data.receipt_error || '无'))
      );
      loadCiv(true);
    } catch (err) {
      setText('civ-out', '执行失败：' + describeError(err));
    }
  }

  async function loadLog() {
    var nameNode = $id('log-name');
    var keywordNode = $id('log-kw');
    var name = nameNode ? nameNode.value : 'Guardian.log';
    var keyword = keywordNode ? String(keywordNode.value || '').trim() : '';
    try {
      var text = await apiGetText(
        '/api/logs?name=' + encodeURIComponent(name) + '&lines=300&kw=' + encodeURIComponent(keyword)
      );
      setText('log', text || '（空）');
    } catch (err) {
      setText('log', '读取失败：' + describeError(err));
    }
  }

  // ---------------- 服务存活与 API 版本 ----------------
  function apiLabel(status) {
    if (!status) return '未知';
    if (!status.reachable) return '不可达';
    if (!status.versionOk) return '版本不匹配';
    if (!status.apiVersion) return '未知';
    return status.apiVersion.major + '.' + status.apiVersion.minor;
  }

  function renderServiceProblem(status) {
    var title = $id('svc-title');
    if (!title) return;
    if (!status) {
      title.textContent = '控制台服务状态未知';
    } else if (!status.reachable) {
      title.textContent = '控制台服务不可用';
    } else if (!status.versionOk) {
      title.textContent = 'API 版本不兼容（桌面端与控制台版本不一致）';
    } else {
      title.textContent = '控制台服务异常';
    }

    setText('svc-message', status && status.error ? status.error.message : '未能完成服务检测');
    setText('svc-url', status ? status.consoleUrl : '-');
    setText('svc-http', status ? status.httpStatus || '0（无响应）' : '-');
    setText('svc-server', status && status.serverHeader ? status.serverHeader : '（无 Server 头）');
    setText('svc-expected', status && status.expectedApi ? status.expectedApi.display : '-');
    setText('svc-checked', status && status.checkedAt ? status.checkedAt : '-');

    var hint = status && status.error ? asText(status.error.hint) : '';
    if (status && !status.versionOk && status.reachable) {
      hint += (hint ? '\n' : '') + '桌面端与 web/console.py 必须使用同一套接口协议（当前要求的 API 大版本为 ' +
        asText(status.expectedApi && status.expectedApi.display) + '）。';
    }
    if (status && status.error && status.error.code === 'E_UNAUTHORIZED') {
      hint += (hint ? '\n' : '') + '提示：令牌只在主进程使用，不会显示在本页面。';
    }
    setText('svc-hint', hint || '请启动控制台服务后点击「重新检测」。');
  }

  function applyServiceStatus(status) {
    var previousDown = state.serviceDown;
    state.service = status || null;
    var down = !(status && status.ok);

    if (!state.serviceChecked) {
      // 首次结果不触发"恢复刷新"，避免与启动时的数据加载重复。
      previousDown = true;
      state.serviceChecked = true;
    }

    var indicator = $id('svc-indicator');
    var overlay = $id('service-overlay');
    if (down) {
      if (overlay) overlay.hidden = false;
      renderServiceProblem(status);
      if (indicator) {
        indicator.className = 'pill bad';
        indicator.textContent = status && status.reachable ? 'API 版本不兼容' : '服务不可用';
      }
    } else {
      if (overlay) overlay.hidden = true;
      if (indicator) {
        indicator.className = 'pill ok';
        indicator.textContent = '服务在线 · API ' + apiLabel(status);
      }
      if (previousDown && state.booted) {
        hideBanner();
        refresh();
        loadProcs();
        loadAlerts();
      }
    }
    state.serviceDown = down;
  }

  async function retryService() {
    var retryButton = $id('btn-svc-retry');
    if (retryButton) retryButton.disabled = true;
    try {
      if (!window.aegis) throw new Error('未检测到 Electron 预加载桥');
      var status = await window.aegis.checkService();
      applyServiceStatus(status);
    } catch (err) {
      applyServiceStatus(null);
      setText('svc-message', '服务检测失败：' + describeError(err));
    } finally {
      if (retryButton) retryButton.disabled = false;
    }
  }

  // ---------------- 事件绑定 ----------------
  async function buildSystemSummary(extra) {
    var parts = [];
    try {
      var status = await apiGetJson('/api/status');
      parts.push('系统状态：主机=' + asText(status.host) + '，进程数=' + asText(status.metrics && status.metrics.procs) +
        '，守护进程=' + ((status.daemons || []).filter(function (d) { return d.alive; }).length) + '/' + (status.daemons || []).length +
        '，计划任务=' + (status.tasks || []).length);
    } catch (err) { parts.push('系统状态：读取失败'); }
    try {
      var alerts = await apiGetJson('/api/alerts?limit=20');
      var items = (alerts && alerts.items) || [];
      parts.push('最近告警：' + items.length + ' 条；' + items.slice(0, 10).map(function (a) {
        return asText(a.level) + '/' + asText(a.rule) + '/' + asText(a.ruleName || a.detail).slice(0, 120);
      }).join(' | '));
    } catch (err) { parts.push('最近告警：读取失败'); }
    try {
      var civ = await apiGetJson('/api/civ');
      parts.push('CIV 免疫诊断：index=' + asText(civ.index) + '，stage=' + asText(civ.stage_label || civ.stage) +
        '，broken=' + ((civ.broken || []).map(function (b) { return b.id || b; }).join(',') || '无'));
    } catch (err) { parts.push('CIV：读取失败'); }
    if (extra) parts.push('用户补充：' + extra);
    return parts.join('\n');
  }

  async function aiAnalyze() {
    var summaryNode = $id('ai-summary');
    var extra = summaryNode ? String(summaryNode.value || '').trim() : '';
    var providerNode = $id('ai-provider');
    var provider = providerNode ? providerNode.value : 'deepseek';
    try {
      var providers = await apiGetJson('/api/ai/providers');
      if (!providers || !providers.configured || !providers.configured[provider]) {
        alert('内置智能体还没有配置 API Key。请先在上方填写 Key 并点“保存 Key”，再分析。');
        return;
      }
    } catch (err) {
      alert('读取智能体配置失败，请稍后重试。');
      return;
    }
    setText('ai-out', '内置智能体正在汇总整个系统并分析…');
    try {
      var summary = await buildSystemSummary(extra);
      var data = await apiPostJson('/api/ai/analyze', {
        provider: provider,
        summary: summary
      });
      setText('ai-out', (data && data.ok ? '✓ ' : '✗ ') + JSON.stringify(data, null, 2));
    } catch (err) {
      setText('ai-out', '智能体请求失败：' + describeError(err));
    }
  }

  async function avScan(approved) {
    var pathNode = $id('av-path');
    var target = pathNode ? String(pathNode.value || '').trim() : '';
    if (!target) { alert('请填写要扫描的绝对路径'); return; }
    if (approved && !confirm('确认扫描并查杀？Defender 会实际清除/隔离检出的病毒或木马。')) return;
    setText('av-out', (approved ? '扫描并查杀中' : '仅检测中') + '…');
    try {
      var data = await apiPostJson('/api/av/scan', { path: target, approved: Boolean(approved) });
      setText('av-out', JSON.stringify(data, null, 2));
    } catch (err) {
      setText('av-out', '扫描请求失败：' + describeError(err));
    }
  }

  async function loadAiPermission() {
    try {
      var data = await apiGetJson('/api/ai/permission');
      var node = $id('ai-permission');
      if (node && data && data.mode) {
        var matched = Array.prototype.some.call(node.options, function (o) { return o.value === data.mode; });
        if (matched) node.value = data.mode;
      }
      var note = $id('ai-permission-note');
      if (note && data && data.mode) {
        var found = (data.modes || []).filter(function (m) { return m.id === data.mode; })[0];
        note.textContent = found ? found.desc : '当前：' + data.mode;
      }
    } catch (err) {
      setText('ai-permission-note', '权限读取失败，请稍后重试（不影响查看状态）');
    }
  }

  async function saveAiKey() {
    var keyNode = $id('ai-key');
    var providerNode = $id('ai-provider');
    var key = keyNode ? String(keyNode.value || '').trim() : '';
    if (!key) { alert('请先填写 API Key'); return; }
    try {
      var data = await apiPostJson('/api/ai/key', {
        provider: providerNode ? providerNode.value : 'deepseek',
        key: key
      });
      if (data && data.ok) {
        if (keyNode) keyNode.value = '';
        alert('API Key 已保存到本机（DPAPI 加密），不会显示在页面或日志里。');
        setText('ai-permission-note', 'Key 已保存；当前权限：' + ((data.configured && Object.keys(data.configured).filter(function (k) { return data.configured[k]; }).length) || 0) + ' 家已配置');
      } else {
        alert('保存失败：' + ((data && data.error) || '未知错误'));
      }
    } catch (err) {
      alert('保存失败：' + describeError(err));
    }
  }

  async function saveAiPermission() {
    var node = $id('ai-permission');
    if (!node) return;
    try {
      var data = await apiPostJson('/api/ai/permission', { mode: node.value });
      setText('ai-permission-note', data && data.ok ? ('已切换为：' + data.label) : '切换失败');
    } catch (err) {
      setText('ai-permission-note', '切换失败：' + describeError(err));
      await loadAiPermission();
    }
  }

  async function threatCluster(demo) {
    var eventsNode = $id('threat-events');
    var refsNode = $id('threat-refs');
    var dateNode = $id('threat-date');
    var payload = { demo: Boolean(demo) };
    if (!demo) {
      var eventsPath = eventsNode ? String(eventsNode.value || '').trim() : '';
      if (!eventsPath) { alert('请填写蜜罐事件 JSONL 文件路径，或点“示例数据”'); return; }
      payload.events_path = eventsPath;
      var refsPath = refsNode ? String(refsNode.value || '').trim() : '';
      if (refsPath) payload.refs_path = refsPath;
      var date = dateNode ? String(dateNode.value || '').trim() : '';
      if (date) payload.date = date;
    }
    setText('threat-out', demo ? '正在用合成示例数据演示同源聚类…' : '正在只读分析本地蜜罐事件…');
    try {
      var data = await apiPostJson('/api/threat/cluster', payload);
      var prefix = data && data.ok ? (data.demo ? '【示例数据】\n' : '') : '';
      setText('threat-out', prefix + ((data && data.report) || JSON.stringify(data, null, 2)));
    } catch (err) {
      setText('threat-out', '同源聚类失败：' + describeError(err));
    }
  }

  async function postureAudit(demo) {
    var payload = { demo: Boolean(demo) };
    if (!demo) {
      var sshd = String(($id('posture-sshd') || {}).value || '');
      var keys = String(($id('posture-keys') || {}).value || '');
      var listeners = String(($id('posture-listeners') || {}).value || '');
      if (!sshd.trim() && !keys.trim() && !listeners.trim()) {
        alert('请粘贴 sshd -T / authorized_keys / ss -lntp 文本，或点“示例数据”');
        return;
      }
      payload.sshd_text = sshd;
      payload.authorized_keys_text = keys;
      payload.listeners_text = listeners;
    }
    setText('posture-out', demo ? '正在用合成示例数据演示加固审计…' : '正在只读审计粘贴的文本…');
    try {
      var data = await apiPostJson('/api/posture/audit', payload);
      var prefix = data && data.ok ? (data.demo ? '【示例数据】\n' : '') : '';
      setText('posture-out', prefix + ((data && data.report) || JSON.stringify(data, null, 2)));
    } catch (err) {
      setText('posture-out', '加固审计失败：' + describeError(err));
    }
  }

  async function exportReport(kind) {
    var value = '';
    if (kind === 'daily') {
      var d = $id('report-date');
      value = d ? String(d.value || '') : '';
    } else {
      var m = $id('report-month');
      value = m ? String(m.value || '') : '';
    }
    if (!value) { alert(kind === 'daily' ? '请选择日期' : '请选择月份'); return; }
    setText('report-out', '生成中（' + (kind === 'daily' ? '日报' : '月报') + '），请稍候…');
    try {
      var response = await fetch('/api/report/pdf', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/pdf' },
        body: JSON.stringify({ kind: kind, value: value })
      });
      if (!response.ok) {
        var errText = await response.text();
        throw new Error('HTTP ' + response.status + ' ' + errText.slice(0, 500));
      }
      var blob = await response.blob();
      var a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = kind === 'daily'
        ? ('Aegis-攻击日报-' + value + '.pdf')
        : ('Aegis-攻击月报-' + value + '.pdf');
      document.body.appendChild(a);
      a.click();
      setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
      setText('report-out', '✓ 已导出：' + a.download);
    } catch (err) {
      setText('report-out', '导出失败：' + describeError(err));
    }
  }

  function wireEvents() {
    var bind = function (id, handler) {
      var node = $id(id);
      if (node) node.addEventListener('click', handler);
    };

    bind('btn-refresh', function () { refresh(); });
    bind('btn-proc-search', function () { loadProcs(); });
    bind('btn-proc-clear', function () {
      var input = $id('pq');
      if (input) input.value = '';
      loadProcs();
    });
    bind('btn-immune-add', function () { immune(false, false); });
    bind('btn-immune-preview', function () { immune(false, true); });
    bind('btn-immune-undo', function () { immune(true, false); });
    bind('btn-fim', function () { runAction('fim'); });
    bind('btn-deepclean', function () { runAction('deepclean_preview'); });
    bind('btn-report', function () { runAction('report'); });
    bind('btn-guerrilla-harass', function () { guerrilla('Harass'); });
    bind('btn-guerrilla-retreat', function () { guerrilla('Retreat'); });
    bind('btn-sysmon-once', function () { sysmonOnce(); });
    bind('btn-alerts-refresh', function () { loadAlerts(); });
    bind('btn-responses-refresh', function () { loadResponses(); });
    bind('btn-civ-refresh', function () { loadCiv(true); });
    bind('btn-civ-pacify', function () { pacifyCiv(); });
    bind('btn-ai-analyze', function () { aiAnalyze(); });
    bind('btn-ai-key', function () { saveAiKey(); });
    bind('btn-threat-cluster', function () { threatCluster(false); });
    bind('btn-threat-demo', function () { threatCluster(true); });
    bind('btn-posture-audit', function () { postureAudit(false); });
    bind('btn-posture-demo', function () { postureAudit(true); });
    bind('btn-av-kill', function () { avScan(true); });
    bind('btn-av-detect', function () { avScan(false); });
    bind('btn-report-daily', function () { exportReport('daily'); });
    bind('btn-report-monthly', function () { exportReport('monthly'); });
    bind('btn-log-read', function () { loadLog(); });
    var permSelect = $id('ai-permission');
    if (permSelect) permSelect.addEventListener('change', saveAiPermission);
    bind('btn-svc-retry', function () { retryService(); });
    bind('btn-svc-reload', function () { refresh(); loadProcs(); loadAlerts(); });

    var queryInput = $id('pq');
    if (queryInput) {
      queryInput.addEventListener('keydown', function (event) {
        if (event.key === 'Enter') loadProcs();
      });
    }
  }

  // ---------------- 深链接（保留原控制台 ?preview=进程名 能力） ----------------
  function deepLinkPreview() {
    var name = '';
    try {
      name = new URLSearchParams(location.search).get('preview') || '';
    } catch (err) {
      name = '';
    }
    if (!name) return;
    var input = $id('im-name');
    if (!input) return;
    input.value = name;
    setTimeout(function () { immune(false, true); }, 900);
  }

  // ---------------- 自检钩子（仅 --selftest / AEGIS_SELFTEST=1 时暴露） ----------------
  function exposeTestHooks() {
    window.__aegisTest = Object.freeze({
      renderAlerts: renderAlerts,
      renderStatus: renderStatus,
      applyServiceStatus: applyServiceStatus,
      refresh: refresh,
      apiLabel: apiLabel,
      getState: function () {
        return {
          serviceDown: state.serviceDown,
          service: state.service,
          lastStatus: state.lastStatus,
          opsFound: state.opsFound,
        };
      },
    });
  }

  // ---------------- 启动 ----------------
  async function boot() {
    wireEvents();
    try {
      var now = new Date();
      var dnode = $id('report-date');
      var mnode = $id('report-month');
      if (dnode && !dnode.value) dnode.value = now.getFullYear() + '-' + String(now.getMonth() + 1).padStart(2, '0') + '-' + String(now.getDate()).padStart(2, '0');
      if (mnode && !mnode.value) mnode.value = now.getFullYear() + '-' + String(now.getMonth() + 1).padStart(2, '0');
    } catch (err) { /* 日期控件不可用时由用户手填 */ }
    state.booted = true;

    var info = null;
    try {
      if (window.aegis) info = await window.aegis.appInfo();
    } catch (err) {
      info = null;
    }
    if (info) {
      setText('foot-version', 'v' + asText(info.appVersion));
      if (info.selftest) exposeTestHooks();
    }

    if (!window.aegis) {
      applyServiceStatus({
        ok: false,
        reachable: false,
        versionOk: false,
        consoleUrl: '-',
        httpStatus: 0,
        serverHeader: '',
        expectedApi: null,
        checkedAt: '',
        error: {
          code: 'E_NO_BRIDGE',
          message: '未检测到 Electron 预加载桥，页面不在桌面壳中运行。',
          hint: '请在本目录执行 `npm start`，不要用浏览器直接打开 index.html。',
        },
      });
      return;
    }

    try {
      var status = await window.aegis.checkService();
      applyServiceStatus(status);
    } catch (err) {
      applyServiceStatus(null);
      setText('svc-message', '服务检测失败：' + describeError(err));
    }
    window.aegis.onServiceStatus(applyServiceStatus);

    refresh();
    loadProcs();
    loadResponses();
    setInterval(quick, 3000);
    setInterval(loadResponses, 5000);
    setInterval(refresh, 15000);
    setTimeout(function () { loadCiv(false); }, 2500);
    setTimeout(function () { loadAiPermission(); }, 800);
    deepLinkPreview();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot);
  } else {
    boot();
  }
})();
