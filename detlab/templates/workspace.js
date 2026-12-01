'use strict';

const $ = id => document.getElementById(id);
const token = document.querySelector('meta[name="detlab-token"]').content;
const selected = new Set(['powershell_encoded_v2', 'lsass_access']);
let config, logFile, labelFile, current, page = 0, busy = false;
let resultsByEvent = new Map();
const pageSize = 25;

function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function showError(message) {
  $('error-message').textContent = message;
  $('error').hidden = false;
  $('error').focus();
}

function setBusy(value) {
  busy = value;
  for (const control of document.querySelectorAll('#upload-form input, #upload-form select, #upload-form button, #demo')) {
    control.disabled = value;
  }
  $('upload-form').setAttribute('aria-busy', String(value));
  $('run').disabled = value || !logFile || !selected.size;
  $('run').textContent = value ? 'กำลังประเมิน…' : 'ประเมิน Log';
}

function renderRules() {
  const search = $('rule-search').value.trim().toLowerCase();
  const nodes = [];
  const ordered = [...config.rules].sort((a, b) => Number(selected.has(b.key)) - Number(selected.has(a.key)));
  for (const rule of ordered) {
    if (search && !`${rule.title} ${rule.event_id}`.toLowerCase().includes(search)) continue;
    const label = element('label', undefined, 'rule-option');
    const input = document.createElement('input');
    input.type = 'checkbox';
    input.checked = selected.has(rule.key);
    input.disabled = busy;
    input.addEventListener('change', () => {
      if (input.checked) selected.add(rule.key); else selected.delete(rule.key);
      updateSelection();
    });
    const text = element('span', rule.title);
    text.append(element('small', `Event ID ${rule.event_id}`));
    label.append(input, text);
    nodes.push(label);
  }
  if (!nodes.length) nodes.push(element('p', 'ไม่พบกฎตามคำค้นหานี้', 'muted'));
  $('rule-list').replaceChildren(...nodes);
  updateSelection();
}

function updateSelection() {
  $('selected-count').textContent = `${selected.size} / ${config.rules.length} กฎ`;
  $('run').disabled = busy || !logFile || !selected.size;
}

function chooseFile(file) {
  if (!file || busy) return;
  const suffix = file.name.split('.').pop().toLowerCase();
  if (!['jsonl', 'evtx'].includes(suffix)) {
    showError('เลือกไฟล์ .jsonl หรือ .evtx แล้วลองอีกครั้ง');
    return;
  }
  const limit = suffix === 'evtx' ? 64 : 10;
  if (file.size > limit * 1024 * 1024) {
    showError(`ไฟล์ ${suffix.toUpperCase()} ใหญ่เกิน ${limit} MiB กรุณา export ช่วงเวลาที่สั้นลง`);
    return;
  }
  if (suffix === 'evtx' && !config.evtx_supported) {
    showError('การอ่าน EVTX ต้องเปิด workspace บน Windows หรือแปลงเป็น JSONL บน Windows ก่อน');
    return;
  }
  logFile = file;
  $('error').hidden = true;
  $('file-name').textContent = file.name;
  $('file-meta').textContent = `${(file.size / 1024).toLocaleString('th-TH', {maximumFractionDigits: 1})} KiB · พร้อมประเมิน`;
  $('file-kind').textContent = suffix.toUpperCase();
  $('drop-zone').classList.add('has-file');
  $('evtx-options').hidden = suffix !== 'evtx';
  updateSelection();
  if (suffix === 'jsonl') evaluate(false);
  else $('status').textContent = 'เลือก Event ID 1 หรือ 10 แล้วกดประเมิน Log';
}

function encodeFile(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result.split(',')[1]);
    reader.onerror = () => reject(new Error('อ่านไฟล์ไม่สำเร็จ กรุณาเลือกไฟล์อีกครั้ง'));
    reader.readAsDataURL(file);
  });
}

async function evaluate(demo) {
  if (busy) return;
  if (!demo && (!logFile || !selected.size)) {
    showError('เลือกไฟล์ log และอย่างน้อยหนึ่งกฎก่อนประเมิน');
    return;
  }
  $('error').hidden = true;
  setBusy(true);
  $('status').textContent = 'กำลังอ่านไฟล์และตรวจเงื่อนไขกฎ โปรดรอสักครู่…';
  try {
    let payload = {};
    if (!demo) {
      if (labelFile && labelFile.size > 10 * 1024 * 1024) throw new Error('Labels ต้องมีขนาดไม่เกิน 10 MiB');
      payload = {rules: [...selected], format: logFile.name.split('.').pop().toLowerCase(),
        data: await encodeFile(logFile), labels: labelFile ? await labelFile.text() : '',
        event_id: Number($('event-id').value)};
    }
    const response = await fetch(demo ? '/api/demo' : '/api/evaluate', {
      method: 'POST', headers: {'Content-Type': 'application/json', 'X-Detlab-Token': token},
      body: JSON.stringify(payload),
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || 'ประเมินไม่สำเร็จ กรุณาลองอีกครั้ง');
    current = result;
    page = 0;
    $('event-search').value = '';
    $('outcome').value = 'all';
    $('result-source').textContent = demo ? 'ข้อมูลตัวอย่างจำลอง · 16 เหตุการณ์ · PowerShell + LSASS · มี labels' : logFile.name;
    renderResult();
    $('status').textContent = `ประเมินเสร็จแล้ว · ${result.report.summary.total.toLocaleString()} เหตุการณ์`;
    if (demo) {
      selected.clear();
      selected.add('powershell_encoded_v2');
      selected.add('lsass_access');
      renderRules();
    }
  } catch (error) {
    showError(error.message || 'เชื่อมต่อ workspace ไม่สำเร็จ ตรวจว่าโปรแกรมยังเปิดอยู่');
    $('status').textContent = 'ลองเลือกไฟล์หรือแก้ข้อมูลตามข้อความด้านบน แล้วประเมินอีกครั้ง';
  } finally {
    setBusy(false);
  }
}

function renderResult() {
  const {report, downloads, import_summary: imported} = current;
  resultsByEvent = new Map(report.events.map(event => [event.event_id, []]));
  for (const entry of report.rules) {
    for (const result of entry.report.events) {
      resultsByEvent.get(result.event_id).push({rule: entry.report.rule.title, result});
    }
  }
  const summary = report.summary;
  $('empty-state').hidden = true;
  $('result-content').hidden = false;
  $('exports').hidden = false;
  $('html-report').href = downloads.html;
  $('json-report').href = downloads.json;
  for (const [id, key] of [['total', 'total'], ['evaluated', 'evaluated_events'], ['matched', 'matched_events'], ['incomplete', 'incomplete_events']]) {
    $(id).textContent = summary[key].toLocaleString();
  }
  $('coverage-note').textContent = `${summary.covered} เหตุการณ์มีกฎรองรับ · ${summary.no_applicable_rule} ไม่มีกฎรองรับ · ${summary.source_unknown} ยังระบุแหล่ง log ไม่ได้ · ${summary.rules} กฎที่ใช้ตรวจ (หนึ่งเหตุการณ์อาจประเมินได้บางกฎและขาดข้อมูลในอีกกฎ)`;
  $('import-note').hidden = !imported;
  if (imported) {
    $('import-note').textContent = `EVTX สแกน ${imported.scanned} · นำเข้า ${imported.imported} · ข้าม ${imported.skipped} · field ขาด/ว่าง ${JSON.stringify(imported.missing_fields)} · SHA256 ${imported.source_sha256}`;
  }
  const rows = [];
  for (const entry of report.rules) {
    const child = entry.report, row = element('tr');
    row.append(element('td', child.rule.title));
    for (const count of [child.summary.counts.evaluated, child.summary.counts.matched]) row.append(element('td', count));
    for (const name of ['TP', 'TN', 'FP', 'FN']) {
      row.append(element('td', child.summary.counts.scored ? child.summary.confusion_matrix[name] : '—'));
    }
    const cell = element('td'), link = element('a', 'เปิดรายกฎ');
    link.href = entry.report_href;
    link.target = '_blank'; link.rel = 'noopener';
    cell.append(link); row.append(cell); rows.push(row);
  }
  $('rule-results-body').replaceChildren(...rows);
  renderEvents();
}

function eventResults(event) {
  return resultsByEvent.get(event.event_id) || [];
}

function eventOutcome(event) {
  if (event.matched_rule_ids.length) return ['MATCH', ''];
  if (event.incomplete_rule_ids.length) return ['UNKNOWN', 'unknown'];
  if (event.coverage_status === 'source_unknown') return ['UNKNOWN SOURCE', 'unknown'];
  if (event.coverage_status === 'no_applicable_rule') return ['NO RULE', 'quiet'];
  return ['NO MATCH', 'quiet'];
}

function eventDetail(event, cell) {
  for (const {rule, result} of eventResults(event)) {
    cell.append(element('h3', `${rule} · ${result.classification || result.status}`));
    for (const check of [...result.source_checks, ...result.checks]) {
      const state = check.result === null ? 'UNKNOWN' : check.result ? 'TRUE' : 'FALSE';
      const line = element('div', undefined, `predicate ${check.result === null ? 'unknown' : check.result ? 'good' : ''}`);
      line.append(element('strong', state), element('span', `${check.field} ${check.operator || ''} ${JSON.stringify(check.expected ?? check.value ?? '')}`));
      line.append(element('p', `หลักฐาน ${JSON.stringify(check.actual)}${check.reason ? ' · ' + check.reason : ''}`));
      cell.append(line);
    }
    cell.append(element('p', result.reason || ''));
    if (result.label) cell.append(element('p', `Ground truth · ${result.label.rationale}`));
  }
  if (!eventResults(event).length) cell.append(element('p', 'ยังไม่มีกฎที่เลือกซึ่งรองรับเหตุการณ์นี้ ตรวจ provider และ Event ID หรือเลือกกฎเพิ่ม'));
  cell.append(element('h3', `ข้อมูลต้นฉบับ · บรรทัด ${event.source_line}`), element('pre', JSON.stringify(event.raw_event, null, 2)));
}

function renderEvents() {
  if (!current) return;
  const query = $('event-search').value.trim().toLowerCase(), filter = $('outcome').value;
  const filtered = current.report.events.filter(event => {
    if (query && !JSON.stringify(event.raw_event).toLowerCase().includes(query)) return false;
    if (filter === 'all') return true;
    if (filter === 'matched') return event.matched_rule_ids.length > 0;
    if (filter === 'incomplete') return event.incomplete_rule_ids.length > 0 || event.coverage_status === 'source_unknown';
    if (filter === 'unsupported') return event.coverage_status === 'no_applicable_rule';
    if (filter === 'no_match') return eventOutcome(event)[0] === 'NO MATCH';
    return eventResults(event).some(({result}) => result.classification === filter);
  });
  page = Math.min(page, Math.max(0, Math.ceil(filtered.length / pageSize) - 1));
  const nodes = [];
  for (const [index, event] of filtered.slice(page * pageSize, (page + 1) * pageSize).entries()) {
    const row = element('tr'), identity = element('td');
    identity.append(element('span', event.event_id, 'event-key'), element('span', `Event ID ${event.event_type_label} · บรรทัด ${event.source_line}`, 'event-subline'));
    const evidence = element('td'), raw = event.raw_event;
    evidence.append(element('span', raw.Image || raw.SourceImage || raw.ProcessName || raw.TargetImage || event.provider || '—', 'process'));
    evidence.append(element('span', raw.CommandLine || raw.TargetImage || raw.TargetObject || raw.QueryName || '', 'event-subline'));
    const outcome = element('td'), [name, style] = eventOutcome(event);
    outcome.append(element('span', name, `pill ${style}`));
    const labels = [...new Set(eventResults(event).map(({result}) => result.classification).filter(Boolean))];
    if (labels.length) outcome.append(element('span', labels.join(' / '), 'event-subline'));
    const action = element('td'), button = element('button', 'ดูหลักฐาน', 'detail-button');
    button.type = 'button'; button.setAttribute('aria-expanded', 'false');
    const detail = element('tr'), detailCell = element('td', undefined, 'evidence-detail');
    detail.id = `detail-${index}`; detail.hidden = true; detailCell.colSpan = 4; detail.append(detailCell);
    button.setAttribute('aria-controls', detail.id);
    button.addEventListener('click', () => {
      detail.hidden = !detail.hidden;
      button.setAttribute('aria-expanded', String(!detail.hidden));
      if (!detail.hidden && !detailCell.childNodes.length) eventDetail(event, detailCell);
    });
    action.append(button); row.append(identity, evidence, outcome, action); nodes.push(row, detail);
  }
  $('event-body').replaceChildren(...nodes);
  $('no-events').hidden = filtered.length !== 0;
  $('visible-count').textContent = filtered.length ? `${page * pageSize + 1}–${Math.min((page + 1) * pageSize, filtered.length)} จาก ${filtered.length} เหตุการณ์` : '0 เหตุการณ์';
  $('previous').disabled = page === 0;
  $('next').disabled = (page + 1) * pageSize >= filtered.length;
}

async function initialize() {
  try {
    const response = await fetch('/api/config');
    if (!response.ok) throw new Error('โหลดรายการกฎไม่สำเร็จ กรุณาเปิด workspace ใหม่');
    config = await response.json();
    renderRules();
    $('log-file').addEventListener('change', event => chooseFile(event.target.files[0]));
    for (const name of ['dragenter', 'dragover']) $('drop-zone').addEventListener(name, event => {
      event.preventDefault(); $('drop-zone').classList.add('dragging');
    });
    for (const name of ['dragleave', 'drop']) $('drop-zone').addEventListener(name, event => {
      event.preventDefault(); $('drop-zone').classList.remove('dragging');
    });
    $('drop-zone').addEventListener('drop', event => {
      if (event.dataTransfer.files.length !== 1) showError('เลือก log ครั้งละหนึ่งไฟล์');
      else chooseFile(event.dataTransfer.files[0]);
    });
    $('labels-file').addEventListener('change', event => {
      labelFile = event.target.files[0];
      $('labels-name').textContent = labelFile ? `${labelFile.name} · กดประเมิน Log เพื่อใช้ labels` : 'ยังไม่ได้เลือก labels';
    });
    $('clear-labels').addEventListener('click', () => {
      labelFile = undefined; $('labels-file').value = ''; $('labels-name').textContent = 'ยังไม่ได้เลือก labels';
    });
    $('upload-form').addEventListener('submit', event => { event.preventDefault(); evaluate(false); });
    $('demo').addEventListener('click', () => evaluate(true));
    $('rule-search').addEventListener('input', renderRules);
    for (const [id, keys] of [['core-rules', ['powershell_encoded_v2', 'lsass_access']], ['all-rules', config.rules.map(rule => rule.key)], ['no-rules', []]]) {
      $(id).addEventListener('click', () => { selected.clear(); keys.forEach(key => selected.add(key)); renderRules(); });
    }
  for (const id of ['event-search', 'outcome']) $(id).addEventListener('input', () => { page = 0; renderEvents(); });
    $('previous').addEventListener('click', () => { page--; renderEvents(); });
    $('next').addEventListener('click', () => { page++; renderEvents(); });
  } catch (error) {
    showError(error.message);
  }
}
initialize();
