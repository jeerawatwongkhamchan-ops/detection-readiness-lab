'use strict';
const data = JSON.parse(document.getElementById('inventory-data').textContent);
const byId = id => document.getElementById(id);
const show = value => typeof value === 'string' ? value : JSON.stringify(value);
const searchable = data.events.map(event => JSON.stringify(event).toLowerCase());
const stateNames = { covered: 'Applicable rule exists', no_applicable_rule: 'No applicable rule', source_unknown: 'Source unresolved' };
let page = 0;
const node = (tag, text, className) => {
  const element = document.createElement(tag);
  if (text !== undefined) element.textContent = text;
  if (className) element.className = className;
  return element;
};
data.inventory.forEach((family, index) => {
  const option = node('option', `${show(family.provider)} / Event ${family.event_type_label} (${family.count})`);
  option.value = String(index);
  byId('log-type').append(option);
});
function evidence(record, details) {
  const box = node('div', undefined, 'detail-content');
  box.append(node('p', `Original source line ${record.source_line}. No rule match is a proof of maliciousness or safety.`));
  for (const id of record.candidate_rule_ids) {
    const rule = data.rules.find(item => item.id === id);
    if (rule && rule.href) {
      const link = node('a', `Rule evidence: ${rule.title}`);
      link.href = rule.href;
      box.append(link);
    }
  }
  box.append(node('h3', 'Original JSONL line'), node('pre', record.raw_line));
  box.append(node('h3', 'Parsed original evidence'), node('pre', JSON.stringify(record.raw_event, null, 2)));
  details.append(box);
}
function eventRows(record) {
  const group = node('tbody', undefined, 'event-group');
  const row = node('tr', undefined, 'event-summary');
  const values = [record.event_id, `${show(record.provider)} / Event ${record.event_type_label}`,
    stateNames[record.coverage_status], String(record.candidate_rule_ids.length), String(record.matched_rule_ids.length)];
  ['Event', 'Log type', 'Coverage', 'Rules routed', 'Matches'].forEach((label, index) => {
    const cell = node(index === 0 ? 'th' : 'td', values[index]);
    if (index === 0) cell.scope = 'row';
    cell.dataset.label = label;
    row.append(cell);
  });
  const detailRow = node('tr', undefined, 'event-detail');
  const cell = node('td');
  cell.colSpan = 5;
  const details = node('details');
  details.append(node('summary', `Inspect evidence for ${record.event_id}`));
  details.addEventListener('toggle', () => {
    if (details.open && details.children.length === 1) evidence(record, details);
  });
  cell.append(details); detailRow.append(cell); group.append(row, detailRow);
  return group;
}
function render() {
  const query = byId('search').value.toLowerCase().trim();
  const status = byId('coverage').value;
  const type = byId('log-type').value;
  const filtered = data.events.filter((record, index) => {
    const statusMatches = status === 'all' || (status === 'matched' ? record.matched_rule_ids.length > 0
      : status === 'incomplete' ? record.incomplete_rule_ids.length > 0 : record.coverage_status === status);
    return statusMatches && (type === 'all' || record.family_id === data.inventory[Number(type)].family_id)
      && (!query || searchable[index].includes(query));
  });
  const size = Number(byId('page-size').value);
  const pages = Math.max(1, Math.ceil(filtered.length / size));
  page = Math.min(page, pages - 1);
  const table = byId('inventory-events');
  while (table.tBodies.length) table.tBodies[0].remove();
  const fragment = document.createDocumentFragment();
  filtered.slice(page * size, (page + 1) * size).forEach(record => fragment.append(eventRows(record)));
  table.append(fragment);
  byId('visible-count').textContent = filtered.length ? `Showing ${page * size + 1}–${Math.min((page + 1) * size, filtered.length)} of ${filtered.length} filtered events · ${data.events.length} total`
    : `Showing 0 of ${data.events.length} events`;
  byId('page-number').textContent = `Page ${page + 1} of ${pages}`;
  byId('previous').disabled = page === 0;
  byId('next').disabled = page + 1 === pages;
  byId('no-results').hidden = filtered.length > 0;
}
for (const id of ['search', 'coverage', 'log-type', 'page-size']) {
  byId(id).addEventListener(id === 'search' ? 'input' : 'change', () => { page = 0; render(); });
}
byId('previous').addEventListener('click', () => { page -= 1; render(); });
byId('next').addEventListener('click', () => { page += 1; render(); });
byId('reset').addEventListener('click', () => {
  byId('search').value = ''; byId('coverage').value = 'all'; byId('log-type').value = 'all'; page = 0; render();
});
render();
