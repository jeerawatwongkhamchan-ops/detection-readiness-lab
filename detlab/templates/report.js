'use strict';
const groups = Array.from(document.querySelectorAll('.event-group'));
const search = document.getElementById('search');
const outcome = document.getElementById('outcome');
const count = document.getElementById('visible-count');
const empty = document.getElementById('no-results');
const expand = document.getElementById('expand-all');
const textIndex = new Map(groups.map(group => [group, group.textContent.toLowerCase()]));

function applyFilters() {
  const query = search.value.trim().toLowerCase();
  const selected = outcome.value;
  let visible = 0;
  for (const group of groups) {
    let matches = selected === 'all' || group.dataset.classification === selected || group.dataset.status === selected;
    if (selected === 'unlabeled') matches = group.dataset.labeled === 'false';
    if (selected === 'matched') matches = group.dataset.matched === 'true';
    if (selected === 'not_matched') matches = group.dataset.matched === 'false';
    group.hidden = !(matches && textIndex.get(group).includes(query));
    if (!group.hidden) visible += 1;
  }
  count.textContent = `Showing ${visible} of ${groups.length} events`;
  empty.hidden = visible !== 0;
  if (groups.length === 0) empty.textContent = 'No events in the supplied input. Metrics are N/A until scorable data is available.';
  expand.disabled = visible === 0;
  expand.textContent = 'Expand visible evidence';
}

search.addEventListener('input', applyFilters);
outcome.addEventListener('change', applyFilters);
document.getElementById('reset').addEventListener('click', () => {
  search.value = '';
  outcome.value = 'all';
  applyFilters();
});
for (const button of document.querySelectorAll('[data-outcome]')) {
  button.addEventListener('click', () => {
    search.value = '';
    outcome.value = button.dataset.outcome;
    applyFilters();
    outcome.focus({ preventScroll: true });
    document.getElementById('evidence').scrollIntoView({ behavior: 'auto' });
  });
}
expand.addEventListener('click', () => {
  const visible = groups.filter(group => !group.hidden).map(group => group.querySelector('details'));
  const shouldOpen = visible.some(details => !details.open);
  for (const details of visible) details.open = shouldOpen;
  expand.textContent = shouldOpen ? 'Collapse visible evidence' : 'Expand visible evidence';
});
applyFilters();
