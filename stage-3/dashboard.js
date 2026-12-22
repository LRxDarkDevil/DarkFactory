'use strict';

const testId = (id) => document.querySelector('[data-testid="' + id + '"]');
const element = (id) => document.getElementById(id);
const form = element('access-form');
const input = testId('dashboard-token');
const open = testId('dashboard-open');
const refresh = testId('dashboard-refresh');
const filter = testId('exposures-ecosystem');
const tokenError = testId('dashboard-error');
const requestError = element('request-error');
const fleet = element('fleet');
const waiting = element('waiting');
const announcements = element('updates');

const metrics = {
  day: 'summary-day',
  open_exposures: 'summary-open-exposures',
  overdue: 'summary-overdue',
  exploited_open: 'summary-exploited-open',
  risk: 'summary-risk',
};

let operationsToken = '';
let activeRequest;

function readJson(response) {
  return response.text().then((text) => JSON.parse(text, (key, value, context) => {
    if ((Object.hasOwn(metrics, key) || key === 'fix_by') && typeof value === 'number') {
      return context?.source ?? value.toLocaleString('en-US', { useGrouping: false });
    }
    return value;
  }));
}

function cell(label, value, id) {
  const td = document.createElement('td');
  td.dataset.label = label;
  if (id) td.dataset.testid = id;
  td.textContent = value;
  return td;
}

function exposureRow(exposure) {
  const id = 'exposure-' + exposure.deployment_id + '/' + exposure.advisory_id;
  const tr = document.createElement('tr');
  tr.dataset.testid = id;
  const state = exposure.exploited ? 'exploited' : exposure.overdue ? 'overdue' : 'open';
  const stateCell = cell('State', '', id + '-state');
  const badge = document.createElement('span');
  badge.className = 'state ' + state;
  badge.textContent = state;
  stateCell.append(badge);
  tr.append(
    cell('Deployment', exposure.deployment_id),
    cell('Advisory', exposure.advisory_id),
    cell('Package', exposure.ecosystem + ' ' + exposure.package, id + '-package'),
    cell('Version', exposure.version, id + '-version'),
    cell('Fix by day', exposure.fix_by, id + '-due'),
    stateCell,
  );
  return tr;
}

function render(summary, page, ecosystem) {
  for (const [key, id] of Object.entries(metrics)) testId(id).textContent = summary[key];
  testId('exposures').replaceChildren(...page.exposures.map(exposureRow));

  const count = page.exposures.length;
  element('row-count').textContent = count === 0 ? '' : page.has_more
    ? 'Showing the first ' + count + ' exposures'
    : count + (count === 1 ? ' exposure' : ' exposures');
  element('table').hidden = count === 0;
  element('empty').hidden = count !== 0;
  element('empty-title').textContent = ecosystem ? 'No ' + ecosystem + ' exposures' : 'No open exposures';
  element('empty-description').textContent = ecosystem
    ? 'Choose another ecosystem to view its open exposures.'
    : 'There are no advisories affecting the fleet.';
}

function showTokenError() {
  operationsToken = '';
  tokenError.textContent = 'This token cannot open the fleet. Enter a valid operations token.';
  tokenError.hidden = false;
  input.setAttribute('aria-invalid', 'true');
  input.setAttribute('aria-describedby', 'dashboard-error');
  announcements.textContent = '';
  fleet.hidden = true;
  waiting.hidden = true;
  input.focus();
}

async function readFleet(token) {
  activeRequest?.abort();
  const request = new AbortController();
  activeRequest = request;
  const ecosystem = filter.value;
  const params = new URLSearchParams({ limit: '50' });
  if (ecosystem) params.set('ecosystem', ecosystem);

  tokenError.hidden = true;
  requestError.hidden = true;
  input.removeAttribute('aria-invalid');
  input.removeAttribute('aria-describedby');
  announcements.textContent = 'Loading fleet data.';
  if (fleet.hidden) {
    waiting.hidden = false;
    waiting.dataset.state = 'loading';
    element('waiting-title').textContent = 'Loading fleet data';
    element('waiting-description').textContent = 'Reading the overview and open advisories.';
  }
  fleet.setAttribute('aria-busy', 'true');
  refresh.disabled = true;
  open.textContent = 'Opening…';

  try {
    if (!token) {
      showTokenError();
      return;
    }
    let headers;
    try {
      headers = new Headers({ Authorization: 'Bearer ' + token });
    } catch (error) {
      if (!(error instanceof TypeError)) throw error;
      showTokenError();
      return;
    }
    const options = { headers, signal: request.signal, cache: 'no-store' };
    const responses = await Promise.all([
      fetch('/summary', options),
      fetch('/exposures?' + params.toString(), options),
    ]);
    if (request !== activeRequest) return;
    if (responses.some((response) => response.status === 401 || response.status === 403)) {
      showTokenError();
      return;
    }
    if (responses.some((response) => !response.ok)) throw new Error('Fleet request failed');
    const [summary, page] = await Promise.all(responses.map(readJson));
    if (request !== activeRequest) return;
    operationsToken = token;
    render(summary, page, ecosystem);
    waiting.hidden = true;
    fleet.hidden = false;
    announcements.textContent = 'Fleet loaded. ' + (element('row-count').textContent || 'No exposures.');
  } catch (error) {
    if (request !== activeRequest || error.name === 'AbortError') return;
    fleet.hidden = true;
    waiting.hidden = true;
    requestError.textContent = 'Could not load the fleet. Check the connection and try again.';
    requestError.hidden = false;
  } finally {
    if (request === activeRequest) {
      open.textContent = 'Open fleet';
      refresh.disabled = !operationsToken;
      fleet.setAttribute('aria-busy', 'false');
    }
  }
}

form.addEventListener('submit', (event) => {
  event.preventDefault();
  readFleet(input.value);
});
refresh.addEventListener('click', () => {
  if (operationsToken) readFleet(operationsToken);
});
filter.addEventListener('change', () => {
  if (operationsToken) readFleet(operationsToken);
});
