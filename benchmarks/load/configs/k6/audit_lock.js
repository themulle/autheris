import http from 'k6/http';
import exec from 'k6/execution';
import { sleep } from 'k6';
import { Counter, Trend } from 'k6/metrics';

// Audit-chain lock load: every iteration submits one async job (ASYNC_JOB_SUBMITTED, ALLOW), polls its status and
// downloads the result (ASYNC_JOB_DOWNLOADED, ALLOW). Job state is per replica, so an iteration talks to one replica
// only; iterations are spread round-robin over TARGETS (no load balancer).
//
// Environment:
//   TARGETS           comma-separated base URLs, one per replica
//   RATE_PER_REPLICA  iterations per second per replica (total = replicas x rate)
//   WARMUP            warm-up seconds (not measured)
//   DURATION          measurement seconds
//   OUT_DIR           directory for k6-summary.json
const TARGETS = (__ENV.TARGETS || 'http://127.0.0.1:5100').split(',').map((t) => t.trim()).filter((t) => t.length > 0);
const RATE_PER_REPLICA = parseInt(__ENV.RATE_PER_REPLICA || '20', 10);
const WARMUP = parseInt(__ENV.WARMUP || '60', 10);
const DURATION = parseInt(__ENV.DURATION || '300', 10);
const OUT_DIR = __ENV.OUT_DIR || '.';
const TOTAL_RATE = TARGETS.length * RATE_PER_REPLICA;

const submitOk = new Counter('submit_ok');
const downloadOk = new Counter('download_ok');
const statusReads = new Counter('status_reads');
const errors = new Counter('errors');
const requests = new Counter('requests');
const iterationMs = new Trend('iteration_ms', true);
const submitMs = new Trend('submit_ms', true);
const downloadMs = new Trend('download_ms', true);
const statusMs = new Trend('status_ms', true);
const requestMs = new Trend('request_ms', true);

const HEADERS = {
  'Content-Type': 'application/json',
  'X-Test-User-Sid': 'S-1-5-21-9999',
  'X-Test-Tier': 'Internal',
};
const SUBMIT_BODY = JSON.stringify({ query: 'SELECT 1', format: 'json' });

function scenarioFor(startTime, duration) {
  return {
    executor: 'constant-arrival-rate',
    rate: TOTAL_RATE,
    timeUnit: '1s',
    duration: `${duration}s`,
    startTime: `${startTime}s`,
    preAllocatedVUs: Math.max(20, TOTAL_RATE * 2),
    maxVUs: Math.max(100, TOTAL_RATE * 10),
  };
}

const scenarios = {
  measure: Object.assign(scenarioFor(WARMUP, DURATION), { exec: 'run' }),
};
if (WARMUP > 0) {
  scenarios.warmup = Object.assign(scenarioFor(0, WARMUP), { exec: 'run' });
}

export const options = {
  scenarios,
  // Thresholds on the measure submetrics make them appear in the end-of-test data.
  thresholds: {
    'submit_ok{scenario:measure}': ['count>=0'],
    'download_ok{scenario:measure}': ['count>=0'],
    'request_ms{scenario:measure}': ['p(50)>=0', 'p(99)>=0'],
    'dropped_iterations{scenario:measure}': ['count>=0'],
  },
  summaryTrendStats: ['p(50)', 'p(99)', 'count'],
};

export function setup() {
  // The orchestrator reads this marker to place the measurement window.
  console.log(`AUDIT_LOCK_T0 ${Date.now()}`);
}

function timed(trend, fn) {
  const res = fn();
  trend.add(res.timings.duration);
  requestMs.add(res.timings.duration);
  requests.add(1);
  return res;
}

export function run() {
  const base = TARGETS[exec.scenario.iterationInTest % TARGETS.length];
  const started = Date.now();

  const submit = timed(submitMs, () => http.post(`${base}/api/v1/jobs/query`, SUBMIT_BODY, { headers: HEADERS }));
  if (submit.status !== 202) {
    errors.add(1);
    return;
  }
  submitOk.add(1);

  let jobId = null;
  try {
    jobId = submit.json('jobId');
  } catch (e) {
    jobId = null;
  }
  if (!jobId) {
    errors.add(1);
    return;
  }

  let completed = false;
  for (let i = 0; i < 150; i++) {
    const status = timed(statusMs, () => http.get(`${base}/api/v1/jobs/${jobId}/status`, { headers: HEADERS }));
    statusReads.add(1);
    if (status.status !== 200) {
      errors.add(1);
      return;
    }
    const state = status.json('state');
    if (state === 'Completed' || state === 2) {
      completed = true;
      break;
    }
    if (state === 'Failed' || state === 3) {
      errors.add(1);
      return;
    }
    sleep(0.2);
  }
  if (!completed) {
    errors.add(1);
    return;
  }

  const download = timed(downloadMs, () => http.get(`${base}/api/v1/jobs/${jobId}/result`, { headers: HEADERS }));
  if (download.status !== 200) {
    errors.add(1);
    return;
  }
  downloadOk.add(1);
  iterationMs.add(Date.now() - started);
}

function metricValue(data, name, field) {
  const m = data.metrics[name];
  return m && m.values && typeof m.values[field] === 'number' ? m.values[field] : 0;
}

export function handleSummary(data) {
  // Explicit field list: nothing else from the run data (headers, URLs, bodies) reaches the file.
  const summary = {
    submitOk: metricValue(data, 'submit_ok', 'count'),
    downloadOk: metricValue(data, 'download_ok', 'count'),
    statusReads: metricValue(data, 'status_reads', 'count'),
    errors: metricValue(data, 'errors', 'count'),
    requests: metricValue(data, 'requests', 'count'),
    submitOkMeasure: metricValue(data, 'submit_ok{scenario:measure}', 'count'),
    downloadOkMeasure: metricValue(data, 'download_ok{scenario:measure}', 'count'),
    droppedIterations: metricValue(data, 'dropped_iterations', 'count'),
    requestP50Ms: metricValue(data, 'request_ms{scenario:measure}', 'p(50)'),
    requestP99Ms: metricValue(data, 'request_ms{scenario:measure}', 'p(99)'),
  };
  return { [`${OUT_DIR}/k6-summary.json`]: JSON.stringify(summary) };
}
