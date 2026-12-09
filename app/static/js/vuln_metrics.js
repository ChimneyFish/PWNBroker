// Remediation metrics page (templates/vulns/metrics.html), spec 06.
// Reads the trend JSON the server embeds in #metrics-trend-data (|tojson) and
// draws three Chart.js charts. Styling follows dashboard/index.html.
(function () {
  const holder = document.getElementById('metrics-trend-data');
  if (!holder || typeof Chart === 'undefined') return;
  let payload;
  try { payload = JSON.parse(holder.textContent); } catch (e) { return; }
  const trend = payload.trend || {};
  const sevFilter = payload.severity || null;

  const SEVS = ['critical', 'high', 'medium', 'low', 'info'];
  const COLORS = {
    critical: '#dc2626', high: '#ea580c', medium: '#d97706', low: '#2563eb', info: '#475569',
  };
  const GRID = 'rgba(11,42,79,0.08)';
  const TICK = { color: '#5b7088', font: { size: 10 } };
  const LEGEND = { position: 'bottom', labels: { color: '#5b7088', padding: 14, font: { size: 11 }, boxWidth: 12 } };
  const title = s => s.charAt(0).toUpperCase() + s.slice(1);
  const hexA = (hex, a) => {
    const n = parseInt(hex.slice(1), 16);
    return `rgba(${(n >> 16) & 255},${(n >> 8) & 255},${n & 255},${a})`;
  };

  // Open backlog by severity, stacked areas.
  const backlogEl = document.getElementById('chart-backlog');
  if (backlogEl && Array.isArray(trend.labels) && trend.labels.length) {
    const bySev = trend.open_by_sev || {};
    const sevs = SEVS.filter(s => Array.isArray(bySev[s]) && (!sevFilter || s === sevFilter));
    new Chart(backlogEl, {
      type: 'line',
      data: {
        labels: trend.labels,
        datasets: sevs.map(s => ({
          label: title(s),
          data: bySev[s],
          borderColor: COLORS[s],
          backgroundColor: hexA(COLORS[s], 0.18),
          borderWidth: 1.5, tension: 0.3, fill: true,
          pointRadius: 0, pointHoverRadius: 4,
        })),
      },
      options: {
        responsive: true, maintainAspectRatio: false,
        interaction: { mode: 'index', intersect: false },
        plugins: { legend: LEGEND },
        scales: {
          x: { grid: { color: GRID }, ticks: { ...TICK, maxTicksLimit: 8 } },
          y: { stacked: true, beginAtZero: true, grid: { color: GRID }, ticks: { ...TICK, precision: 0 } },
        },
      },
    });
  }

  // Overdue open tickets.
  const overdueEl = document.getElementById('chart-overdue');
  if (overdueEl && Array.isArray(trend.labels) && trend.labels.length) {
    new Chart(overdueEl, {
      type: 'line',
      data: {
        labels: trend.labels,
        datasets: [{
          label: 'Overdue',
          data: trend.overdue || [],
          borderColor: '#c62828',
          backgroundColor: 'rgba(198,40,40,0.08)',
          borderWidth: 2, tension: 0.3, fill: true,
          pointRadius: 0, pointHoverRadius: 4,
        }],
      },
      options: {
        responsive: true, maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: { grid: { color: GRID }, ticks: { ...TICK, maxTicksLimit: 5 } },
          y: { beginAtZero: true, grid: { color: GRID }, ticks: { ...TICK, precision: 0 } },
        },
      },
    });
  }

  // Weekly closures (bars) + MTTR days + adherence %, with the 80% target.
  const weekly = trend.weekly || {};
  const weeklyEl = document.getElementById('chart-weekly');
  if (weeklyEl && Array.isArray(weekly.labels) && weekly.labels.length) {
    new Chart(weeklyEl, {
      data: {
        labels: weekly.labels,
        datasets: [
          {
            type: 'bar', label: 'Closed', data: weekly.closed || [], yAxisID: 'y', order: 3,
            backgroundColor: 'rgba(19,121,140,0.25)', borderColor: '#13798c', borderWidth: 1.5, borderRadius: 4,
          },
          {
            type: 'line', label: 'MTTR (days)', data: weekly.mttr || [], yAxisID: 'yDays', order: 1,
            borderColor: '#0b2a4f', backgroundColor: '#0b2a4f', borderWidth: 2, tension: 0.3,
            pointRadius: 3, spanGaps: false,
          },
          {
            type: 'line', label: 'SLA adherence (%)', data: weekly.adherence || [], yAxisID: 'yPct', order: 2,
            borderColor: '#ef7318', backgroundColor: '#ef7318', borderWidth: 2, tension: 0.3,
            pointRadius: 3, spanGaps: false,
          },
          {
            type: 'line', label: '80% target', data: weekly.labels.map(() => 80), yAxisID: 'yPct', order: 4,
            borderColor: 'rgba(239,115,24,0.45)', borderDash: [5, 4], borderWidth: 1,
            pointRadius: 0, pointHoverRadius: 0, fill: false,
          },
        ],
      },
      options: {
        responsive: true, maintainAspectRatio: false,
        interaction: { mode: 'index', intersect: false },
        plugins: { legend: LEGEND },
        scales: {
          x: { grid: { color: GRID }, ticks: { ...TICK, maxTicksLimit: 14 } },
          y: { position: 'left', beginAtZero: true, grid: { color: GRID }, ticks: { ...TICK, precision: 0 },
               title: { display: true, text: 'Closed', color: '#5b7088', font: { size: 10 } } },
          yDays: { position: 'right', beginAtZero: true, grid: { display: false }, ticks: TICK,
                   title: { display: true, text: 'MTTR (days)', color: '#5b7088', font: { size: 10 } } },
          yPct: { position: 'right', min: 0, max: 100, grid: { display: false }, ticks: { ...TICK, callback: v => `${v}%` },
                  title: { display: true, text: 'Adherence', color: '#5b7088', font: { size: 10 } } },
        },
      },
    });
  }
})();
