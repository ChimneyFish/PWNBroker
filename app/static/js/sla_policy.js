// SLA policy page (templates/vulns/sla_policy.html), spec 03+04.
// Live worked examples + effective-days matrix, out-of-range hints, and the
// optional "Preview impact" call. All output goes through textContent.
(function () {
  const form = document.getElementById('sla-policy-form');
  if (!form) return;
  const $ = id => document.getElementById(id);
  const SEVS = ['critical', 'high', 'medium', 'low', 'info'];
  const CRITS = ['critical', 'high', 'medium', 'low'];
  const RANGES = {days: [1, 3650], crit_pct: [10, 500], kev_days: [1, 365]};

  function rangeFor(name) {
    if (name.startsWith('days_')) return RANGES.days;
    if (name.startsWith('crit_pct_')) return RANGES.crit_pct;
    if (name === 'kev_days') return RANGES.kev_days;
    return null;
  }
  // Whole number in range, else null.
  function num(name) {
    const el = $(name);
    if (!el) return null;
    const raw = el.value.trim();
    if (!/^\d+$/.test(raw)) return null;
    const v = parseInt(raw, 10), r = rangeFor(name);
    return (r && (v < r[0] || v > r[1])) ? null : v;
  }
  // Same rule as app/sla.py: ceil(base * pct / 100), at least 1 day.
  const eff = (base, pct) => Math.max(1, Math.ceil(base * pct / 100));

  function markField(el) {
    const r = rangeFor(el.name);
    if (!r) return;
    const bad = num(el.name) === null;
    el.classList.toggle('is-invalid', bad);
    let fb = $(`err-${el.name}`);
    if (bad) {
      if (!fb) {
        fb = document.createElement('div');
        fb.className = 'invalid-feedback';
        fb.id = `err-${el.name}`;
        // After the input's row, matching the server-rendered placement.
        el.closest('.flex').insertAdjacentElement('afterend', fb);
      }
      fb.textContent = `Enter a whole number from ${r[0]} to ${r[1]}.`;
      el.setAttribute('aria-invalid', 'true');
      el.setAttribute('aria-describedby', fb.id);
    } else {
      if (fb) fb.remove();
      el.removeAttribute('aria-invalid');
      el.removeAttribute('aria-describedby');
    }
  }

  function render() {
    const high = num('days_high');
    CRITS.forEach(c => {
      const ex = document.querySelector(`.sla-example[data-crit="${c}"]`);
      if (!ex) return;
      const pct = num(`crit_pct_${c}`);
      ex.textContent = '';
      ex.append(`High on a ${c} asset → `);
      const strong = document.createElement('strong');
      strong.className = 'ex-days';
      if (high === null || pct === null) {
        strong.textContent = '?';
        ex.append(strong);
      } else {
        const n = eff(high, pct);
        strong.textContent = String(n);
        ex.append(strong, ` day${n === 1 ? '' : 's'}`);
      }
    });
    document.querySelectorAll('#sla-matrix td[data-sev]').forEach(td => {
      const base = num(`days_${td.dataset.sev}`), pct = num(`crit_pct_${td.dataset.crit}`);
      td.textContent = (base === null || pct === null) ? '?' : `${eff(base, pct)}d`;
    });

    const kevOn = $('kev_enabled').checked;
    const kevDays = num('kev_days');
    $('kev-options').style.opacity = kevOn ? '' : '0.5';
    const note = $('kev-matrix-note');
    note.textContent = '';
    if (kevOn) {
      note.append('KEV-listed CVEs get at most ');
      const s = document.createElement('strong');
      s.className = 'kev-days-echo';
      s.textContent = kevDays === null ? '?' : String(kevDays);
      note.append(s, $('kev_use_cisa_due').checked ? " days, sooner if CISA's due date is earlier." : ' days.');
    }
  }

  form.addEventListener('input', e => {
    if (e.target.matches('input[type=number]')) markField(e.target);
    render();
  });
  form.addEventListener('change', render);
  form.addEventListener('submit', e => {
    let firstBad = null;
    form.querySelectorAll('input[type=number]').forEach(el => {
      markField(el);
      if (!firstBad && el.classList.contains('is-invalid')) firstBad = el;
    });
    if (firstBad) { e.preventDefault(); firstBad.focus(); }
  });
  render();

  // Optional preview (only rendered when the backend supports it).
  const prevBtn = $('sla-preview'), prevOut = $('sla-preview-result');
  if (prevBtn) {
    prevBtn.addEventListener('click', async () => {
      const params = new URLSearchParams(new FormData(form));
      params.delete('csrf_token');
      const url = new URL(prevBtn.dataset.previewUrl, location.href);
      params.forEach((v, k) => url.searchParams.append(k, v));
      prevBtn.disabled = true;
      prevOut.style.color = '#0b2a4f';
      prevOut.textContent = 'Checking…';
      try {
        // A string, not the URL object: main.js's fetch wrapper reads input.url otherwise.
        const res = await fetch(url.pathname + url.search, {headers: {Accept: 'application/json'}});
        const data = await res.json();
        if (!res.ok || !data.ok || typeof data.would_change !== 'number') {
          prevOut.style.color = '#c62828';
          prevOut.textContent = data.error || 'Preview failed. Check the values above.';
        } else {
          const n = data.would_change;
          prevOut.textContent = n === 0 ? 'No open ticket would get a new due date.'
            : `${n} open ticket${n === 1 ? '' : 's'} would get a new due date.`;
        }
      } catch (_) {
        prevOut.style.color = '#c62828';
        prevOut.textContent = 'Preview failed.';
      } finally {
        prevBtn.disabled = false;
      }
    });
  }
})();
