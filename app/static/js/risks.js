// GRC risk register (templates/grc/risks.html), spec 05 time-boxed acceptance.
// - Create modal: live score preview, cascading asset -> open finding select,
//   acceptance expiry field when the status is Accepted.
// - Edit modal (replaces the old "coming soon" alert) and Renew modal, both
//   prefilled from the row button's data-* attributes and posting via fetch.
// Server and DOM values only reach innerHTML through escHtml(); errors are
// shown with textContent.
(function () {
  const $ = id => document.getElementById(id);

  // ── Acceptance expiry date limits ─────────────────────────────────────────
  // today is the app-timezone day rendered by the server, so the browser's
  // own timezone never shifts the limits.
  const cfg = ($('risk-accept-cfg') || {}).dataset || {};
  const today = cfg.today || new Date().toISOString().slice(0, 10);
  const defaultDays = parseInt(cfg.defaultDays, 10) || 90;
  const maxDays = parseInt(cfg.maxDays, 10) || 365;

  function addDays(ymd, n) {
    const [y, m, d] = ymd.split('-').map(Number);
    const dt = new Date(Date.UTC(y, m - 1, d + n));
    return dt.toISOString().slice(0, 10);
  }
  const maxDate = addDays(today, maxDays);
  const defaultDate = addDays(today, Math.min(defaultDays, maxDays));

  // Prepare every expiry input: min/max and the limit hint.
  document.querySelectorAll('.acceptance-expires-input').forEach(inp => {
    inp.min = today;
    inp.max = maxDate;
    const hint = inp.parentElement.querySelector('.acceptance-expires-hint');
    if (hint) hint.textContent = `Today to ${maxDate} (at most ${maxDays} days). Default ${defaultDays} days.`;
  });
  const vrExpires = $('vr-expires');
  if (vrExpires && !vrExpires.value) vrExpires.value = defaultDate;

  // Client-side check, mirrors the server rule (which is authoritative).
  function expiryError(v) {
    if (!v) return 'Pick an acceptance expiry date.';
    if (!/^\d{4}-\d{2}-\d{2}$/.test(v)) return 'The expiry date is not a valid date.';
    if (v < today) return 'The expiry date must be today or later.';
    if (v > maxDate) return `The expiry date can be at most ${maxDays} days ahead (${maxDate}).`;
    return '';
  }

  // Native form posts (accept-vuln / manual create): block an invalid expiry
  // before it reaches the server.
  document.querySelectorAll('#createModal form').forEach(form => {
    form.addEventListener('submit', e => {
      const inp = form.querySelector('.acceptance-expires-input');
      if (!inp || inp.disabled) return;
      const err = expiryError(inp.value);
      if (err) {
        e.preventDefault();
        inp.setCustomValidity(err);
        inp.reportValidity();
      }
    });
  });
  document.querySelectorAll('.acceptance-expires-input').forEach(inp =>
    inp.addEventListener('input', () => inp.setCustomValidity('')));

  // ── Score preview (create modal) ──────────────────────────────────────────
  const LEVEL = s => s >= 20 ? 'CRITICAL' : s >= 12 ? 'HIGH' : s >= 6 ? 'MEDIUM' : 'LOW';
  const BG   = {LOW: 'rgba(22,163,74,0.15)', MEDIUM: 'rgba(234,179,8,0.2)', HIGH: 'rgba(234,88,12,0.15)', CRITICAL: 'rgba(220,38,38,0.15)'};
  const TEXT = {LOW: '#15803d', MEDIUM: '#b45309', HIGH: '#c2410c', CRITICAL: '#c62828'};

  function updateScore() {
    const l = parseInt(($('cr-likelihood') || {}).value || 3, 10);
    const i = parseInt(($('cr-impact') || {}).value || 3, 10);
    const s = l * i, lvl = LEVEL(s), el = $('score-preview');
    if (!el) return;
    el.textContent = `Score: ${s} — ${lvl}`;
    el.style.background = BG[lvl];
    el.style.color = TEXT[lvl];
  }
  ['cr-likelihood', 'cr-impact'].forEach(id => { const el = $(id); if (el) el.addEventListener('input', updateScore); });
  updateScore();

  // ── Manual create: expiry only when status = Accepted ─────────────────────
  const crStatus = $('cr-status');
  function syncCreateExpiry() {
    const on = crStatus.value === 'accepted';
    const inp = $('cr-expires');
    $('cr-expires-wrap').style.display = on ? '' : 'none';
    inp.disabled = !on;        // disabled inputs are not submitted
    inp.required = on;
    if (on && !inp.value) inp.value = defaultDate;
  }
  if (crStatus && $('cr-expires')) { crStatus.addEventListener('change', syncCreateExpiry); syncCreateExpiry(); }

  // ── Accept from vulnerability: cascading finding select ───────────────────
  const vrAsset = $('vr-asset');
  async function loadOpenVulns() {
    const vulnSel = $('vr-vuln'), emptyEl = $('vr-empty');
    emptyEl.style.display = 'none';
    vulnSel.disabled = true;
    if (!vrAsset.value) {
      vulnSel.innerHTML = '<option value="">Select an asset first…</option>';
      return;
    }
    vulnSel.innerHTML = '<option value="">Loading…</option>';
    let data;
    try {
      const res = await fetch(`/grc/risks/open-vulns?asset_id=${encodeURIComponent(vrAsset.value)}`);
      data = await res.json();
    } catch (_) { data = {ok: false}; }
    if (!data.ok) { vulnSel.innerHTML = '<option value="">Could not load findings</option>'; return; }
    if (!data.vulns.length) {
      vulnSel.innerHTML = '<option value="">No open findings</option>';
      emptyEl.style.display = 'block';
      return;
    }
    vulnSel.innerHTML = '<option value="">Select a finding…</option>' + data.vulns.map(v => {
      const cve = v.cve_id ? ` — ${escHtml(v.cve_id)}` : '';
      return `<option value="${escHtml(v.id)}">${escHtml(v.label)} (${escHtml(String(v.severity || '').toUpperCase())})${cve}</option>`;
    }).join('');
    vulnSel.disabled = false;
  }
  if (vrAsset) vrAsset.addEventListener('change', loadOpenVulns);

  // ── Shared fetch helper: JSON {ok, error} contract, error into the modal ───
  async function postForm(url, fd) {
    try {
      const res = await fetch(url, {method: 'POST', body: fd});
      try { return await res.json(); } catch (_) { return {ok: false, error: `Save failed (HTTP ${res.status}).`}; }
    } catch (_) {
      return {ok: false, error: 'Network error, nothing was saved.'};
    }
  }
  function showErr(el, msg) { el.textContent = msg; el.style.display = 'block'; }
  function clearErr(el) { el.textContent = ''; el.style.display = 'none'; }

  // ── Edit modal ────────────────────────────────────────────────────────────
  const editEl = $('riskEditModal');
  if (editEl) {
    const editModal = new bootstrap.Modal(editEl);
    const form = $('riskEditForm'), errEl = $('re-error'), saveBtn = $('re-save');
    const statusSel = $('re-status'), expInp = $('re-expires');
    let cur = null;

    function syncEditExpiry() {
      const on = statusSel.value === 'accepted';
      $('re-expires-wrap').style.display = on ? '' : 'none';
      // Already accepted: Renew is the audited way to extend, say so.
      $('re-expires-note').style.display = (on && cur && cur.status === 'accepted') ? '' : 'none';
      // Legacy accepted risk with no expiry: leave the field empty so an
      // unrelated edit doesn't silently time-box it; the admin can pick one.
      const legacy = cur && cur.status === 'accepted' && !cur.expires;
      if (on && !expInp.value && !legacy) expInp.value = (cur && cur.expires) || defaultDate;
    }
    function scorePreview() {
      const l = +$('re-likelihood').value, i = +$('re-impact').value;
      const rl = +$('re-residual-likelihood').value, ri = +$('re-residual-impact').value;
      const s = l * i, lvl = LEVEL(s), el = $('re-score-preview');
      let html = `Score <span style="color:${TEXT[lvl]};font-weight:600">${s} ${lvl}</span>`;
      if (rl && ri) {
        const rs = rl * ri, rlvl = LEVEL(rs);
        html += ` · Residual <span style="color:${TEXT[rlvl]};font-weight:600">${rs} ${rlvl}</span>`;
      }
      el.innerHTML = html;   // only numbers and fixed labels
    }
    statusSel.addEventListener('change', syncEditExpiry);
    form.querySelectorAll('.re-score').forEach(el => el.addEventListener('change', scorePreview));

    document.addEventListener('click', e => {
      const btn = e.target.closest('.risk-edit-btn');
      if (!btn) return;
      const d = btn.dataset;
      cur = {id: d.riskId, status: d.status, expires: d.expires || ''};
      $('re-heading-id').textContent = `#${d.riskId}`;
      $('re-title').value = d.title || '';
      $('re-category').value = d.category || 'technical';
      statusSel.value = d.status || 'open';
      $('re-likelihood').value = d.likelihood || '3';
      $('re-impact').value = d.impact || '3';
      $('re-residual-likelihood').value = d.residualLikelihood || '';
      $('re-residual-impact').value = d.residualImpact || '';
      $('re-owner').value = d.owner || '';
      $('re-asset').value = d.asset || '';
      $('re-target').value = d.targetDate || '';
      $('re-description').value = d.description || '';
      $('re-description-label').textContent = d.fromVuln ? 'Justification / Description' : 'Description';
      $('re-mitigation').value = d.mitigation || '';
      expInp.value = d.expires || '';
      clearErr(errEl);
      syncEditExpiry();
      scorePreview();
      editModal.show();
    });

    form.addEventListener('submit', async e => {
      e.preventDefault();
      if (!cur) return;
      clearErr(errEl);
      if (!$('re-title').value.trim()) { showErr(errEl, 'Title is required.'); $('re-title').focus(); return; }
      const accepting = statusSel.value === 'accepted';
      // An unchanged expiry on an already-accepted risk may already be in the
      // past-but-not-yet-expired window; let the server decide in that case.
      const legacyEmpty = cur.status === 'accepted' && !cur.expires && !expInp.value;
      if (accepting && !legacyEmpty && !(cur.status === 'accepted' && expInp.value === cur.expires)) {
        const err = expiryError(expInp.value);
        if (err) { showErr(errEl, err); expInp.focus(); return; }
      }
      const fd = new FormData(form);
      if (!accepting) fd.delete('acceptance_expires');
      saveBtn.disabled = true;
      const data = await postForm(`/grc/risks/${encodeURIComponent(cur.id)}/update`, fd);
      saveBtn.disabled = false;
      if (!data.ok) { showErr(errEl, data.error || 'Failed to save.'); return; }
      location.reload();   // status / score / filters / badges all change
    });
  }

  // ── Renew modal ───────────────────────────────────────────────────────────
  const renewEl = $('riskRenewModal');
  if (renewEl) {
    const renewModal = new bootstrap.Modal(renewEl);
    const form = $('riskRenewForm'), errEl = $('rn-error'), saveBtn = $('rn-save');
    const expInp = $('rn-expires'), justEl = $('rn-justification');
    let curId = null;

    document.addEventListener('click', e => {
      const btn = e.target.closest('.risk-renew-btn');
      if (!btn) return;
      const d = btn.dataset;
      curId = d.riskId;
      $('rn-title').textContent = d.title || `Risk #${d.riskId}`;
      $('rn-current').textContent = d.expired
        ? 'Acceptance expired and the risk was reopened. Renewing accepts it again and moves a linked ticket back to Accepted Risk.'
        : (d.expires ? `Currently accepted until ${d.expires}.` : 'Currently accepted with no expiry set.');
      // Suggest today + default days (capped at max), like a fresh acceptance.
      expInp.value = defaultDate;
      justEl.value = '';
      clearErr(errEl);
      renewModal.show();
    });

    form.addEventListener('submit', async e => {
      e.preventDefault();
      if (!curId) return;
      clearErr(errEl);
      const err = expiryError(expInp.value);
      if (err) { showErr(errEl, err); expInp.focus(); return; }
      if (!justEl.value.trim()) { showErr(errEl, 'A justification is required to renew.'); justEl.focus(); return; }
      const fd = new FormData();
      fd.append('acceptance_expires', expInp.value);
      fd.append('justification', justEl.value.trim());
      saveBtn.disabled = true;
      const data = await postForm(`/grc/risks/${encodeURIComponent(curId)}/renew`, fd);
      saveBtn.disabled = false;
      if (!data.ok) { showErr(errEl, data.error || 'Failed to renew.'); return; }
      location.reload();
    });
  }
})();
