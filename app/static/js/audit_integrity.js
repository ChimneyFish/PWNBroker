// Audit log integrity UI (spec 08): /activity "Verify now" + clear modal,
// and the Settings "Send test message" syslog button.
// All server text is written with textContent, never innerHTML.
(function () {
  'use strict';

  const csrf = () => document.querySelector('meta[name="csrf-token"]')?.content || '';

  // Keep in sync with reason_labels in templates/activity/index.html.
  const REASONS = {
    hash_mismatch: 'An entry was modified after it was written.',
    broken_link: 'The link to the previous entry is broken (entry removed or reordered).',
    gap: 'Entries are missing from the sequence.',
    unchained: 'An entry was written without a hash.',
  };
  const MAX_FINDINGS = 10;

  // Where a finding is. Keep in sync with the where() macro in
  // templates/activity/index.html. A gap carries the NEXT row's id.
  function where(seq, rowId, reason) {
    if (seq == null) return `id ${rowId} (no seq)`;
    if (reason === 'gap') return `seq ${seq} missing` + (rowId != null ? ` (before id ${rowId})` : '');
    return `seq ${seq}` + (rowId != null ? `, id ${rowId}` : ' (entry missing)');
  }

  // POST with the CSRF token (form field + header via main.js), parse JSON if
  // the server sent any. Returns {status, data}; data is null for non-JSON
  // replies such as the HTML 429 page.
  async function postJson(url, fields) {
    const fd = new FormData();
    fd.append('csrf_token', csrf());
    Object.entries(fields || {}).forEach(([k, v]) => fd.append(k, v));
    const res = await fetch(url, { method: 'POST', body: fd, headers: { 'Accept': 'application/json' } });
    let data = null;
    if ((res.headers.get('Content-Type') || '').includes('application/json')) {
      try { data = await res.json(); } catch (e) { data = null; }
    }
    return { status: res.status, ok: res.ok, data };
  }

  function setMsg(el, text, tone) {
    if (!el) return;
    el.textContent = text;
    el.style.color = tone === 'ok' ? '#15803d' : tone === 'bad' ? '#c62828' : tone === 'warn' ? '#b45309' : '';
  }

  function badge(cls, icon, text) {
    const b = document.createElement('span');
    b.className = 'badge ' + cls;
    if (icon) {
      const i = document.createElement('i');
      i.className = 'bi ' + icon + ' me-1';
      b.appendChild(i);
    }
    b.appendChild(document.createTextNode(text));
    return b;
  }

  // The page shows server times in the app timezone; don't mix in the
  // browser's clock.
  function nowStamp() { return 'just now'; }

  // ── /activity: Verify now + findings + acknowledge ────────────────────
  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  }

  function renderStatus(state, acknowledged) {
    const statusEl = document.getElementById('chain-status');
    if (!statusEl) return;
    statusEl.dataset.state = state;
    if (state === 'ok') {
      const kids = [badge('bg-success', 'bi-check-circle', 'OK')];
      const n = Number(acknowledged) || 0;
      if (n > 0) {
        const note = el('span', 'small', ` (${n} acknowledged exception${n === 1 ? '' : 's'})`);
        note.style.color = '#15803d';
        kids.push(note);
      }
      statusEl.replaceChildren(...kids);
    } else {
      statusEl.replaceChildren(badge('bg-danger', 'bi-x-octagon', 'FAILED'));
    }
  }

  function findingItem(f) {
    const li = el('li', 'chain-finding mb-2');
    // The ack endpoint accepts digits or blank: never "null"/"undefined".
    const seqVal = f.seq != null ? String(f.seq) : '';
    const idVal = f.id != null ? String(f.id) : '';
    li.dataset.seq = seqVal;
    li.dataset.rowId = idVal;
    const line = el('div');
    line.style.color = '#c62828';
    line.append(el('span', 'font-semibold', where(f.seq, f.id, f.reason) + ':'),
                document.createTextNode(' ' + (REASONS[f.reason] || f.reason || 'Unknown reason.')));
    li.appendChild(line);
    if (f.acknowledgeable) {
      const open = el('button', 'btn btn-sm btn-outline-secondary ms-1 btn-ack-open', 'Acknowledge…');
      open.type = 'button';
      open.style.padding = '0 .4rem';
      open.style.fontSize = '.7rem';
      line.append(' ', open);
      const form = el('form', 'ack-form mt-2');
      form.hidden = true;
      form.dataset.seq = seqVal;
      form.dataset.rowId = idVal;
      const inputId = `ack-reason-${idVal || 's' + seqVal}`;
      const label = el('label', 'form-label small text-muted mb-1', 'Why is this entry expected to be unchained?');
      label.htmlFor = inputId;
      const input = el('input', 'form-control form-control-sm');
      Object.assign(input, { type: 'text', id: inputId, name: 'reason', required: true, maxLength: 500, autocomplete: 'off' });
      const row = el('div', 'flex items-center gap-2 mt-2');
      const submit = el('button', 'btn btn-sm btn-primary btn-ack-submit', 'Acknowledge');
      submit.type = 'submit';
      submit.disabled = true;
      const cancel = el('button', 'btn btn-sm btn-outline-secondary btn-ack-cancel', 'Cancel');
      cancel.type = 'button';
      row.append(submit, cancel);
      const err = el('div', 'ack-error small mt-1');
      err.style.color = '#c62828';
      err.setAttribute('role', 'alert');
      form.append(label, input, row, err);
      li.append(form);
    }
    return li;
  }

  function renderFindings(data) {
    const list = document.getElementById('chain-findings');
    const failEl = document.getElementById('chain-failure');
    const findings = Array.isArray(data.findings) ? data.findings : [];
    if (list) {
      const items = data.ok ? [] : findings.slice(0, MAX_FINDINGS).map(findingItem);
      if (!data.ok && findings.length > MAX_FINDINGS) {
        const more = el('li', 'text-muted', `+${findings.length - MAX_FINDINGS} more`);
        more.id = 'chain-findings-more';
        items.push(more);
      }
      list.replaceChildren(...items);
    }
    if (failEl) {
      // Single-line fallback when the server sent no findings list.
      if (data.ok || findings.length) {
        failEl.textContent = '';
      } else {
        const lead = (data.first_bad_seq != null || data.first_bad_id != null)
          ? `First bad entry: ${where(data.first_bad_seq, data.first_bad_id, data.reason)}. ` : '';
        failEl.textContent = lead + (REASONS[data.reason] || data.reason || '');
      }
    }
  }

  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const verifyBtn = document.getElementById('btn-verify-chain');

  // Update the panel from a verify-shaped result {ok, checked, first_bad_seq,
  // first_bad_id, reason, findings, acknowledged}.
  function applyVerifyResult(status, data) {
    const out = document.getElementById('verify-result');
    const lastEl = document.getElementById('chain-last-verified');
    if (status === 429) {
      setMsg(out, (data && data.error) || 'Verified moments ago. Wait a few seconds and try again.', 'warn');
    } else if (!data) {
      setMsg(out, `Verification failed (HTTP ${status}).`, 'bad');
    } else if (data.ok) {
      const n = Number(data.checked) || 0;
      setMsg(out, `Chain OK: ${n} entr${n === 1 ? 'y' : 'ies'} checked.`, 'ok');
      renderStatus('ok', data.acknowledged);
      renderFindings(data);
      if (lastEl) lastEl.textContent = nowStamp();
    } else if (data.error && data.first_bad_seq === undefined && data.findings === undefined) {
      setMsg(out, String(data.error), 'bad');
    } else {
      const nf = Array.isArray(data.findings) ? data.findings.length : 0;
      setMsg(out, 'Chain FAILED' + (nf ? `: ${nf} finding${nf === 1 ? '' : 's'}.` : '.'), 'bad');
      renderStatus('failed');
      renderFindings(data);
      if (lastEl) lastEl.textContent = nowStamp();
    }
  }

  // Run a verification and update the panel. With retryOnLimit, a 429 waits
  // out Retry-After once.
  async function runVerify(retryOnLimit) {
    const out = document.getElementById('verify-result');
    if (verifyBtn) verifyBtn.disabled = true;
    try {
      setMsg(out, 'Verifying…');
      let { status, data } = await postJson(verifyBtn.dataset.url);
      if (status === 429 && retryOnLimit) {
        const wait = Math.min(Number(data && data.retry_after) || 10, 15);
        setMsg(out, `Re-verifying in ${wait} s…`);
        await sleep(wait * 1000);
        setMsg(out, 'Verifying…');
        ({ status, data } = await postJson(verifyBtn.dataset.url));
      }
      applyVerifyResult(status, data);
    } catch (e) {
      setMsg(out, 'Could not reach the server.', 'bad');
    } finally {
      if (verifyBtn) verifyBtn.disabled = false;
    }
  }

  if (verifyBtn) verifyBtn.addEventListener('click', () => runVerify(false));

  const findingsList = document.getElementById('chain-findings');
  if (findingsList) {
    findingsList.addEventListener('click', (e) => {
      const li = e.target.closest('.chain-finding');
      if (!li) return;
      const form = li.querySelector('.ack-form');
      const open = li.querySelector('.btn-ack-open');
      if (e.target.closest('.btn-ack-open')) {
        form.hidden = false;
        open.hidden = true;
        form.querySelector('input[name="reason"]').focus();
      } else if (e.target.closest('.btn-ack-cancel')) {
        form.hidden = true;
        open.hidden = false;
        form.querySelector('.ack-error').textContent = '';
      }
    });
    // Real disabled submit until a reason is typed.
    findingsList.addEventListener('input', (e) => {
      const form = e.target.closest('.ack-form');
      if (form) form.querySelector('.btn-ack-submit').disabled = !e.target.value.trim();
    });
    findingsList.addEventListener('submit', async (e) => {
      const form = e.target.closest('.ack-form');
      if (!form) return;
      e.preventDefault();
      const reason = form.querySelector('input[name="reason"]').value.trim();
      const submit = form.querySelector('.btn-ack-submit');
      const err = form.querySelector('.ack-error');
      if (!reason) { err.textContent = 'A reason is required.'; return; }
      err.textContent = '';
      submit.disabled = true;
      try {
        const { ok, status, data } = await postJson(findingsList.dataset.ackUrl,
          { seq: form.dataset.seq, row_id: form.dataset.rowId, reason });
        if (ok && data && data.ok) {
          // The ack endpoint re-verifies server-side and returns the result;
          // calling Verify now here would hit its 10 s rate limit.
          if (data.verification) applyVerifyResult(200, data.verification);
          else await runVerify(true);
          return;
        }
        err.textContent = (data && data.error) || `Could not acknowledge (HTTP ${status}).`;
      } catch (ex) {
        err.textContent = 'Could not reach the server.';
      }
      submit.disabled = false;
    });
  }

  // ── /activity: clear modal ─────────────────────────────────────────────
  const clearBtn = document.getElementById('btn-confirm-clear');
  if (clearBtn) {
    const errEl = document.getElementById('clear-error');
    const showErr = (text) => { errEl.textContent = text; errEl.hidden = false; };
    // Stale errors shouldn't greet the next opening of the modal.
    document.getElementById('clear-days')?.addEventListener('change', () => { errEl.hidden = true; });
    clearBtn.addEventListener('click', async () => {
      errEl.hidden = true;
      clearBtn.disabled = true;
      try {
        const days = document.getElementById('clear-days').value;
        const { ok, status, data } = await postJson(clearBtn.dataset.url, { days });
        if (ok && data && data.ok) {
          window.location.reload();
          return;
        }
        showErr((data && data.error) || `Could not clear the audit log (HTTP ${status}).`);
      } catch (e) {
        showErr('Could not reach the server.');
      } finally {
        clearBtn.disabled = false;
      }
    });
  }

  // ── Settings: syslog "Send test message" ───────────────────────────────
  const testBtn = document.getElementById('btn-syslog-test');
  if (testBtn && testBtn.dataset.url) {
    testBtn.addEventListener('click', async () => {
      const out = document.getElementById('syslog-test-result');
      testBtn.disabled = true;
      setMsg(out, 'Sending…');
      try {
        const { status, data } = await postJson(testBtn.dataset.url);
        if (data && data.ok) {
          setMsg(out, 'Test message sent. Check your SIEM for an entry from app-name "pwnbroker".', 'ok');
        } else if (status === 429) {
          setMsg(out, 'Too many test messages. Wait a moment and try again.', 'warn');
        } else {
          setMsg(out, (data && data.error) || `Test failed (HTTP ${status}).`, 'bad');
        }
      } catch (e) {
        setMsg(out, 'Could not reach the server.', 'bad');
      } finally {
        testBtn.disabled = false;
      }
    });
  }

  // Protocol switch: move the port between the syslog defaults (514 <-> 6514)
  // only when it still holds the other default.
  const proto = document.getElementById('syslog_protocol');
  const port = document.getElementById('syslog_port');
  if (proto && port) {
    proto.addEventListener('change', () => {
      if (proto.value === 'tls' && port.value === '514') port.value = '6514';
      else if (proto.value !== 'tls' && port.value === '6514') port.value = '514';
    });
  }
})();
