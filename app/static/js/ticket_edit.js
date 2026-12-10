// Vuln ticket edit modal (vulns/tickets.html + vulns/device.html), spec 02b.
// Markup: templates/vulns/_ticket_edit_modal.html and the row cells in
// templates/vulns/_ticket_cells.html, which this file re-renders after a save.
// Everything that comes from the server or the DOM goes through escHtml().
(function () {
  const modalEl = document.getElementById('editModal');
  if (!modalEl) return;
  const modal = new bootstrap.Modal(modalEl);
  const $ = id => document.getElementById(id);
  const statusEl = $('edit-status'), assigneeEl = $('edit-assignee'), notesEl = $('edit-notes');
  const dueEl = $('edit-due'), resetBtn = $('edit-due-reset'), hintEl = $('edit-due-hint');
  const reqEl = $('edit-due-required'), errEl = $('edit-error'), saveBtn = $('edit-save');
  const shortSla = modalEl.dataset.slaStyle === 'short';
  const lockedEl = $('edit-due-locked');
  const selfId = modalEl.dataset.currentUserId || '';
  const acceptWrap = $('edit-accept-wrap'), acceptEl = $('edit-accept-expires'), acceptHint = $('edit-accept-hint');

  // Acceptance expiry limits (spec 05). today is the app-timezone day from the
  // server, so the browser's timezone never shifts them.
  const today = modalEl.dataset.today || new Date().toISOString().slice(0, 10);
  const acceptDefaultDays = parseInt(modalEl.dataset.acceptDefaultDays, 10) || 90;
  const acceptMaxDays = parseInt(modalEl.dataset.acceptMaxDays, 10) || 365;
  function addDays(ymd, n) {
    const [y, m, d] = ymd.split('-').map(Number);
    return new Date(Date.UTC(y, m - 1, d + n)).toISOString().slice(0, 10);
  }
  const acceptMax = addDays(today, acceptMaxDays);
  const acceptDefault = addDays(today, Math.min(acceptDefaultDays, acceptMaxDays));
  if (acceptEl) {
    acceptEl.min = today;
    acceptEl.max = acceptMax;
    acceptHint.textContent = `Today to ${acceptMax} (at most ${acceptMaxDays} days). When it passes, the ticket reopens.`;
  }

  let cur = null;        // the ticket being edited (from the button's data-*)
  let resetDue = false;  // "Reset to SLA" was clicked and not overridden since

  function showError(msg) {
    errEl.textContent = msg;   // textContent: server error text is never HTML
    errEl.style.display = 'block';
  }
  function clearError() { errEl.style.display = 'none'; errEl.textContent = ''; }

  // Fix First priority (spec 07). Same styles as priority_badge() in
  // templates/vulns/_ticket_cells.html: keep the two in step.
  const PRIORITY_STYLES = {
    act:        ['Act',    'background:#c62828;color:#fff'],
    attend:     ['Attend', 'background:#c2410c;color:#fff'],
    track_star: ['Track*', 'background:#fef3c7;color:#92400e;border:1px solid #f59e0b'],
    track:      ['Track',  'background:rgba(100,116,139,0.14);color:#475569'],
  };
  const POINT_LABELS = [
    ['exploitation', 'Exploitation'], ['automatable', 'Automatable'],
    ['technical_impact', 'Technical impact'], ['mission', 'Mission & well-being'],
  ];
  function priorityBadge(p, reason) {
    const st = PRIORITY_STYLES[p];
    if (!st) return '';
    const title = `Fix First: ${st[0]}${reason ? ' · ' + reason : ''}`;
    return `<span class="badge prio-badge prio-${escHtml(p)}" data-priority="${escHtml(p)}" style="${st[1]};font-size:0.62rem;white-space:nowrap" title="${escHtml(title)}">${escHtml(st[0])}</span>`;
  }
  // Where a decision point came from: CISA's SSVC data, an admin-set asset
  // criticality (mission only), or an estimate from local data.
  const POINT_SOURCES = {
    cisa:      ['CISA',      'background:rgba(19,121,140,0.12);color:#13798c', "From CISA's SSVC data (CVE.org ADP)"],
    asset:     ['Asset',     'background:rgba(29,78,216,0.10);color:#1d4ed8', "From the asset's criticality, set by an admin"],
    estimated: ['estimated', 'background:rgba(180,83,9,0.12);color:#b45309',  'No CISA value: estimated from KEV, EPSS, CVSS, verification or the default criticality'],
  };
  function sourceTag(source) {
    const st = POINT_SOURCES[source];
    if (!st) return '';
    return `<span class="badge point-src point-src-${source}" style="${st[1]};font-size:0.58rem" title="${escHtml(st[2])}">${st[0]}</span>`;
  }
  // state: 'loading' (points being fetched), 'ready' (points from the
  // server, may be null) or 'error' (fetch failed: table hidden).
  function renderFixFirst(p, reason, points, state) {
    const panel = $('edit-fix-first');
    if (!panel) return;
    if (!PRIORITY_STYLES[p]) { panel.style.display = 'none'; return; }
    panel.style.display = 'block';
    $('edit-prio-badge').innerHTML = priorityBadge(p, reason);
    $('edit-prio-reason').textContent = reason || '';
    const loading = $('edit-prio-loading');
    if (loading) loading.style.display = state === 'loading' ? '' : 'none';
    const tbl = $('edit-prio-points');
    const rows = [];
    if (state === 'ready' && points && typeof points === 'object') {
      POINT_LABELS.forEach(([key, label]) => {
        const pt = points[key];
        if (pt === undefined || pt === null) return;
        // Either {value, source} or a bare value (source unknown).
        const value = (typeof pt === 'object') ? pt.value : pt;
        const source = (typeof pt === 'object') ? pt.source : '';
        const tag = sourceTag(source);
        rows.push(`<tr data-point="${escHtml(key)}"><td class="text-muted" style="padding:1px 8px 1px 0">${escHtml(label)}</td>`
          + `<td class="font-semibold" style="padding:1px 8px 1px 0;color:#0b2a4f">${escHtml(String(value ?? '—').replace(/_/g, ' '))}</td>`
          + `<td style="padding:1px 0;text-align:right">${tag}</td></tr>`);
      });
    }
    tbl.tBodies[0].innerHTML = rows.join('');
    tbl.style.display = rows.length ? '' : 'none';
  }

  // The decision points are fetched when the modal opens (not rendered per
  // row, which slowed big ticket lists). Never blocks the rest of the modal;
  // a stale response (another ticket opened meanwhile) is ignored.
  let prioSeq = 0;
  async function loadFixFirst(id, p, reason) {
    const seq = ++prioSeq;
    if (!PRIORITY_STYLES[p]) { renderFixFirst('', '', null, 'ready'); return; }
    renderFixFirst(p, reason, null, 'loading');
    let data = null;
    try {
      const res = await fetch(`/vulns/tickets/${encodeURIComponent(id)}/priority`,
                              {headers: {Accept: 'application/json'}});
      if (res.ok) data = await res.json();
    } catch (_) { data = null; }
    if (seq !== prioSeq) return;
    if (data && data.ok) {
      // The server's values are the fresher ones (a recompute may have run).
      renderFixFirst(data.priority || '', data.priority_reason || '', data.priority_points, 'ready');
    } else {
      renderFixFirst(p, reason, null, 'error');
    }
  }

  function toggleJustification() {
    const isAccept = statusEl.value === 'accepted_risk';
    $('edit-notes-hint').style.display = isAccept ? 'block' : 'none';
    $('edit-notes-label').textContent = isAccept ? 'Risk Acceptance Justification' : 'Add Note';
    notesEl.placeholder = isAccept ? 'Why is this risk acceptable? (required)'
                                   : 'Optional note (prepended with timestamp)';
    if (acceptWrap) {
      acceptWrap.style.display = isAccept ? 'block' : 'none';
      // Legacy acceptance (accepted before expiry dates existed): optional, not
      // prefilled, so an unrelated edit doesn't silently time-box it.
      const legacy = !!cur && cur.status === 'accepted_risk' && !cur.acceptExpires;
      acceptEl.required = isAccept && !legacy;
      if (acceptHint && isAccept && legacy) acceptHint.textContent = 'No expiry set yet. Pick a date to time-box this acceptance, or leave empty to keep it as is.';
      // Prefill: the current expiry for an already-accepted ticket, else the default.
      if (isAccept && !acceptEl.value && !legacy) acceptEl.value = (cur && cur.acceptExpires) || acceptDefault;
    }
  }

  // Assigning to a (different) user makes the due date required for this save.
  function assigning() { return !!cur && assigneeEl.value !== '' && assigneeEl.value !== cur.assignee; }

  // The ticket's assignee can't change its due date (server: 403). Locked when
  // the server says so, when the current user is the assignee, or when they
  // pick themselves in the assignee select.
  function dueLocked() {
    if (!cur) return false;
    if (!cur.canEditDue) return true;
    return selfId !== '' && assigneeEl.value === selfId;
  }

  function syncDueLock() {
    const locked = dueLocked();
    if (locked) {
      // Back to the stored date; it is posted unchanged (a no-op server-side).
      resetDue = false;
      dueEl.value = cur.due;
    }
    dueEl.disabled = locked;
    resetBtn.disabled = locked;
    if (lockedEl) lockedEl.style.display = locked ? 'block' : 'none';
  }

  function syncDueRequired() {
    const req = assigning() && !dueLocked();
    dueEl.required = req;
    dueEl.classList.toggle('field-attention', req);
    reqEl.style.display = req ? '' : 'none';
  }

  function renderDueHint() {
    // "2026-12-20, High · 7d": the SLA policy's reason, when the server sent one.
    const sla = cur.slaDue && cur.slaReason ? `${cur.slaDue}, ${cur.slaReason}` : cur.slaDue;
    let hint;
    if (resetDue) hint = sla ? `Will reset to the SLA default (${sla}) on save.` : 'Will reset to the SLA default on save.';
    else if (assigning() && !dueLocked()) hint = 'Pick the due date for this assignment' + (sla ? ` (SLA default: ${sla}).` : '.');
    else if (cur.source === 'manual') hint = 'Set manually' + (sla ? ` (SLA default: ${sla}).` : '.');
    else hint = sla ? `SLA default: ${sla}` : 'No SLA default for this ticket.';
    hintEl.textContent = hint;
    resetBtn.textContent = cur.slaDue ? `Reset to SLA (${cur.slaDue})` : 'Reset to SLA';
    resetBtn.style.display = (cur.source === 'manual' && !resetDue) ? '' : 'none';
  }

  function openFromButton(btn) {
    const d = btn.dataset;
    cur = {
      btn, id: d.ticketId, status: d.status, assignee: d.assignee || '',
      due: d.due || '', source: d.dueSource || 'sla', slaDue: d.slaDue || '',
      slaDays: d.slaDays || '', slaReason: d.slaReason || '', fixed: d.dueFixed === '1',
      acceptExpires: d.acceptExpires || '',
    };
    // '1'/'0' from the server; '' means "not sent", so apply the rule here.
    cur.canEditDue = d.canEditDue === '1' ? true
      : d.canEditDue === '0' ? false
      : !(selfId !== '' && cur.assignee === selfId);
    resetDue = false;
    statusEl.value = cur.status;
    assigneeEl.value = cur.assignee;
    notesEl.value = '';
    dueEl.value = cur.due;
    if (acceptEl) acceptEl.value = cur.acceptExpires;
    loadFixFirst(cur.id, d.priority || '', d.priorityReason || '');
    clearError();
    toggleJustification();
    syncDueLock();
    syncDueRequired();
    renderDueHint();
    modal.show();
  }

  document.addEventListener('click', e => {
    const btn = e.target.closest('.ticket-edit-btn');
    if (btn) openFromButton(btn);
  });
  statusEl.addEventListener('change', toggleJustification);
  assigneeEl.addEventListener('change', () => {
    syncDueLock();
    syncDueRequired();
    renderDueHint();
    if (assigning() && !dueLocked()) {
      // Prefilled with the current (or SLA) date, so accepting it is zero typing.
      if (!dueEl.value && cur.slaDue) dueEl.value = cur.slaDue;
      dueEl.focus();
    }
  });
  dueEl.addEventListener('input', () => { resetDue = false; clearError(); renderDueHint(); });
  if (acceptEl) acceptEl.addEventListener('input', clearError);
  resetBtn.addEventListener('click', () => {
    if (dueLocked()) return;
    resetDue = true;
    dueEl.value = cur.slaDue;
    clearError();
    renderDueHint();
  });
  saveBtn.addEventListener('click', saveEdit);

  async function saveEdit() {
    if (!cur) return;
    clearError();
    const status = statusEl.value;
    const notesVal = notesEl.value.trim();
    const locked = dueLocked();
    if (locked) { resetDue = false; dueEl.value = cur.due; }
    const due = dueEl.value;
    const dueChanged = !locked && !resetDue && due !== cur.due;
    // A date picked at assignment is the assigner's choice: always send it so
    // it is recorded as manual, even when it equals the SLA prefill.
    const sendDue = !locked && !resetDue && (dueChanged || assigning());

    if (status === 'accepted_risk' && !notesVal && cur.status !== 'accepted_risk') {
      showError('A justification is required to accept this risk.');
      return;
    }
    const accepting = status === 'accepted_risk' && !!acceptEl;
    const acceptVal = accepting ? acceptEl.value : '';
    // An already-accepted ticket keeps its stored expiry untouched even if that
    // day is now past (the expiry job handles it); only a new date is checked.
    const acceptUnchanged = cur.status === 'accepted_risk'
      && (acceptVal === cur.acceptExpires);   // incl. legacy: empty stays empty
    if (accepting && !acceptUnchanged) {
      let msg = '';
      if (!acceptVal) msg = 'Pick the date this risk acceptance expires.';
      else if (acceptVal < today) msg = 'The acceptance expiry must be today or later.';
      else if (acceptVal > acceptMax) msg = `The acceptance expiry can be at most ${acceptMaxDays} days ahead (${acceptMax}).`;
      if (msg) { showError(msg); acceptEl.focus(); return; }
    }
    if (!locked && assigning() && !due) {
      showError('Pick a due date for this assignment.');
      dueEl.focus();
      return;
    }
    if (dueChanged && !due) {
      showError('Pick a due date, or use "Reset to SLA".');
      dueEl.focus();
      return;
    }
    if (sendDue && dueEl.min && due < dueEl.min) {
      showError('The due date must be today or later.');
      dueEl.focus();
      return;
    }

    const fd = new FormData();
    fd.append('status', status);
    fd.append('assigned_to', assigneeEl.value);
    fd.append('notes', notesVal);
    if (accepting) fd.append('acceptance_expires', acceptVal);
    if (locked) { if (cur.due) fd.append('due_date', cur.due); }  // unchanged: a no-op
    else if (resetDue) fd.append('reset_due_date', '1');
    else if (sendDue) fd.append('due_date', due);

    saveBtn.disabled = true;
    let res, data;
    try {
      res = await fetch(`/vulns/tickets/${encodeURIComponent(cur.id)}/update`, {method: 'POST', body: fd});
      try { data = await res.json(); } catch (_) {
        data = {ok: false, error: res.status === 403
          ? 'Only someone other than the assignee can change the due date. Nothing was saved.'
          : `Save failed (HTTP ${res.status}).`};
      }
      // A 403 with a JSON body carries the server's reason in data.error.
      if (!res.ok && data && data.ok === undefined) data.ok = false;
    } catch (_) {
      data = {ok: false, error: 'Network error, nothing was saved.'};
    } finally {
      saveBtn.disabled = false;
    }
    if (!data.ok) { showError(data.error || 'Failed to save.'); return; }

    // A status change moves the row between filters and changes the GRC risk
    // badge and the stat cards: reload. Otherwise patch the row in place.
    if (data.status !== cur.status || data.due_date === undefined
        || (accepting && acceptVal !== cur.acceptExpires)) { location.reload(); return; }
    updateRow(data, sendDue);
    modal.hide();
  }

  function slaBadge(data) {
    const ss = data.sla_status, days = escHtml(cur.slaDays);
    if (ss === 'overdue')  return `<span class="badge bg-danger">${shortSla ? '' : 'Breached '}+${escHtml(data.days_overdue)}d</span>`;
    if (ss === 'due_soon') return '<span class="badge bg-warning text-dark">Due Soon</span>';
    if (ss === 'resolved') return '<span class="badge bg-success">Met</span>';
    if (ss === 'on_track' || shortSla) return `<span class="badge bg-secondary">${days}d${shortSla ? '' : ' SLA'}</span>`;
    return '<span class="text-muted">—</span>';
  }

  function updateRow(data, dueSent) {
    const id = cur.id;
    // A reset to SLA can change the policy days (asset criticality, KEV).
    if (data.sla_days != null) cur.slaDays = String(data.sla_days);
    const row = $(`row-${id}`);
    if (row) {
      row.style.borderLeft = data.sla_status === 'overdue' ? '3px solid var(--critical)'
                           : data.sla_status === 'due_soon' ? '3px solid #b45309' : '';
    }
    const slaCell = $(`sla-${id}`);
    if (slaCell) slaCell.innerHTML = slaBadge(data);

    const dueCell = $(`due-${id}`);
    if (dueCell && !cur.fixed) {
      if (!data.due_date) {
        dueCell.textContent = '—';
      } else {
        const color = data.sla_status === 'overdue' ? 'color:#c62828;font-weight:600'
                    : data.sla_status === 'due_soon' ? 'color:#b45309;font-weight:600' : '';
        let setBy = '';
        if (data.due_date_source === 'manual') {
          if (data.due_date_set_by !== undefined) {
            // Server is authoritative: username + local "YYYY-MM-DD HH:MM".
            const title = data.due_date_set_at ? `Set ${escHtml(data.due_date_set_at)}` : 'Set manually';
            setBy = `<div class="due-set-by" style="font-size:0.65rem;color:#64748b" title="${title}">set by ${escHtml(data.due_date_set_by || 'unknown')}</div>`;
          } else {
            // Fallback for responses without the setter fields.
            const prev = dueCell.querySelector('.due-set-by');
            setBy = (!dueSent && prev) ? prev.outerHTML
              : `<div class="due-set-by" style="font-size:0.65rem;color:#64748b" title="Set just now">set by ${escHtml(modalEl.dataset.currentUser)}</div>`;
          }
        }
        // SLA policy reason (spec 03+04): subtitle for SLA dates, tooltip for manual ones.
        const reason = data.sla_reason !== undefined ? (data.sla_reason || '') : cur.slaReason;
        let reasonHtml = '', dateTitle = '';
        if (reason && data.due_date_source === 'manual') {
          dateTitle = ` title="SLA policy would give: ${escHtml(reason)}"`;
        } else if (reason) {
          reasonHtml = `<div class="sla-reason" style="font-size:0.65rem;color:#64748b" title="SLA policy: ${escHtml(reason)}">${escHtml(reason)}</div>`;
        }
        dueCell.innerHTML = `<span class="due-date"${color ? ` style="${color}"` : ''}${dateTitle}>${escHtml(data.due_date)}</span>${setBy}${reasonHtml}`;
      }
    }
    const assigneeCell = $(`assignee-${id}`);
    if (assigneeCell) {
      assigneeCell.textContent = assigneeEl.value ? assigneeEl.options[assigneeEl.selectedIndex].text : '—';
    }
    const daysCell = $(`days-${id}`);
    if (daysCell && data.days_open !== undefined) daysCell.textContent = `${data.days_open}d`;

    // Keep the button's prefill in step so reopening the modal isn't stale.
    const d = cur.btn.dataset;
    d.assignee = assigneeEl.value;
    d.due = data.due_date || '';
    d.dueSource = data.due_date_source || 'sla';
    if (data.sla_reason !== undefined) d.slaReason = data.sla_reason || '';
    d.slaDays = cur.slaDays;
    // Fix First (spec 07), when the save response carries it.
    if (data.priority !== undefined) {
      const p = data.priority || '';
      const reason = data.priority_reason || '';
      const prioCell = $(`prio-${id}`);
      if (prioCell) {
        prioCell.innerHTML = PRIORITY_STYLES[p] ? priorityBadge(p, reason)
          : '<span class="text-muted small" title="No Fix First priority: resolved, ruled out or not computed yet">—</span>';
      }
      d.priority = p;
      d.priorityReason = reason;
    }
    // The assignee may have changed, and with it who can edit the due date.
    d.canEditDue = data.can_edit_due === true ? '1' : data.can_edit_due === false ? '0' : '';
  }
})();
