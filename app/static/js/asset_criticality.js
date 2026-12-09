// Asset criticality select on the Asset Inventory (templates/assets/index.html),
// spec 03+04. POST /assets/<id>/criticality {criticality} ->
// {ok, criticality, recomputed} (recomputed = tickets whose due date changed).
// Output goes through textContent only.
(function () {
  document.addEventListener('change', async e => {
    const sel = e.target.closest('select.crit-select');
    if (!sel) return;
    const id = sel.dataset.assetId;
    const prev = sel.dataset.current;
    const status = document.getElementById(`crit-status-${id}`);
    const say = (msg, color) => { if (status) { status.style.color = color; status.textContent = msg; } };

    const fd = new FormData();
    fd.append('criticality', sel.value);
    sel.disabled = true;
    say('Saving…', '#64748b');
    let data;
    try {
      const res = await fetch(`/assets/${encodeURIComponent(id)}/criticality`, {method: 'POST', body: fd});
      try { data = await res.json(); } catch (_) { data = {ok: false, error: `Save failed (HTTP ${res.status}).`}; }
    } catch (_) {
      data = {ok: false, error: 'Network error, nothing was saved.'};
    } finally {
      sel.disabled = false;
    }
    if (!data.ok) {
      sel.value = prev;
      say(data.error || 'Failed to save.', '#c62828');
      return;
    }
    sel.value = data.criticality || sel.value;
    sel.dataset.current = sel.value;
    const n = data.recomputed;
    say(typeof n === 'number'
        ? (n === 0 ? 'Saved' : `Saved, ${n} due date${n === 1 ? '' : 's'} updated`)
        : 'Saved', '#15803d');
  });
})();
