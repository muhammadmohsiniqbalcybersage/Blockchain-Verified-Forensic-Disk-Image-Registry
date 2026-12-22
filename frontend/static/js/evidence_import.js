(function () {
  const form = document.getElementById('ewiz-form');
  if (!form) return;

  const tabToken = form.getAttribute('data-tab-token') || '';
  const panes = document.querySelectorAll('.ewiz-pane');
  const inds = document.querySelectorAll('[data-ewiz-ind]');
  const errBox = document.getElementById('ewiz-error');
  const prevBtn = document.getElementById('ewiz-prev');
  const nextBtn = document.getElementById('ewiz-next');
  const subBtn = document.getElementById('ewiz-submit');
  const caseSel = document.getElementById('ewiz-case');
  const reqSel = document.getElementById('ewiz-req');
  const fileInput = document.getElementById('ewiz-file-input');
  const dropZone = document.getElementById('ewiz-dropzone');
  const browseBtn = document.getElementById('ewiz-browse-btn');
  const clearBtn = document.getElementById('ewiz-clear-file');
  const fileInfoBox = document.getElementById('ewiz-file-info');

  let step = 1;
  let selectedFiles = [];
  let activeJobRef = null;
  let importCancelled = false;

  function showErr(msg) {
    if (!msg) { errBox.hidden = true; errBox.textContent = ''; return; }
    errBox.textContent = msg;
    errBox.hidden = false;
  }

  function filterRequests() {
    if (!caseSel || !reqSel) return;
    const cid = caseSel.value;
    let firstVis = null;
    Array.from(reqSel.options).forEach(function (opt) {
      const ok = opt.getAttribute('data-case-id') === cid;
      opt.hidden = !ok;
      if (ok && !firstVis) firstVis = opt;
    });
    if (firstVis) reqSel.value = firstVis.value;
    else reqSel.value = '';
  }

  if (caseSel) {
    caseSel.addEventListener('change', filterRequests);
    filterRequests();
  }

  function handleFiles(fileList) {
    selectedFiles = Array.from(fileList || []);
    if (!selectedFiles.length) {
      fileInfoBox.hidden = true;
      return;
    }
    const total = selectedFiles.reduce((a, f) => a + f.size, 0);
    document.getElementById('ewiz-fname').textContent = selectedFiles.map(f => f.name).join(', ');
    document.getElementById('ewiz-fmeta').textContent = `${selectedFiles.length} file(s) • ${total.toLocaleString()} bytes • Preliminary local selection`;
    fileInfoBox.hidden = false;
    const lblInput = document.getElementById('ewiz-label');
    if (lblInput && !lblInput.value) lblInput.value = selectedFiles[0].name;
    showErr('');
  }

  if (browseBtn) browseBtn.addEventListener('click', () => fileInput.click());
  if (fileInput) fileInput.addEventListener('change', () => handleFiles(fileInput.files));
  if (clearBtn) clearBtn.addEventListener('click', () => { fileInput.value = ''; handleFiles([]); });
  if (dropZone) {
    dropZone.addEventListener('dragover', e => { e.preventDefault(); dropZone.style.borderColor = '#22D3EE'; });
    dropZone.addEventListener('dragleave', () => { dropZone.style.borderColor = '#263A59'; });
    dropZone.addEventListener('drop', e => { e.preventDefault(); dropZone.style.borderColor = '#263A59'; handleFiles(e.dataTransfer.files); });
  }

  function sync() {
    panes.forEach(p => { p.hidden = parseInt(p.getAttribute('data-epane'), 10) !== step; });
    inds.forEach(el => {
      const n = parseInt(el.getAttribute('data-ewiz-ind'), 10);
      el.className = 'step-segment ' + (n < step ? 'is-completed' : (n === step ? 'is-current' : 'is-upcoming'));
    });
    prevBtn.hidden = step === 1;
    nextBtn.hidden = step === 4;
    subBtn.hidden = step !== 4;
    if (step === 4) {
      document.getElementById('ewiz-rev-case').textContent = caseSel.options[caseSel.selectedIndex]?.text || '—';
      document.getElementById('ewiz-rev-file').textContent = selectedFiles.map(f => f.name).join(', ') || '—';
      document.getElementById('ewiz-rev-label').textContent = document.getElementById('ewiz-label').value || '—';
    }
  }

  nextBtn.addEventListener('click', () => {
    showErr('');
    if (step === 1 && (!caseSel.value || !reqSel.value)) {
      showErr('Select an assigned case and an accepted examination request.');
      return;
    }
    if (step === 2 && !selectedFiles.length) {
      showErr('Select a .E01 or .DD forensic disk image file before continuing.');
      return;
    }
    if (step === 3 && (!document.getElementById('ewiz-label').value.trim() || !document.getElementById('ewiz-desc').value.trim())) {
      showErr('Evidence Label and Evidence Description are required.');
      return;
    }
    if (step < 4) { step++; sync(); }
  });

  prevBtn.addEventListener('click', () => { showErr(''); if (step > 1) { step--; sync(); } });

  document.getElementById('ewiz-cancel-import').addEventListener('click', async () => {
    importCancelled = true;
    if (activeJobRef) {
      await fetch(`/api/examiner/evidence/import/${activeJobRef}/cancel?tab=${encodeURIComponent(tabToken)}`, { method: 'POST' });
    }
    showErr('Import cancelled. No evidence record was created.');
    subBtn.disabled = false;
  });

  subBtn.addEventListener('click', async () => {
    showErr('');
    if (!document.getElementById('ewiz-confirm-chk').checked) {
      showErr('Please confirm authorization and evidence preservation before registering.');
      return;
    }
    importCancelled = false;
    subBtn.disabled = true;

    const totalBytes = selectedFiles.reduce((a, f) => a + f.size, 0);
    const meta = {
      evidence_label: document.getElementById('ewiz-label').value.trim(),
      device_type: document.getElementById('ewiz-devtype').value,
      model: document.getElementById('ewiz-model').value.trim(),
      serial_number: document.getElementById('ewiz-serial').value.trim(),
      acquired_by: document.getElementById('ewiz-acquiredby').value.trim(),
      acquisition_tool: document.getElementById('ewiz-tool').value.trim(),
      description: document.getElementById('ewiz-desc').value.trim(),
    };

    try {
      const startRes = await fetch(`/api/examiner/evidence/import/start?tab=${encodeURIComponent(tabToken)}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          case_db_id: parseInt(caseSel.value, 10),
          examination_request_id: parseInt(reqSel.value, 10),
          storage_mode: 'MANAGED_LOCAL_IMPORT',
          filenames: selectedFiles.map(f => f.name),
          total_bytes: totalBytes,
          metadata: meta,
        }),
      });
      const startData = await startRes.json();
      if (!startRes.ok) throw new Error(startData.error || 'Failed to start import.');

      activeJobRef = startData.job_ref;
      const progPanel = document.getElementById('ewiz-progress-panel');
      const progBar = document.getElementById('ewiz-prog-bar');
      const progPct = document.getElementById('ewiz-prog-pct');
      const progBytes = document.getElementById('ewiz-prog-bytes');
      const progTitle = document.getElementById('ewiz-prog-title');
      progPanel.hidden = false;
      progTitle.textContent = `Importing ${selectedFiles[0].name}...`;

      const CHUNK_SIZE = 2 * 1024 * 1024;
      for (let idx = 0; idx < selectedFiles.length; idx++) {
        const file = selectedFiles[idx];
        let offset = 0;
        while (offset < file.size) {
          if (importCancelled) return;
          const slice = file.slice(offset, offset + CHUNK_SIZE);
          const fd = new FormData();
          fd.append('segment_index', String(idx + 1));
          fd.append('offset', String(offset));
          fd.append('chunk', slice, file.name);
          const cRes = await fetch(`/api/examiner/evidence/import/${activeJobRef}/chunk?tab=${encodeURIComponent(tabToken)}`, { method: 'POST', body: fd });
          const cData = await cRes.json();
          if (!cRes.ok) throw new Error(cData.error || 'Chunk upload failed.');
          offset += slice.size;
          progBar.style.width = `${cData.percent}%`;
          progPct.textContent = `${cData.percent}%`;
          progBytes.textContent = `${cData.processed_bytes.toLocaleString()} / ${cData.total_bytes.toLocaleString()} bytes`;
        }
      }

      if (importCancelled) return;
      progTitle.textContent = 'Validating forensic container & finalizing protected storage...';
      const finRes = await fetch(`/api/examiner/evidence/import/${activeJobRef}/finalize?tab=${encodeURIComponent(tabToken)}`, { method: 'POST' });
      const finData = await finRes.json();
      if (!finRes.ok) throw new Error(finData.error || 'Validation failed.');

      progTitle.textContent = 'Registration Completed';
      document.getElementById('ewiz-nav-bar').hidden = true;
      const succPanel = document.getElementById('ewiz-success-panel');
      document.getElementById('ewiz-success-meta').textContent = `Evidence ID: ${finData.evidence_id} • Case: ${finData.case_id} • Size: ${finData.file_size_bytes.toLocaleString()} bytes • Scope: ${finData.hashing_scope} • Hash Status: Pending • Blockchain: Unanchored`;
      document.getElementById('ewiz-view-ev-link').href = `/examiner/evidence/${finData.evidence_id}?tab=${encodeURIComponent(tabToken)}`;
      succPanel.hidden = false;
    } catch (err) {
      showErr(err.message || 'Evidence import failed.');
      subBtn.disabled = false;
    }
  });

  sync();
})();
