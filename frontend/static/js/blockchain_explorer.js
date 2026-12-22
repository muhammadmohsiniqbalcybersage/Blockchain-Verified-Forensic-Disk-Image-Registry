(function () {
  const root = document.getElementById('bc-root');
  if (!root) return;
  const tabToken = root.getAttribute('data-tab-token') || '';
  const net = root.getAttribute('data-network') || 'ganache';
  const expectedChainId = parseInt(root.getAttribute('data-chain-id') || '1337', 10);
  const hlBlock = root.getAttribute('data-highlight-block') || '';
  const alertBox = document.getElementById('bc-alert-box');

  function showAlert(msg, isErr) {
    if (!alertBox) return;
    alertBox.textContent = msg;
    alertBox.className = 'alert-box ' + (isErr ? 'alert-error' : 'alert-success');
    alertBox.hidden = false;
  }

  // Estimate EIP-1559 Fees button
  const estBtn = document.getElementById('anchor-estimate-btn');
  if (estBtn) {
    estBtn.addEventListener('click', async () => {
      const evId = parseInt(document.getElementById('anchor-ev-select').value, 10);
      const res = await fetch(`/api/blockchain/fees?tab=${encodeURIComponent(tabToken)}&net=${encodeURIComponent(net)}&evidence_db_id=${evId}`);
      const d = await res.json();
      const box = document.getElementById('anchor-fee-box');
      if (!res.ok) { showAlert(d.error || 'Fee estimation failed.', true); return; }
      box.hidden = false;
      box.innerHTML = `<strong style="color:#22D3EE;">EIP-1559 Gas &amp; Fee Estimate (${net})</strong><br>
        Gas Limit: <strong>${d.gas_limit}</strong> &bull; Base Fee: <strong>${d.base_fee_gwei} Gwei</strong> &bull; Priority Fee: <strong>${d.max_priority_fee_gwei} Gwei</strong> &bull; Max Fee: <strong>${d.max_fee_gwei} Gwei</strong> &bull; Est. Cost: <strong>${d.estimated_cost_eth} ETH</strong>`;
    });
  }

  // MetaMask Sign & Submit (Mode A)
  const mmBtn = document.getElementById('anchor-metamask-btn');
  if (mmBtn) {
    mmBtn.addEventListener('click', async () => {
      const chk = document.getElementById('anchor-confirm-chk');
      if (!chk || !chk.checked) {
        showAlert('Please confirm authorization before signing with MetaMask.', true);
        return;
      }
      if (!window.ethereum) {
        showAlert('MetaMask extension not detected in this browser.', true);
        return;
      }
      mmBtn.disabled = true;
      try {
        const accounts = await window.ethereum.request({ method: 'eth_requestAccounts' });
        const wallet = accounts[0];
        const chainHex = '0x' + expectedChainId.toString(16);
        try {
          await window.ethereum.request({ method: 'wallet_switchEthereumChain', params: [{ chainId: chainHex }] });
        } catch (switchErr) {
          showAlert('Please switch MetaMask to Chain ID ' + expectedChainId + ' before signing.', true);
          mmBtn.disabled = false;
          return;
        }
        const evId = parseInt(document.getElementById('anchor-ev-select').value, 10);
        const prepRes = await fetch(`/api/blockchain/prepare-tx?tab=${encodeURIComponent(tabToken)}`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ evidence_db_id: evId, network: net, wallet_address: wallet }),
        });
        const prep = await prepRes.json();
        if (!prepRes.ok) { showAlert(prep.error || 'Failed to prepare MetaMask transaction.', true); mmBtn.disabled = false; return; }

        const txHash = await window.ethereum.request({ method: 'eth_sendTransaction', params: [prep.tx] });
        showAlert(`Transaction submitted (${txHash.slice(0, 14)}...). Waiting for receipt verification...`, false);
        const verRes = await fetch(`/api/blockchain/verify-tx?tab=${encodeURIComponent(tabToken)}`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ evidence_db_id: evId, network: net, tx_hash: txHash, wallet_address: wallet, signing_mode: 'metamask' }),
        });
        const ver = await verRes.json();
        if (!verRes.ok) { showAlert(ver.error || 'Receipt verification failed.', true); mmBtn.disabled = false; return; }
        const panel = document.getElementById('anchor-result-panel');
        panel.hidden = false;
        panel.innerHTML = `<h3 style="color:#10B981; margin-bottom:6px;">MetaMask Proof Confirmed on ${net}</h3>
          <div style="font-size:0.84rem;">Proof Ref: <strong>${ver.proof_ref}</strong> &bull; Block: <strong>#${ver.block_number}</strong> &bull; Gas Used: <strong>${ver.gas_used}</strong><br>
          Tx Hash: <code style="word-break:break-all;">${ver.tx_hash}</code></div>
          <div style="margin-top:10px; display:flex; gap:8px;">
            <a href="/examiner/blockchain?tab=${encodeURIComponent(tabToken)}&btab=visualizer&net=${encodeURIComponent(net)}&block=${ver.block_number}&tx=${ver.tx_hash}" class="btn ws-btn-role">View on Blockchain &rarr;</a>
            ${ver.explorer_url ? `<a href="${ver.explorer_url}" target="_blank" rel="noopener noreferrer" class="btn btn-secondary">View on Etherscan &nearr;</a>` : ''}
          </div>`;
        showAlert(`Evidence anchored via MetaMask in Block #${ver.block_number}.`, false);
      } catch (err) {
        showAlert(err && err.message ? err.message : 'MetaMask signing cancelled or failed.', true);
        mmBtn.disabled = false;
      }
    });
    if (window.ethereum && typeof window.ethereum.on === 'function') {
      window.ethereum.on('accountsChanged', (accs) => {
        const active = Array.isArray(accs) && accs.length ? accs[0] : '';
        showAlert(active ? `MetaMask account switched to ${active}.` : 'MetaMask wallet disconnected.', !active);
      });
      window.ethereum.on('chainChanged', () => {
        showAlert('MetaMask network changed. Re-verify target network before anchoring.', false);
      });
    }
  }

  // Anchor Evidence button (Mode B - Backend Registrar)
  const anchorBtn = document.getElementById('anchor-submit-btn');
  if (anchorBtn) {
    anchorBtn.addEventListener('click', async () => {
      const chk = document.getElementById('anchor-confirm-chk');
      if (!chk || !chk.checked) {
        showAlert('Please confirm authorization before submitting the transaction.', true);
        return;
      }
      anchorBtn.disabled = true;
      const evId = parseInt(document.getElementById('anchor-ev-select').value, 10);
      const res = await fetch(`/api/blockchain/anchor?tab=${encodeURIComponent(tabToken)}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ evidence_db_id: evId, network: net }),
      });
      const data = await res.json();
      if (!res.ok) {
        showAlert(data.error || 'Anchoring failed.', true);
        anchorBtn.disabled = false;
        return;
      }
      const panel = document.getElementById('anchor-result-panel');
      panel.hidden = false;
      panel.innerHTML = `<h3 style="color:#10B981; margin-bottom:6px;">Proof Confirmed on ${net}</h3>
        <div style="font-size:0.84rem;">Proof Ref: <strong>${data.proof_ref}</strong> &bull; Block: <strong>#${data.block_number}</strong> &bull; Gas Used: <strong>${data.gas_used}</strong><br>
        Tx Hash: <code style="word-break:break-all;">${data.tx_hash}</code><br>
        Commitment: <code style="word-break:break-all;">${data.commitment_hex}</code></div>
        <div style="margin-top:10px; display:flex; gap:8px;">
          <a href="/examiner/blockchain?tab=${encodeURIComponent(tabToken)}&btab=visualizer&net=${encodeURIComponent(net)}&block=${data.block_number}&tx=${data.tx_hash}" class="btn ws-btn-role">View on Blockchain &rarr;</a>
          ${data.explorer_url ? `<a href="${data.explorer_url}" target="_blank" rel="noopener noreferrer" class="btn btn-secondary">View on Etherscan &nearr;</a>` : ''}
        </div>`;
      showAlert(`Evidence anchored in Block #${data.block_number}.`, false);
    });
  }

  // Verify On-Chain buttons
  document.querySelectorAll('.bc-verify-btn').forEach(btn => {
    btn.addEventListener('click', async () => {
      const evId = parseInt(btn.getAttribute('data-ev-id'), 10);
      const res = await fetch(`/api/blockchain/verify?tab=${encodeURIComponent(tabToken)}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ evidence_db_id: evId, network: net }),
      });
      const data = await res.json();
      showAlert(`${data.result}: Block #${data.block_number || '—'} (${data.verification_ref || data.detail || ''})`, data.result !== 'Commitment Match');
    });
  });

  // Genuine 3D WebGL Blockchain Visualizer (Three.js + SVG Fallback)
  const stage = document.getElementById('bv-stage');
  const glCanvas = document.getElementById('bv-webgl-canvas');
  const overlayLayer = document.getElementById('bv-overlay-layer');
  const fallbackViewport = document.getElementById('bv-viewport');
  const fallbackTrack = document.getElementById('bv-canvas');
  const shell = document.getElementById('bc-visualizer-section');

  let loadedBlocks = [];
  let visibleBlocks = [];
  let viewMode = 'all';
  let offsetIndex = 0;
  let zoomScale = 1;
  let selectedBlockNum = hlBlock ? parseInt(hlBlock, 10) : null;

  // Three.js state
  let useWebGL = false;
  let renderer = null, scene = null, camera = null, cubesGroup = null, linksGroup = null;
  let cubeMeshes = [];
  let targetCamX = 0;
  let rafId = null;

  function visibleCountForWidth() {
    const w = stage ? stage.clientWidth : 1000;
    if (w < 640) return 1;
    if (w < 980) return 3;
    return 4;
  }

  function updateInspectionBar(block) {
    if (!block) return;
    const setTxt = (id, v) => { const el = document.getElementById(id); if (el) el.textContent = v; };
    setTxt('bvi-num', `Block #${block.number}`);
    const pill = document.getElementById('bvi-status');
    if (pill) {
      const ok = block.link_status === 'Matched' || block.link_status === 'Genesis';
      pill.textContent = block.link_status === 'Genesis' ? 'Genesis Block' : (ok ? 'Parent matched' : 'Parent mismatch');
      pill.style.borderColor = ok ? 'rgba(16,185,129,0.45)' : 'rgba(239,68,68,0.5)';
      pill.style.color = ok ? '#34D399' : '#F87171';
    }
    setTxt('bvi-hash', `${(block.hash || '').slice(0, 10)}...`);
    setTxt('bvi-parent', `${(block.parent_hash || '').slice(0, 10)}...`);
    setTxt('bvi-txs', block.tx_count ?? 0);
    setTxt('bvi-gas', Number(block.gas_used || 0).toLocaleString());
  }

  function initThree() {
    if (!glCanvas || !window.THREE) return false;
    try {
      const THREE = window.THREE;
      renderer = new THREE.WebGLRenderer({ canvas: glCanvas, antialias: true, alpha: true });
      renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
      renderer.setSize(stage.clientWidth, stage.clientHeight, false);

      scene = new THREE.Scene();
      camera = new THREE.PerspectiveCamera(40, stage.clientWidth / Math.max(1, stage.clientHeight), 0.1, 100);
      camera.position.set(0, 2.35, 7.8);
      camera.lookAt(0, 0.15, 0);

      scene.add(new THREE.AmbientLight(0x93c5fd, 0.9));
      const keyLight = new THREE.DirectionalLight(0x38bdf8, 1.3);
      keyLight.position.set(4, 8, 6);
      scene.add(keyLight);

      const grid = new THREE.GridHelper(60, 48, 0x1e3a5f, 0x0e2240);
      grid.position.y = -1.15;
      scene.add(grid);

      cubesGroup = new THREE.Group();
      linksGroup = new THREE.Group();
      scene.add(linksGroup);
      scene.add(cubesGroup);

      const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
      function animate() {
        if (document.hidden) { rafId = requestAnimationFrame(animate); return; }
        camera.position.x += (targetCamX - camera.position.x) * (reducedMotion ? 1 : 0.14);
        const targetZ = 7.8 / zoomScale;
        camera.position.z += (targetZ - camera.position.z) * (reducedMotion ? 1 : 0.14);
        camera.lookAt(camera.position.x, 0.05, 0);
        if (!reducedMotion) {
          cubeMeshes.forEach((m, idx) => {
            m.position.y = Math.sin(Date.now() * 0.0014 + idx * 0.7) * 0.04;
          });
        }
        renderer.render(scene, camera);
        projectOverlays();
        rafId = requestAnimationFrame(animate);
      }
      animate();
      return true;
    } catch (_) {
      return false;
    }
  }

  function rebuildThreeScene() {
    if (!useWebGL || !window.THREE) return;
    const THREE = window.THREE;
    while (cubesGroup.children.length) cubesGroup.remove(cubesGroup.children[0]);
    while (linksGroup.children.length) linksGroup.remove(linksGroup.children[0]);
    cubeMeshes = [];

    const spacing = 3.1;
    const outerGeo = new THREE.BoxGeometry(1.42, 1.42, 1.42);
    const innerGeo = new THREE.BoxGeometry(0.84, 0.84, 0.84);
    const edgeGeo = new THREE.EdgesGeometry(outerGeo);
    const ringGeo = new THREE.RingGeometry(0.95, 1.12, 32);

    visibleBlocks.forEach((b, i) => {
      const isSel = selectedBlockNum === b.number;
      const isMis = b.link_status === 'Mismatch';
      const x = i * spacing;

      const glassMat = new THREE.MeshPhysicalMaterial({
        color: isMis ? 0xef4444 : (isSel ? 0x22d3ee : 0x1d4ed8),
        transparent: true,
        opacity: isSel ? 0.42 : 0.28,
        roughness: 0.15,
        metalness: 0.1,
      });
      const cube = new THREE.Mesh(outerGeo, glassMat);
      cube.position.set(x, 0, 0);
      cube.rotation.set(0.18, 0.55, 0);
      cube.userData = { blockNumber: b.number, index: i };

      const edges = new THREE.LineSegments(edgeGeo, new THREE.LineBasicMaterial({ color: isMis ? 0xf87171 : (isSel ? 0x67e8f9 : 0x38bdf8) }));
      cube.add(edges);

      const core = new THREE.Mesh(innerGeo, new THREE.MeshBasicMaterial({ color: isSel ? 0x22d3ee : 0x0284c7, wireframe: true, transparent: true, opacity: 0.45 }));
      cube.add(core);

      if (isSel) {
        const ring = new THREE.Mesh(ringGeo, new THREE.MeshBasicMaterial({ color: 0x22d3ee, side: THREE.DoubleSide, transparent: true, opacity: 0.75 }));
        ring.rotation.x = -Math.PI / 2;
        ring.position.set(x, -1.05, 0);
        cubesGroup.add(ring);
      }

      cubesGroup.add(cube);
      cubeMeshes.push(cube);

      if (i > 0) {
        const prevX = (i - 1) * spacing;
        const lineColor = b.link_status === 'Mismatch' ? 0xef4444 : (b.link_status === 'Matched' ? 0x10b981 : 0xf59e0b);
        const pts = [new THREE.Vector3(prevX + 0.85, 0, 0), new THREE.Vector3(x - 0.85, 0, 0)];
        const lineGeo = new THREE.BufferGeometry().setFromPoints(pts);
        linksGroup.add(new THREE.Line(lineGeo, new THREE.LineBasicMaterial({ color: lineColor })));
      }
    });

    centerCameraOnWindow();
  }

  function centerCameraOnWindow() {
    const cap = visibleCountForWidth();
    const maxOff = Math.max(0, visibleBlocks.length - cap);
    offsetIndex = Math.max(0, Math.min(offsetIndex, maxOff));
    const spacing = 3.1;
    const centerIdx = offsetIndex + (Math.min(cap, visibleBlocks.length) - 1) / 2;
    targetCamX = Math.max(0, centerIdx * spacing);
  }

  function projectOverlays() {
    if (!overlayLayer || !camera || !stage) return;
    const w = stage.clientWidth;
    const h = stage.clientHeight;
    const latestNum = loadedBlocks.length ? Math.max(...loadedBlocks.map(b => b.number)) : null;
    const THREE = window.THREE;
    let html = '';

    cubeMeshes.forEach((m, i) => {
      const b = visibleBlocks[i];
      if (!b) return;
      const v = new THREE.Vector3(m.position.x, -1.18, 0).project(camera);
      const sx = (v.x * 0.5 + 0.5) * w;
      const sy = (-v.y * 0.5 + 0.5) * h;
      if (sx < 30 || sx > w - 30) return;

      const isSel = selectedBlockNum === b.number;
      const isLatest = b.number === latestNum;
      html += `
        <div class="bv-cube-label" data-num="${b.number}" style="left:${sx.toFixed(1)}px; top:${Math.min(h - 54, sy).toFixed(1)}px;">
          <div class="bv-cube-title">Block #${b.number}</div>
          ${isSel ? '<span class="bv-cube-badge bv-badge-selected">SELECTED</span>' : ''}
          ${isLatest && !isSel ? '<span class="bv-cube-badge bv-badge-latest">LATEST</span>' : ''}
        </div>
      `;

      if (i > 0) {
        const prevM = cubeMeshes[i - 1];
        const mid = new THREE.Vector3((prevM.position.x + m.position.x) / 2, 0, 0).project(camera);
        const mx = (mid.x * 0.5 + 0.5) * w;
        const my = (-mid.y * 0.5 + 0.5) * h;
        if (mx > 30 && mx < w - 30) {
          const mis = b.link_status === 'Mismatch';
          html += `<div class="bv-conn-check ${mis ? 'bv-conn-mismatch' : ''}" style="left:${mx.toFixed(1)}px; top:${my.toFixed(1)}px;" title="Parent Hash ${b.link_status}">${mis ? '!' : '&#10003;'}</div>`;
        }
      }
    });
    overlayLayer.innerHTML = html;
    overlayLayer.querySelectorAll('.bv-cube-label').forEach(el => {
      el.onclick = () => selectBlock(parseInt(el.getAttribute('data-num'), 10));
    });
  }

  function renderSvgFallback() {
    if (!fallbackViewport || !fallbackTrack) return;
    fallbackViewport.hidden = false;
    if (glCanvas) glCanvas.style.display = 'none';
    if (overlayLayer) overlayLayer.style.display = 'none';

    const latestNum = loadedBlocks.length ? Math.max(...loadedBlocks.map(b => b.number)) : null;
    fallbackTrack.innerHTML = '<svg class="bv-svg-layer" id="bv-svg-layer"></svg>' + visibleBlocks.map(b => {
      const isSel = selectedBlockNum === b.number;
      const isLatest = b.number === latestNum;
      return `
        <div class="bv-block-node ${isSel ? 'bv-block-selected' : ''} ${isLatest ? 'bv-block-latest' : ''}" data-num="${b.number}">
          <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:6px;">
            <strong style="color:#22D3EE;">Block #${b.number}</strong>
            <span class="status-pill ${b.link_status === 'Mismatch' ? 'status-rejected' : 'status-active'}" style="font-size:0.66rem;">${isLatest ? 'Latest' : b.link_status}</span>
          </div>
          <div style="font-family:var(--font-mono); font-size:0.71rem; color:#F8FAFC;">Hash: ${b.hash.slice(0, 12)}...</div>
          <div style="font-family:var(--font-mono); font-size:0.69rem; color:#94A3B8;">Parent: ${b.parent_hash.slice(0, 12)}...</div>
        </div>
      `;
    }).join('');
    fallbackTrack.querySelectorAll('.bv-block-node').forEach(n => {
      n.onclick = () => selectBlock(parseInt(n.getAttribute('data-num'), 10));
    });
    const step = 252;
    fallbackTrack.style.transform = `translateX(-${offsetIndex * step}px)`;
  }

  function selectBlock(num) {
    selectedBlockNum = num;
    const b = loadedBlocks.find(x => x.number === num) || visibleBlocks[visibleBlocks.length - 1];
    if (b) updateInspectionBar(b);
    if (useWebGL) rebuildThreeScene();
    else renderSvgFallback();
  }

  function renderBlocks() {
    visibleBlocks = viewMode === 'forensic'
      ? loadedBlocks.filter(b => b.evidence_proofs && b.evidence_proofs.length > 0)
      : loadedBlocks;

    const latestNum = loadedBlocks.length ? Math.max(...loadedBlocks.map(b => b.number)) : '—';
    const matched = Math.max(0, visibleBlocks.filter((b, i) => i > 0 && b.link_status === 'Matched').length);
    const totalLinks = Math.max(0, visibleBlocks.length - 1);
    const mis = visibleBlocks.filter(b => b.link_status === 'Mismatch').length;

    const setTxt = (id, v) => { const el = document.getElementById(id); if (el) el.textContent = v; };
    setTxt('bv-sum-latest', `#${latestNum}`);
    setTxt('bv-sum-loaded', visibleBlocks.length);
    setTxt('bv-sum-valid', mis === 0 ? `${matched}/${totalLinks} verified` : `${mis} mismatch`);

    if (!selectedBlockNum || !visibleBlocks.some(b => b.number === selectedBlockNum)) {
      selectedBlockNum = visibleBlocks.length ? visibleBlocks[Math.max(0, visibleBlocks.length - 2)].number : null;
    }
    const selObj = visibleBlocks.find(b => b.number === selectedBlockNum) || visibleBlocks[0];
    if (selObj) updateInspectionBar(selObj);

    if (useWebGL) rebuildThreeScene();
    else renderSvgFallback();
  }

  async function loadBlocks(startBlock, showValidation) {
    if (!stage) return;
    const t0 = performance.now();
    const limit = document.getElementById('bv-limit')?.value || 10;
    const qs = startBlock !== undefined && startBlock !== null ? `&start=${startBlock}` : '';
    const res = await fetch(`/api/blockchain/blocks?tab=${encodeURIComponent(tabToken)}&net=${encodeURIComponent(net)}&limit=${limit}${qs}`);
    const data = await res.json();
    if (!data.connected) {
      document.getElementById('bv-sum-valid').textContent = 'RPC Offline';
      return;
    }
    loadedBlocks = data.blocks || [];
    offsetIndex = Math.max(0, loadedBlocks.length - visibleCountForWidth());
    renderBlocks();

    if (showValidation) {
      const checked = Math.max(0, visibleBlocks.length - 1);
      const matched = visibleBlocks.filter((b, i) => i > 0 && b.link_status === 'Matched').length;
      const mis = visibleBlocks.filter(b => b.link_status === 'Mismatch').length;
      const dur = Math.round(performance.now() - t0);
      const banner = document.getElementById('bv-validation-banner');
      if (banner) {
        banner.hidden = false;
        banner.innerHTML = `<strong>${mis === 0 ? 'BLOCK LINK VALIDATION SUCCESSFUL — Displayed Block Links Verified' : 'PARENT LINK MISMATCH DETECTED'}</strong>
          <span>Blocks Loaded: ${visibleBlocks.length} &bull; Parent Links Checked: ${checked} &bull; Verified Links: ${matched} &bull; Mismatched Links: ${mis} (${dur} ms)</span>`;
      }
    }
  }

  async function openBlockDetail(ref) {
    const res = await fetch(`/api/blockchain/block/${encodeURIComponent(ref)}?tab=${encodeURIComponent(tabToken)}&net=${encodeURIComponent(net)}`);
    const b = await res.json();
    const panel = document.getElementById('bv-detail-panel');
    if (!panel || !res.ok) return;
    panel.hidden = false;
    document.getElementById('bvd-title').textContent = `Block #${b.number} Details (${net.toUpperCase()})`;
    document.getElementById('bvd-body').innerHTML = `
      <div class="summary-grid" style="margin-top:0; margin-bottom:12px;">
        <div><span class="summary-item-label">Block Hash</span><span class="summary-item-value" style="font-family:var(--font-mono); font-size:0.74rem; word-break:break-all;">${b.hash}</span></div>
        <div><span class="summary-item-label">Parent Hash</span><span class="summary-item-value" style="font-family:var(--font-mono); font-size:0.74rem; word-break:break-all;">${b.parent_hash}</span></div>
        <div><span class="summary-item-label">Timestamp</span><span class="summary-item-value">${b.timestamp}</span></div>
        <div><span class="summary-item-label">Gas Used / Limit</span><span class="summary-item-value">${Number(b.gas_used || 0).toLocaleString()} / ${Number(b.gas_limit || 0).toLocaleString()}</span></div>
      </div>
      <div style="display:flex; gap:8px; flex-wrap:wrap; margin-bottom:12px;">
        <button type="button" class="btn btn-ghost bv-btn-sm bvd-copy-btn" data-copy="${b.hash}">Copy Block Hash</button>
        <button type="button" class="btn btn-ghost bv-btn-sm bvd-copy-btn" data-copy="${b.parent_hash}">Copy Parent Hash</button>
        ${net === 'sepolia' ? `<a href="https://sepolia.etherscan.io/block/${b.number}" target="_blank" rel="noopener" class="btn btn-secondary bv-btn-sm">Open Etherscan &nearr;</a>` : ''}
      </div>
      <strong>Transactions (${b.transactions.length}):</strong>
      ${b.transactions.map(t => `<div style="margin-top:6px; padding:8px; background:#0A1428; border:1px solid #263A59; border-radius:6px; font-family:var(--font-mono); font-size:0.75rem; word-break:break-all;">${t.hash}${t.proof ? ` &rarr; <strong style="color:#22D3EE;">${t.proof.evidence_id} (${t.proof.case_id})</strong>` : ''}</div>`).join('') || '<div class="ws-empty-mini">No transactions in this block.</div>'}
    `;
    panel.querySelectorAll('.bvd-copy-btn').forEach(btn => {
      btn.onclick = () => navigator.clipboard?.writeText(btn.getAttribute('data-copy') || '');
    });
  }

  function setPresentationMode(active) {
    if (!shell) return;
    shell.classList.toggle('bv-presentation-mode', active);
    const bar = document.getElementById('bv-pres-bar');
    if (bar) bar.hidden = !active;
    if (useWebGL && renderer && camera) {
      renderer.setSize(stage.clientWidth, stage.clientHeight, false);
      camera.aspect = stage.clientWidth / Math.max(1, stage.clientHeight);
      camera.updateProjectionMatrix();
      centerCameraOnWindow();
    }
  }

  if (stage) {
    useWebGL = initThree();
    loadBlocks(hlBlock ? parseInt(hlBlock, 10) : null, false);

    // WebGL Raycaster click selection
    if (useWebGL && glCanvas && window.THREE) {
      const raycaster = new window.THREE.Raycaster();
      const mouse = new window.THREE.Vector2();
      glCanvas.addEventListener('click', (e) => {
        const rect = glCanvas.getBoundingClientRect();
        mouse.x = ((e.clientX - rect.left) / rect.width) * 2 - 1;
        mouse.y = -((e.clientY - rect.top) / rect.height) * 2 + 1;
        raycaster.setFromCamera(mouse, camera);
        const hits = raycaster.intersectObjects(cubeMeshes, false);
        if (hits.length > 0 && hits[0].object.userData.blockNumber !== undefined) {
          selectBlock(hits[0].object.userData.blockNumber);
        }
      });
    }

    document.getElementById('bv-mode-network')?.addEventListener('click', () => {
      viewMode = 'all';
      document.getElementById('bv-mode-network')?.classList.add('active');
      document.getElementById('bv-mode-registry')?.classList.remove('active');
      renderBlocks();
    });
    document.getElementById('bv-mode-registry')?.addEventListener('click', () => {
      viewMode = 'forensic';
      document.getElementById('bv-mode-registry')?.classList.add('active');
      document.getElementById('bv-mode-network')?.classList.remove('active');
      renderBlocks();
    });

    document.getElementById('bv-genesis')?.addEventListener('click', () => loadBlocks(9, false));
    document.getElementById('bv-latest')?.addEventListener('click', () => loadBlocks(null, false));
    document.getElementById('bv-validate')?.addEventListener('click', () => loadBlocks(null, true));
    document.getElementById('bv-limit')?.addEventListener('change', () => loadBlocks(null, false));
    document.getElementById('bvd-close-btn')?.addEventListener('click', () => { document.getElementById('bv-detail-panel').hidden = true; });
    document.getElementById('bvi-view-details-btn')?.addEventListener('click', () => {
      if (selectedBlockNum !== null) openBlockDetail(selectedBlockNum);
    });

    const stepPrev = () => { offsetIndex = Math.max(0, offsetIndex - 1); if (useWebGL) centerCameraOnWindow(); else renderSvgFallback(); };
    const stepNext = () => { offsetIndex += 1; if (useWebGL) centerCameraOnWindow(); else renderSvgFallback(); };
    document.getElementById('bv-edge-prev')?.addEventListener('click', stepPrev);
    document.getElementById('bv-edge-next')?.addEventListener('click', stepNext);
    document.getElementById('bv-pres-prev')?.addEventListener('click', stepPrev);
    document.getElementById('bv-pres-next')?.addEventListener('click', stepNext);

    document.getElementById('bv-zoom-in')?.addEventListener('click', () => { zoomScale = Math.min(1.35, +(zoomScale + 0.1).toFixed(2)); });
    document.getElementById('bv-zoom-out')?.addEventListener('click', () => { zoomScale = Math.max(0.7, +(zoomScale - 0.1).toFixed(2)); });
    document.getElementById('bv-fit-btn')?.addEventListener('click', () => { zoomScale = 1; offsetIndex = Math.max(0, visibleBlocks.length - visibleCountForWidth()); if (useWebGL) centerCameraOnWindow(); else renderSvgFallback(); });
    document.getElementById('bv-reset-view')?.addEventListener('click', () => { zoomScale = 1; offsetIndex = 0; if (useWebGL) centerCameraOnWindow(); else renderSvgFallback(); });
    document.getElementById('bv-fullscreen')?.addEventListener('click', () => setPresentationMode(true));
    document.getElementById('bv-pres-exit')?.addEventListener('click', () => setPresentationMode(false));

    document.getElementById('bv-search-btn')?.addEventListener('click', () => {
      const q = document.getElementById('bv-search').value.trim();
      if (q) openBlockDetail(q);
    });

    stage.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowLeft') stepPrev();
      else if (e.key === 'ArrowRight') stepNext();
    });
    let dragStartX = null;
    stage.addEventListener('pointerdown', (e) => { dragStartX = e.clientX; });
    stage.addEventListener('pointerup', (e) => {
      if (dragStartX === null) return;
      const dx = e.clientX - dragStartX;
      dragStartX = null;
      if (dx > 45) stepPrev();
      else if (dx < -45) stepNext();
    });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && shell?.classList.contains('bv-presentation-mode')) setPresentationMode(false);
    });
    if (window.ResizeObserver) {
      new ResizeObserver(() => {
        if (useWebGL && renderer && camera) {
          renderer.setSize(stage.clientWidth, stage.clientHeight, false);
          camera.aspect = stage.clientWidth / Math.max(1, stage.clientHeight);
          camera.updateProjectionMatrix();
          centerCameraOnWindow();
        }
      }).observe(stage);
    }
  }

  // Transaction receipt inspector
  document.querySelectorAll('.bc-tx-btn').forEach(btn => {
    btn.addEventListener('click', async () => {
      const th = btn.getAttribute('data-tx');
      const res = await fetch(`/api/blockchain/tx/${encodeURIComponent(th)}?tab=${encodeURIComponent(tabToken)}&net=${encodeURIComponent(net)}`);
      const d = await res.json();
      const panel = document.getElementById('tx-detail-panel');
      if (!panel || !res.ok) return;
      panel.hidden = false;
      panel.innerHTML = `<h3 class="ws-panel-title" style="margin-bottom:8px;">Transaction Receipt</h3>
        <div style="font-size:0.82rem; font-family:var(--font-mono); word-break:break-all;">Hash: ${d.hash}<br>Block: #${d.block_number} &bull; Status: ${d.status} &bull; Gas Used: ${d.gas_used}<br>Events: ${JSON.stringify(d.decoded_events)}</div>`;
    });
  });

  // Network Analytics bar chart
  const chart = document.getElementById('bc-analytics-bars');
  if (chart) {
    fetch(`/api/blockchain/blocks?tab=${encodeURIComponent(tabToken)}&net=${encodeURIComponent(net)}&limit=10`)
      .then(r => r.json())
      .then(d => {
        if (!d.connected || !d.blocks.length) { chart.innerHTML = '<div class="ws-empty-mini">No block data.</div>'; return; }
        const maxGas = Math.max(1, ...d.blocks.map(b => b.gas_used || 1));
        chart.innerHTML = d.blocks.map(b => {
          const h = Math.max(8, Math.round(((b.gas_used || 0) / maxGas) * 110));
          return `<div style="flex:1; display:flex; flex-direction:column; align-items:center; gap:4px;">
            <div title="Block #${b.number}: ${b.gas_used} gas, ${b.tx_count} tx" style="width:100%; height:${h}px; background:#06B6D4; border-radius:4px 4px 0 0;"></div>
            <span style="font-size:0.7rem; color:#A4B5CE;">#${b.number}</span>
          </div>`;
        }).join('');
      });
  }

  // Overview 3 Live Chart.js Graphs + Copy + Controlled Polling
  document.querySelectorAll('.ov-copy-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      const txt = btn.getAttribute('data-copy') || '';
      navigator.clipboard?.writeText(txt);
      showAlert(`Copied: ${txt}`, false);
    });
  });

  const txCanvas = document.getElementById('chart-tx-activity');
  const ancCanvas = document.getElementById('chart-ev-anchoring');
  const gasCanvas = document.getElementById('chart-gas-consumption');
  let txChart = null, ancChart = null, gasChart = null;
  let lastOverviewData = null;

  function renderGasChart(g) {
    if (!gasCanvas || !window.Chart || !g) return;
    const metric = document.getElementById('ov-gas-metric')?.value || 'gas_units';
    const vals = g[metric] || g.gas_units;
    if (gasChart) gasChart.destroy();
    gasChart = new window.Chart(gasCanvas.getContext('2d'), {
      type: 'bar',
      data: {
        labels: g.labels,
        datasets: [{
          label: metric === 'fee_eth' ? 'Tx Fee (ETH)' : (metric === 'tx_count' ? 'Tx Count' : 'Gas Units'),
          data: vals,
          backgroundColor: 'rgba(168, 121, 255, 0.72)',
          borderColor: '#A879FF',
          borderWidth: 1,
          borderRadius: 6,
        }],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: { ticks: { color: '#AABBD2', font: { size: 10 } }, grid: { display: false } },
          y: { ticks: { color: '#AABBD2', font: { size: 10 } }, grid: { color: 'rgba(38,61,88,0.4)' }, beginAtZero: true },
        },
      },
    });
  }

  async function refreshOverviewAnalytics() {
    if (!txCanvas || document.hidden) return;
    const days = document.getElementById('ov-days-filter')?.value || 30;
    const res = await fetch(`/api/blockchain/overview-analytics?tab=${encodeURIComponent(tabToken)}&net=${encodeURIComponent(net)}&days=${days}`);
    if (!res.ok) return;
    const d = await res.json();
    lastOverviewData = d;

    const setTxt = (id, v) => { const el = document.getElementById(id); if (el) el.textContent = v; };
    setTxt('ov-stat-block', d.latest_block !== null ? `#${d.latest_block}` : 'Unavailable');
    setTxt('ov-stat-onchain', d.on_chain_proofs !== null ? d.on_chain_proofs : 'Unavailable');
    setTxt('ov-stat-my', d.my_anchors);
    setTxt('ov-stat-bal', d.user_wallet?.balance_eth ? `${d.user_wallet.balance_eth} ETH` : 'Unavailable');
    setTxt('ov-stat-conf', d.confirmed_tx);
    setTxt('ov-stat-pend', d.pending_tx);
    setTxt('ov-stat-fail', d.failed_tx);
    setTxt('ov-stat-lat', d.rpc_latency_ms !== null ? `${d.rpc_latency_ms} ms` : 'Unavailable');

    if (!window.Chart) return;

    if (txChart) txChart.destroy();
    txChart = new window.Chart(txCanvas.getContext('2d'), {
      type: 'line',
      data: {
        labels: d.tx_activity.labels,
        datasets: [
          { label: 'Confirmed', data: d.tx_activity.confirmed, borderColor: '#00D9F5', backgroundColor: 'rgba(0,217,245,0.16)', fill: true, tension: 0.35 },
          { label: 'Pending', data: d.tx_activity.pending, borderColor: '#FFBD48', tension: 0.35 },
          { label: 'Failed', data: d.tx_activity.failed, borderColor: '#FF5C70', tension: 0.35 },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { labels: { color: '#AABBD2', boxWidth: 10, font: { size: 10 } } } },
        scales: {
          x: { ticks: { color: '#AABBD2', maxTicksLimit: 6, font: { size: 10 } }, grid: { color: 'rgba(38,61,88,0.3)' } },
          y: { ticks: { color: '#AABBD2', stepSize: 1, font: { size: 10 } }, grid: { color: 'rgba(38,61,88,0.4)' }, beginAtZero: true },
        },
      },
    });

    if (ancChart) ancChart.destroy();
    const ea = d.evidence_anchoring;
    ancChart = new window.Chart(ancCanvas.getContext('2d'), {
      type: 'doughnut',
      data: {
        labels: [`Anchored (${ea.anchored})`, `Pending (${ea.pending})`, `Failed (${ea.failed})`],
        datasets: [{ data: [ea.anchored, ea.pending, ea.failed], backgroundColor: ['#00D9F5', '#FFBD48', '#FF5C70'], borderWidth: 0 }],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: '64%',
        plugins: { legend: { position: 'bottom', labels: { color: '#AABBD2', boxWidth: 10, font: { size: 10 } } } },
      },
    });

    renderGasChart(d.gas_consumption);
  }

  if (txCanvas) {
    refreshOverviewAnalytics();
    document.getElementById('ov-days-filter')?.addEventListener('change', refreshOverviewAnalytics);
    document.getElementById('ov-gas-metric')?.addEventListener('change', () => {
      if (lastOverviewData) renderGasChart(lastOverviewData.gas_consumption);
    });
    setInterval(refreshOverviewAnalytics, 25000);
  }
})();
