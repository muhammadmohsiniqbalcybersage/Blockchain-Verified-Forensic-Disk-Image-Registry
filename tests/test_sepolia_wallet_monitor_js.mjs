import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';

const jsPath = path.resolve('frontend/static/js/sepolia_wallet_monitor.js');
const code = fs.readFileSync(jsPath, 'utf8');

// Minimal DOM & Browser Mock
function makeEl(id = '') {
  return {
    id,
    textContent: '',
    innerHTML: '',
    value: 'https://ethereum-sepolia-rpc.publicnode.com',
    className: '',
    disabled: false,
    href: '',
    style: { display: 'none' },
    dataset: {},
    classList: {
      _set: new Set(),
      toggle(cls, force) {
        if (force === undefined) {
          if (this._set.has(cls)) this._set.delete(cls);
          else this._set.add(cls);
        } else if (force) this._set.add(cls);
        else this._set.delete(cls);
      },
      add(cls) { this._set.add(cls); },
      remove(cls) { this._set.delete(cls); },
      contains(cls) { return this._set.has(cls); },
    },
    querySelector(sel) {
      if (sel === 'span') return this._span || (this._span = makeEl());
      return null;
    },
  };
}

const ADMIN_WALLET = '0x2222222222222222222222222222222222222222';
const OTHER_WALLET = '0x2b02BEAcF42d3796C2530100790E8f9f4AaDBd97';

function createHarness() {
  const els = new Map();
  const getEl = (id) => {
    if (!els.has(id)) els.set(id, makeEl(id));
    return els.get(id);
  };
  const checkItems = {};
  ['installed','connected','matched','sepolia','rpc','bytecode','estimated','balance','admin'].forEach((k) => {
    checkItems[k] = makeEl(`check-${k}`);
  });
  const contractCards = {};
  ['EvidenceRegistry','CustodyRegistry','DocumentRegistry'].forEach((c) => {
    contractCards[c] = makeEl(`card-${c}`);
  });

  const alerts = [];
  const listeners = {};
  let registeredWallet = ADMIN_WALLET;
  let deployedSet = new Set();
  let mockEthereum = null;

  const sandbox = {
    console,
    BigInt,
    URLSearchParams: class { constructor() {} get() { return 'tab123'; } },
    setInterval: () => 1,
    clearInterval: () => {},
    setTimeout: (fn) => { fn(); return 1; },
    navigator: { clipboard: { writeText: async () => {} } },
    document: {
      hidden: false,
      getElementById: getEl,
      querySelector: (sel) => {
        const m1 = sel.match(/\.mm-contract-opt\[data-contract="([^"]+)"\]/);
        if (m1) return contractCards[m1[1]];
        const m2 = sel.match(/#mm-checklist \.mm-check-item\[data-check="([^"]+)"\]/);
        if (m2) return checkItems[m2[1]];
        return null;
      },
    },
    fetch: async (url, opts) => {
      if (url.includes('sepolia-wallet-context')) {
        return {
          ok: true,
          json: async () => ({
            ok: true,
            administrator_authorized: true,
            admin_wallet: { display_wallet_address: registeredWallet },
            contracts: ['EvidenceRegistry', 'CustodyRegistry', 'DocumentRegistry'].map((c) => ({
              contract_name: c,
              artifact_available: true,
              deployed: deployedSet.has(c),
              contract_address: deployedSet.has(c) ? '0x1111111111111111111111111111111111111111' : '',
            })),
          }),
        };
      }
      if (url.includes('sepolia-artifact')) {
        const m = url.match(/contract=([^&]+)/);
        const cname = m ? decodeURIComponent(m[1]) : 'EvidenceRegistry';
        return {
          ok: true,
          json: async () => ({ ok: true, contractName: cname, bytecode: '0x6080604052' }),
        };
      }
      if (url.includes('sepolia-rpc-fees')) {
        return {
          ok: true,
          json: async () => ({
            ok: true,
            chain_id: 11155111,
            gas_price_wei: '2000000000',
            base_fee_wei: '1000000000',
            priority_fee_wei: '1000000000',
            max_fee_per_gas_wei: '3000000000',
          }),
        };
      }
      if (url.includes('save-deployment')) {
        const body = JSON.parse(opts.body);
        deployedSet.add(body.contract_name);
        return { ok: true, json: async () => ({ ok: true, header_badge: { tone: 'green', label: 'Sepolia • Ready' } }) };
      }
      if (url.includes('change-registered-wallet/challenge')) {
        const body = JSON.parse(opts.body);
        if (body.current_password !== 'TestAdmin!Pass#01') {
          return { ok: false, json: async () => ({ ok: false, error: 'Current password confirmation failed.' }) };
        }
        return { ok: true, json: async () => ({ ok: true, challenge_reference: 'ACHL-TEST-1', message: 'EIP-4361 replace message' }) };
      }
      if (url.includes('change-registered-wallet/verify-signature')) {
        const body = JSON.parse(opts.body);
        return { ok: true, json: async () => ({ ok: true, signature_verified: true, recovered_signer: body.wallet_address }) };
      }
      if (url.includes('change-registered-wallet/confirm')) {
        const body = JSON.parse(opts.body);
        registeredWallet = body.wallet_address;
        return { ok: true, json: async () => ({ ok: true, verified: true, wallet_address: body.wallet_address }) };
      }
      return { ok: false, json: async () => ({ ok: false }) };
    },
    ssAlert: (msg, kind) => alerts.push({ msg, kind }),
    window: null,
  };
  sandbox.window = {
    location: { search: '?tab=tab123' },
    get ethereum() { return mockEthereum; },
  };
  Object.assign(sandbox, sandbox.window);

  vm.createContext(sandbox);
  vm.runInContext(code, sandbox);
  const w = sandbox.window;

  return {
    sandbox,
    w,
    getEl,
    checkItems,
    alerts,
    deployedSet,
    setMockEthereum(cfg) {
      if (!cfg) { mockEthereum = null; return; }
      mockEthereum = {
        on(ev, fn) { listeners[ev] = fn; },
        async request({ method }) {
          if (method === 'eth_accounts') return cfg.accounts ?? [];
          if (method === 'eth_requestAccounts') return cfg.requestAccounts ?? cfg.accounts ?? [];
          if (method === 'eth_chainId') return cfg.chainId ?? '0xaa36a7';
          if (method === 'eth_getBalance') return cfg.balanceHex ?? '0x0';
          if (method === 'eth_gasPrice') return cfg.gasPriceHex ?? '0x77359400'; // 2 Gwei
          if (method === 'eth_feeHistory') return { baseFeePerGas: ['0x3b9aca00'], reward: [['0x3b9aca00']] }; // 1 Gwei
          if (method === 'eth_maxPriorityFeePerGas') return '0x3b9aca00';
          if (method === 'eth_estimateGas') {
            if (cfg.estimateError) throw new Error(cfg.estimateError);
            return cfg.estimateGasHex ?? '0x75300'; // 480000
          }
          if (method === 'personal_sign') {
            return '0x' + 'cd'.repeat(65);
          }
          if (method === 'eth_sendTransaction') {
            if (cfg.rejectTx) throw new Error('User denied transaction signature.');
            return '0x' + 'ab'.repeat(32);
          }
          if (method === 'eth_getTransactionReceipt') {
            return {
              status: '0x1',
              blockNumber: '0xbc614e',
              gasUsed: '0x75300',
              effectiveGasPrice: '0x77359400',
              contractAddress: '0x1111111111111111111111111111111111111111',
            };
          }
          return null;
        },
      };
    },
    emit(ev, payload) { if (listeners[ev]) listeners[ev](payload); },
  };
}

async function run() {
  const h = createHarness();
  const { formatWeiToEth, formatWeiToGwei } = h.w.__sepoliaWalletHelpers;

  // 0. Exact BigInt formatting
  assert.equal(formatWeiToEth(7235483269532548n, 18), '0.007235483269532548');
  assert.equal(formatWeiToGwei(2500000000n, 3), '2.5');

  // 1. MetaMask Missing (RPC still connected!)
  h.setMockEthereum(null);
  await h.w.mmRefreshWalletAndGas({ estimateAll: true });
  assert.equal(h.getEl('mm-install-status').textContent, 'MetaMask Not Installed');
  assert.equal(h.getEl('bc-deploy-sepolia-btn').disabled, true);
  assert.equal(h.checkItems.rpc.className.includes('pass'), true);
  assert.equal(h.checkItems.installed.className.includes('fail'), true);

  // 2. MetaMask Locked / Disconnected
  h.setMockEthereum({ accounts: [], chainId: '0xaa36a7' });
  await h.w.mmRefreshWalletAndGas({ estimateAll: true });
  assert.equal(h.getEl('mm-verify-status').textContent, 'Wallet Not Connected');
  assert.equal(h.getEl('bc-deploy-sepolia-btn').disabled, true);

  // 3. Connected Wallet Mismatch
  h.setMockEthereum({ accounts: [OTHER_WALLET], chainId: '0xaa36a7', balanceHex: '0xb1a2bc2ec50000' });
  await h.w.mmRefreshWalletAndGas({ estimateAll: true });
  assert.equal(h.getEl('mm-verify-status').textContent, 'Different Wallet Connected');
  assert.equal(h.checkItems.matched.className.includes('fail'), true);
  assert.equal(h.getEl('bc-deploy-sepolia-btn').disabled, true);

  // 4. Wrong Network (Mainnet 0x1)
  h.setMockEthereum({ accounts: [ADMIN_WALLET], chainId: '0x1', balanceHex: '0xb1a2bc2ec50000' });
  await h.w.mmRefreshWalletAndGas({ estimateAll: true });
  assert.equal(h.checkItems.sepolia.className.includes('fail'), true);
  assert.equal(h.getEl('bc-deploy-sepolia-btn').disabled, true);

  // 5. Zero ETH Balance on Sepolia
  h.setMockEthereum({ accounts: [ADMIN_WALLET], chainId: '0xaa36a7', balanceHex: '0x0' });
  await h.w.mmRefreshWalletAndGas({ estimateAll: true });
  assert.equal(h.getEl('mm-insufficient-banner').style.display, 'block');
  assert.equal(h.getEl('mm-readiness-badge').textContent, 'Insufficient Sepolia ETH');
  assert.equal(h.getEl('bc-deploy-sepolia-btn').disabled, true);

  // 6. Insufficient ETH Balance (0.001 ETH < 0.001728 ETH max cost at 3 Gwei * 576000 gasLimit)
  h.setMockEthereum({ accounts: [ADMIN_WALLET], chainId: '0xaa36a7', balanceHex: '0x38d7ea4c68000' });
  await h.w.mmRefreshWalletAndGas({ estimateAll: true });
  assert.equal(h.getEl('mm-insufficient-banner').style.display, 'block');
  assert.equal(h.getEl('bc-deploy-sepolia-btn').disabled, true);

  // 7. Sufficient ETH Balance (0.05 ETH) -> READY TO DEPLOY
  h.setMockEthereum({ accounts: [ADMIN_WALLET], chainId: '0xaa36a7', balanceHex: '0xb1a2bc2ec50000' });
  await h.w.mmRefreshWalletAndGas({ estimateAll: true });
  assert.equal(h.getEl('mm-verify-status').textContent, 'Registered Wallet Matched');
  assert.equal(h.getEl('mm-readiness-badge').textContent, 'READY TO DEPLOY');
  assert.equal(h.getEl('bc-deploy-sepolia-btn').disabled, false);
  assert.equal(h.getEl('mm-insufficient-banner').style.display, 'none');

  // 8. Gas Estimation Failure
  h.setMockEthereum({ accounts: [ADMIN_WALLET], chainId: '0xaa36a7', balanceHex: '0xb1a2bc2ec50000', estimateError: 'execution reverted' });
  await h.w.mmRefreshWalletAndGas({ estimateAll: true });
  assert.equal(h.getEl('mm-gas-error').style.display, 'block');
  assert.equal(h.getEl('bc-deploy-sepolia-btn').disabled, true);

  // 9. Rejected Transaction in Confirmation Modal
  h.setMockEthereum({ accounts: [ADMIN_WALLET], chainId: '0xaa36a7', balanceHex: '0xb1a2bc2ec50000', rejectTx: true });
  await h.w.mmRefreshWalletAndGas({ estimateAll: true });
  await h.w.ssDeploySepoliaMetaMask();
  assert.equal(h.getEl('mm-deploy-modal').classList.contains('open'), true);
  await h.w.mmExecuteConfirmedDeployment();
  assert.equal(h.getEl('mm-mod-error').style.display, 'block');
  assert.match(h.getEl('mm-mod-error').textContent, /User denied transaction signature/);
  assert.equal(h.deployedSet.has('EvidenceRegistry'), false);

  // 10. Successful Verified Deployment + Duplicate Prevention
  h.setMockEthereum({ accounts: [ADMIN_WALLET], chainId: '0xaa36a7', balanceHex: '0xb1a2bc2ec50000', rejectTx: false });
  await h.w.mmExecuteConfirmedDeployment();
  assert.equal(h.getEl('mm-mod-error').textContent, '');
  assert.equal(h.deployedSet.has('EvidenceRegistry'), true);
  assert.equal(h.getEl('mm-readiness-badge').textContent, 'EvidenceRegistry Deployed');
  assert.equal(h.getEl('bc-deploy-sepolia-btn').disabled, true);

  // 11. Reconnect Registered Wallet picks registered wallet when MetaMask returns multiple accounts, and Disconnect clears local session
  h.setMockEthereum({ accounts: [OTHER_WALLET, ADMIN_WALLET], chainId: '0xaa36a7', balanceHex: '0xb1a2bc2ec50000' });
  await h.w.mmRefreshWalletAndGas({ estimateAll: false });
  assert.equal(h.getEl('mm-connected-addr').textContent, ADMIN_WALLET);
  assert.equal(h.getEl('mm-verify-status').textContent, 'Registered Wallet Matched');

  await h.w.mmDisconnectWallet();
  assert.equal(h.getEl('mm-connected-addr').textContent, 'Not Connected');
  assert.equal(h.getEl('mm-registered-addr').textContent, ADMIN_WALLET);

  // 12. Change Registered Wallet workflow replaces 0x703A... with 0x2b02... (different wallet, 0 ETH)
  h.setMockEthereum({ accounts: [OTHER_WALLET], chainId: '0xaa36a7', balanceHex: '0x0' });
  await h.w.mmConnectWallet();
  assert.equal(h.getEl('mm-mismatch-banner').style.display, 'block');
  h.w.mmOpenChangeRegisteredModal();
  h.getEl('mm-creg-password').value = 'TestAdmin!Pass#01';
  h.getEl('mm-creg-confirm-cb').checked = true;
  await h.w.mmVerifyNewRegisteredWallet();
  assert.equal(h.getEl('mm-creg-submit').disabled, false);
  await h.w.mmSubmitChangeRegisteredWallet();
  assert.equal(h.getEl('mm-registered-addr').textContent, OTHER_WALLET);
  assert.equal(h.getEl('mm-mismatch-banner').style.display, 'none');
  assert.equal(h.getEl('mm-verify-status').textContent, 'Registered Wallet Matched');
  assert.equal(h.alerts[h.alerts.length - 1].msg, 'Wallet successfully verified. Insufficient Sepolia ETH for deployment.');

  console.log('ALL 12 JS SCENARIOS PASSED');
}

run().catch((e) => { console.error(e); process.exit(1); });
