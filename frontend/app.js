/**
 * Digital Vault: Dead Man's Switch & Smart Contract Simulator
 * Native Web Crypto implementation matching the Anchor program and vault-core state machine.
 */

(function () {
  'use strict';

  const AAD_STRING = "digital-vault/v1/secret";
  const PROGRAM_ID = "7BZpgHBf4Kj4tq5xYH23MkS35YeSFvfzxySb9yzFt87Y";
  const OWNER_PUBKEY = "9k2mHQoE7p4x9n2L8kY1m4rT7sP3wQ6vX8tZ1yU5";
  const RECIPIENTS = {
    alice: "AL1CE5pKd39v7wXU8wR3d91w2KqE9vYz4sT1mNoPqRs",
    bob: "B0B89qLx4tPw2rZ1mN9pVx8qR3yU5tW2sM4nL7kJ9hF",
    mallory: "MAL10RY6wQz8tV1kL3pX9yR2mN5sT8vW4qU7jK2nH4d"
  };

  let sim = {
    virtualTime: Math.floor(Date.now() / 1000),
    timeSpeed: 1,
    lastTickRealMs: performance.now(),
    isTampered: false,
    slot: 104829112,

    vault: {
      owner: OWNER_PUBKEY,
      status: "Active", // "Active" | "PendingRelease" (Warning 1) | "Warning2" | "Released"
      warningLevel: 0,
      inactivityPeriod: 25,
      warning1Period: 15,
      warning2Period: 15,
      lastCheckIn: Math.floor(Date.now() / 1000),
      pendingSince: null,
      warning2Since: null,
      recipients: [RECIPIENTS.alice, RECIPIENTS.bob],
      password: "VaultP@ssword2026!",
      passwordSalt: null,
      passwordHash: null,
      rawSecretText: "",
      rawKeyBytes: null,
      encryptedBlob: {
        version: 1,
        nonceHex: "",
        ciphertextHex: "",
        hashHex: "",
        ciphertextBytes: 0,
        originalCiphertextHex: ""
      }
    },

    alerts: [],
    logs: []
  };

  function buf2hex(buffer) {
    return Array.from(new Uint8Array(buffer))
      .map(b => b.toString(16).padStart(2, '0'))
      .join('');
  }

  function hex2buf(hexString) {
    const bytes = new Uint8Array(hexString.length / 2);
    for (let i = 0; i < bytes.length; i++) {
      bytes[i] = parseInt(hexString.substr(i * 2, 2), 16);
    }
    return bytes.buffer;
  }

  async function sha256(dataBuffer) {
    return await crypto.subtle.digest('SHA-256', dataBuffer);
  }

  async function hashPassword(saltBytes, passwordStr) {
    const enc = new TextEncoder();
    const pwBytes = enc.encode(passwordStr);
    const combined = new Uint8Array(saltBytes.length + pwBytes.length);
    combined.set(saltBytes, 0);
    combined.set(pwBytes, saltBytes.length);
    const hashBuf = await sha256(combined.buffer);
    return buf2hex(hashBuf);
  }

  async function computeBlobHash(version, nonceBytes, ciphertextBytes) {
    const combined = new Uint8Array(1 + nonceBytes.length + ciphertextBytes.length);
    combined[0] = version;
    combined.set(nonceBytes, 1);
    combined.set(ciphertextBytes, 1 + nonceBytes.length);
    const h = await sha256(combined.buffer);
    return buf2hex(h);
  }

  async function encryptSecret(keyBytes, plaintextStr) {
    const enc = new TextEncoder();
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const aad = enc.encode(AAD_STRING);
    const key = await crypto.subtle.importKey(
      'raw',
      keyBytes,
      { name: 'AES-GCM' },
      false,
      ['encrypt']
    );

    const ciphertextBuffer = await crypto.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: nonce,
        additionalData: aad
      },
      key,
      enc.encode(plaintextStr)
    );

    const ciphertextBytes = new Uint8Array(ciphertextBuffer);
    const hashHex = await computeBlobHash(1, nonce, ciphertextBytes);

    return {
      version: 1,
      nonceHex: buf2hex(nonce),
      ciphertextHex: buf2hex(ciphertextBytes),
      hashHex: hashHex,
      ciphertextBytes: ciphertextBytes.length,
      originalCiphertextHex: buf2hex(ciphertextBytes)
    };
  }

  async function decryptSecret(keyBytes, nonceHex, ciphertextHex) {
    const enc = new TextEncoder();
    const nonce = new Uint8Array(hex2buf(nonceHex));
    const ciphertext = new Uint8Array(hex2buf(ciphertextHex));
    const aad = enc.encode(AAD_STRING);

    const key = await crypto.subtle.importKey(
      'raw',
      keyBytes,
      { name: 'AES-GCM' },
      false,
      ['decrypt']
    );

    const decryptedBuffer = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: nonce,
        additionalData: aad
      },
      key,
      ciphertext
    );

    const dec = new TextDecoder();
    return dec.decode(decryptedBuffer);
  }

  function fakeSig() {
    const b = crypto.getRandomValues(new Uint8Array(16));
    return "5Kn" + buf2hex(b);
  }

  async function initVault(isReset = false) {
    const secretText = document.getElementById('secret-payload').value.trim();
    const timeout = parseInt(document.getElementById('cfg-timeout').value, 10) || 25;
    const w1 = parseInt(document.getElementById('cfg-warning1').value, 10) || 15;
    const w2 = parseInt(document.getElementById('cfg-warning2').value, 10) || 15;
    const password = document.getElementById('cfg-password').value || "VaultP@ssword2026!";

    sim.vault.rawKeyBytes = crypto.getRandomValues(new Uint8Array(32));
    sim.vault.rawSecretText = secretText;
    sim.vault.inactivityPeriod = timeout;
    sim.vault.warning1Period = w1;
    sim.vault.warning2Period = w2;
    sim.vault.password = password;

    sim.vault.passwordSalt = crypto.getRandomValues(new Uint8Array(16));
    sim.vault.passwordHash = await hashPassword(sim.vault.passwordSalt, password);

    sim.vault.encryptedBlob = await encryptSecret(sim.vault.rawKeyBytes, secretText);
    sim.isTampered = false;

    sim.vault.status = "Active";
    sim.vault.warningLevel = 0;
    sim.vault.lastCheckIn = sim.virtualTime;
    sim.vault.pendingSince = null;
    sim.vault.warning2Since = null;
    sim.slot += 1;

    if (isReset) {
      sim.alerts = [];
      logSolanaTx("InitializeVault", "Active", `PDA account initialized at seeds ["vault", owner]`);
    } else {
      logSolanaTx("InitializeVaultWithPassword", "Active", `Re-initialized vault with on-chain hash ${sim.vault.encryptedBlob.hashHex.slice(0, 16)}...`);
    }

    render();
  }

  function logSolanaTx(instruction, resultStatus, detail) {
    const date = new Date(sim.virtualTime * 1000);
    const timeStr = date.toTimeString().split(' ')[0];
    const sig = fakeSig();
    const cu = Math.floor(18000 + Math.random() * 8000);

    const entry = {
      time: timeStr,
      msg: `[tx ${sig.slice(0, 14)}...] Program ${PROGRAM_ID.slice(0, 8)}... invoke [1] -> ix: ${instruction} | CU: ${cu} | status: ${resultStatus} (${detail})`,
      type: resultStatus.toLowerCase().includes('fail') || resultStatus.toLowerCase().includes('error') ? 'error' :
            instruction.includes('Release') ? 'release' :
            instruction.includes('Warning2') ? 'warning2' :
            instruction.includes('Warning') ? 'warning1' : 'success'
    };

    sim.logs.unshift(entry);
    if (sim.logs.length > 80) sim.logs.pop();

    const container = document.getElementById('terminal-logs');
    if (!container) return;
    container.innerHTML = sim.logs
      .map(l => `<div class="log-entry"><span class="log-clock">[${l.time}]</span> <span class="log-content ${l.type}">${escapeHtml(l.msg)}</span></div>`)
      .join('');
  }

  function escapeHtml(str) {
    return str.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  }

  function addAlert(title, message, type) {
    const date = new Date(sim.virtualTime * 1000);
    const timeStr = date.toTimeString().split(' ')[0];
    sim.alerts.unshift({ title, message, type, time: timeStr });
    if (sim.alerts.length > 20) sim.alerts.pop();
    renderAlerts();
  }

  function renderAlerts() {
    const container = document.getElementById('alerts-container');
    const badge = document.getElementById('alert-counter-badge');
    if (!container || !badge) return;

    badge.textContent = `${sim.alerts.length} Notice${sim.alerts.length === 1 ? '' : 's'}`;

    if (sim.alerts.length === 0) {
      container.innerHTML = `<div class="empty-state">No warning notices issued. Proof-of-life status is current.</div>`;
      return;
    }

    container.innerHTML = sim.alerts.map(a => `
      <div class="alert-item-row ${a.type}">
        <span class="mono" style="opacity:0.65; flex-shrink:0;">${a.time}</span>
        <div><strong>${escapeHtml(a.title)}:</strong> ${escapeHtml(a.message)}</div>
      </div>
    `).join('');
  }

  function evaluateState() {
    const v = sim.vault;
    const now = sim.virtualTime;

    if (v.status === "Active") {
      const deadline = v.lastCheckIn + v.inactivityPeriod;
      if (now >= deadline) {
        v.status = "PendingRelease";
        v.warningLevel = 1;
        v.pendingSince = now;
        sim.slot += 1;
        logSolanaTx("InitiateRelease", "Warning 1", `Inactivity timeout of ${v.inactivityPeriod}s expired`);
        addAlert(
          "Notice 1",
          `Inactivity window expired. Grace period 1 running (${v.warning1Period}s). Please submit check-in with password.`,
          "warning1"
        );
      }
    } else if (v.status === "PendingRelease") {
      const w2Deadline = v.pendingSince + v.warning1Period;
      if (now >= w2Deadline) {
        v.status = "Warning2";
        v.warningLevel = 2;
        v.warning2Since = now;
        sim.slot += 1;
        logSolanaTx("TriggerWarning2", "Warning 2", `Grace period 1 expired; final warning interval started (${v.warning2Period}s)`);
        addAlert(
          "Notice 2 (Final)",
          `Emergency final warning. Vault release imminent unless checked in within ${v.warning2Period}s.`,
          "warning2"
        );
      }
    } else if (v.status === "Warning2") {
      const releaseDeadline = v.warning2Since + v.warning2Period;
      if (now >= releaseDeadline) {
        v.status = "Released";
        v.warningLevel = 3;
        sim.slot += 1;
        logSolanaTx("FinalizeRelease", "Released", `Dead man's switch triggered; on-chain recovery authorized`);
        addAlert(
          "Protocol Release",
          `Both warning intervals elapsed without owner check-in. Recovery authorized on-chain.`,
          "warning2"
        );
      }
    }
  }

  function tick(nowMs) {
    const deltaMs = nowMs - sim.lastTickRealMs;
    sim.lastTickRealMs = nowMs;

    if (sim.timeSpeed > 0 && deltaMs > 0) {
      const simDeltaSec = (deltaMs / 1000) * sim.timeSpeed;
      sim.virtualTime += simDeltaSec;
      evaluateState();
      render();
    }

    requestAnimationFrame(tick);
  }

  function render() {
    const v = sim.vault;
    const now = Math.floor(sim.virtualTime);
    const date = new Date(now * 1000);

    const clockEl = document.getElementById('virtual-clock');
    if (clockEl) clockEl.textContent = date.toLocaleTimeString() + ` (T+${Math.floor(now - v.lastCheckIn)}s)`;

    const slotEl = document.getElementById('header-slot');
    if (slotEl) slotEl.textContent = sim.slot.toLocaleString();

    const statusPill = document.getElementById('header-status-pill');
    if (statusPill) {
      statusPill.textContent = v.status === 'PendingRelease' ? 'WARNING 1' :
                               v.status === 'Warning2' ? 'WARNING 2' :
                               v.status === 'Released' ? 'RELEASED' : 'ACTIVE';
      statusPill.className = `status-chip ${v.status.toLowerCase()}`;
    }

    const stepActive = document.getElementById('step-active');
    const stepW1 = document.getElementById('step-w1');
    const stepW2 = document.getElementById('step-w2');
    const stepRel = document.getElementById('step-rel');

    stepActive.className = `step-card ${v.status === 'Active' ? 'is-active highlight-green' : ''}`;
    stepW1.className = `step-card ${v.status === 'PendingRelease' ? 'is-active highlight-amber' : ''}`;
    stepW2.className = `step-card ${v.status === 'Warning2' ? 'is-active highlight-red' : ''}`;
    stepRel.className = `step-card ${v.status === 'Released' ? 'is-active highlight-purple' : ''}`;

    const fillActive = document.getElementById('fill-active');
    const fillW1 = document.getElementById('fill-w1');
    const fillW2 = document.getElementById('fill-w2');
    const fillRel = document.getElementById('fill-rel');

    const metricW1 = document.getElementById('metric-w1-countdown');
    const metricW2 = document.getElementById('metric-w2-countdown');
    const metricRel = document.getElementById('metric-rel-countdown');
    const metricAccess = document.getElementById('metric-access-state');

    if (v.status === 'Active') {
      const remain = Math.max(0, Math.ceil(v.lastCheckIn + v.inactivityPeriod - now));
      metricW1.textContent = `${remain}s remaining`;
      const pct = Math.min(100, Math.max(0, ((now - v.lastCheckIn) / v.inactivityPeriod) * 100));
      fillActive.style.width = `${pct}%`;
      fillActive.style.background = pct > 80 ? 'var(--accent-warning)' : 'var(--accent-success)';
    } else {
      metricW1.textContent = `Expired`;
      fillActive.style.width = `100%`;
      fillActive.style.background = 'var(--accent-warning)';
    }

    if (v.status === 'PendingRelease') {
      const remain = Math.max(0, Math.ceil(v.pendingSince + v.warning1Period - now));
      metricW2.textContent = `${remain}s remaining`;
      const pct = Math.min(100, Math.max(0, ((now - v.pendingSince) / v.warning1Period) * 100));
      fillW1.style.width = `${pct}%`;
      fillW1.style.background = 'var(--accent-warning)';
    } else if (v.status === 'Warning2' || v.status === 'Released') {
      metricW2.textContent = `Elapsed`;
      fillW1.style.width = `100%`;
      fillW1.style.background = 'var(--accent-warning)';
    } else {
      metricW2.textContent = `--`;
      fillW1.style.width = `0%`;
    }

    if (v.status === 'Warning2') {
      const remain = Math.max(0, Math.ceil(v.warning2Since + v.warning2Period - now));
      metricRel.textContent = `${remain}s remaining`;
      const pct = Math.min(100, Math.max(0, ((now - v.warning2Since) / v.warning2Period) * 100));
      fillW2.style.width = `${pct}%`;
      fillW2.style.background = 'var(--accent-danger)';
    } else if (v.status === 'Released') {
      metricRel.textContent = `Elapsed`;
      fillW2.style.width = `100%`;
      fillW2.style.background = 'var(--accent-danger)';
    } else {
      metricRel.textContent = `--`;
      fillW2.style.width = `0%`;
    }

    if (v.status === 'Released') {
      metricAccess.textContent = 'UNLOCKED';
      metricAccess.style.color = 'var(--accent-purple)';
      fillRel.style.width = '100%';
      fillRel.style.background = 'var(--accent-purple)';
    } else {
      metricAccess.textContent = 'LOCKED';
      metricAccess.style.color = 'var(--text-muted)';
      fillRel.style.width = '0%';
    }

    const btnCancel = document.getElementById('btn-cancel-release');
    if (btnCancel) {
      btnCancel.disabled = (v.status === 'Active' || v.status === 'Released');
    }

    const btnClaim = document.getElementById('btn-claim-secret');
    if (btnClaim) {
      btnClaim.disabled = (v.status !== 'Released');
    }

    const chainStatus = document.getElementById('contract-badge-status');
    const chainWarnings = document.getElementById('chain-warning-count');
    const chainCheckIn = document.getElementById('chain-last-checkin');

    if (chainStatus) {
      chainStatus.textContent = v.status;
    }

    if (chainWarnings) {
      chainWarnings.textContent = `${v.warningLevel} / 2 Warnings`;
    }

    if (chainCheckIn) {
      const d = Math.floor(now - v.lastCheckIn);
      chainCheckIn.textContent = `${d}s ago`;
    }

    const metaSha = document.getElementById('meta-sha256');
    const metaNonce = document.getElementById('meta-nonce');
    const metaBytes = document.getElementById('meta-bytes');
    if (metaSha && v.encryptedBlob) {
      metaSha.textContent = v.encryptedBlob.hashHex;
      metaNonce.textContent = v.encryptedBlob.nonceHex;
      metaBytes.textContent = `${v.encryptedBlob.ciphertextBytes} bytes`;
    }

    const tamperBadge = document.getElementById('tamper-status');
    if (tamperBadge) {
      if (sim.isTampered) {
        tamperBadge.textContent = "CORRUPTED (Hash Mismatch)";
        tamperBadge.className = "tamper-badge corrupted";
      } else {
        tamperBadge.textContent = "INTEGRITY VERIFIED";
        tamperBadge.className = "tamper-badge clean";
      }
    }
  }

  async function handleCheckIn(e) {
    e.preventDefault();
    const pwInput = document.getElementById('check-in-password');
    const enteredPw = pwInput.value;

    if (!enteredPw) {
      showFeedback("Authentication password required.", "error");
      return;
    }

    const enteredHash = await hashPassword(sim.vault.passwordSalt, enteredPw);

    if (enteredHash === sim.vault.passwordHash) {
      const previousStatus = sim.vault.status;
      sim.vault.lastCheckIn = sim.virtualTime;
      sim.vault.status = "Active";
      sim.vault.warningLevel = 0;
      sim.vault.pendingSince = null;
      sim.vault.warning2Since = null;
      sim.slot += 1;

      showFeedback("Proof-of-life authenticated. Dead man's switch timer reset.", "success");
      logSolanaTx("CheckInWithPassword", "Success", `Status reset to Active from ${previousStatus}`);

      document.getElementById('decrypted-box').classList.add('hidden');
      render();
    } else {
      showFeedback("AUTHENTICATION REJECTED: Salted SHA-256 hash mismatch.", "error");
      logSolanaTx("CheckInWithPassword", "Failed", "0x177f InvalidPassword hash check rejected");
    }
  }

  function showFeedback(msg, type) {
    const feedback = document.getElementById('check-in-feedback');
    if (!feedback) return;
    feedback.textContent = msg;
    feedback.className = `notification-banner ${type}`;
    setTimeout(() => {
      if (type === 'success') {
        feedback.style.display = 'none';
      }
    }, 4000);
  }

  function handleCancelRelease() {
    if (sim.vault.status === "PendingRelease" || sim.vault.status === "Warning2") {
      const prev = sim.vault.status;
      sim.vault.status = "Active";
      sim.vault.warningLevel = 0;
      sim.vault.pendingSince = null;
      sim.vault.warning2Since = null;
      sim.vault.lastCheckIn = sim.virtualTime;
      sim.slot += 1;

      showFeedback("Pending release aborted by owner. Timer reset.", "success");
      logSolanaTx("CancelRelease", "Success", `Owner cancelled ${prev}`);
      render();
    }
  }

  async function handleClaimSecret() {
    const callerPersona = document.getElementById('select-caller').value;
    const callerPubkey = RECIPIENTS[callerPersona];
    const decBox = document.getElementById('decrypted-box');
    const errBox = document.getElementById('claim-error-box');
    const errMsg = document.getElementById('claim-error-msg');
    const decText = document.getElementById('decrypted-plaintext');

    decBox.classList.add('hidden');
    errBox.classList.add('hidden');

    if (sim.vault.status !== "Released") {
      errMsg.textContent = `Access Denied: Smart contract release has not been finalized (Status: ${sim.vault.status}).`;
      errBox.classList.remove('hidden');
      logSolanaTx("Recover", "Denied", "NotReleased");
      return;
    }

    if (!sim.vault.recipients.includes(callerPubkey)) {
      errMsg.textContent = `Access Denied: Caller ${callerPersona} is not in the contract's recipient allowlist.`;
      errBox.classList.remove('hidden');
      logSolanaTx("Recover", "Denied", "NotRecipient allowlist check failed");
      return;
    }

    const currentCiphertext = sim.vault.encryptedBlob.ciphertextHex;
    const nonceBytes = new Uint8Array(hex2buf(sim.vault.encryptedBlob.nonceHex));
    const ctBytes = new Uint8Array(hex2buf(currentCiphertext));
    const actualHash = await computeBlobHash(1, nonceBytes, ctBytes);

    if (actualHash !== sim.vault.encryptedBlob.hashHex) {
      errMsg.textContent = `INTEGRITY VIOLATION: Local ciphertext hash (${actualHash.slice(0, 16)}...) does not match on-chain reference (${sim.vault.encryptedBlob.hashHex.slice(0, 16)}...)!`;
      errBox.classList.remove('hidden');
      logSolanaTx("Recover", "Failed", "Ciphertext hash does not match on-chain anchor");
      return;
    }

    try {
      const plaintext = await decryptSecret(
        sim.vault.rawKeyBytes,
        sim.vault.encryptedBlob.nonceHex,
        sim.vault.encryptedBlob.ciphertextHex
      );

      decText.textContent = plaintext;
      decBox.classList.remove('hidden');
      logSolanaTx("Recover", "Success", `${callerPersona} decrypted payload with verified AEAD tag`);
    } catch (err) {
      errMsg.textContent = `Decryption Failed: AES-256-GCM authentication tag rejected (${err.message}).`;
      errBox.classList.remove('hidden');
      logSolanaTx("Recover", "Failed", "AEAD tag verification failure");
    }
  }

  function handleToggleTamper() {
    sim.isTampered = !sim.isTampered;
    if (sim.isTampered) {
      const orig = sim.vault.encryptedBlob.originalCiphertextHex;
      const flipped = (orig[0] === 'a') ? 'b' + orig.substring(1) : 'a' + orig.substring(1);
      sim.vault.encryptedBlob.ciphertextHex = flipped;
      logSolanaTx("SimulateTamper", "Simulated", "Flipped ciphertext byte on disk (.vault-data/vault.enc.json)");
    } else {
      sim.vault.encryptedBlob.ciphertextHex = sim.vault.encryptedBlob.originalCiphertextHex;
      logSolanaTx("RestoreTamper", "Clean", "Restored verified ciphertext");
    }
    render();
  }

  function setupEvents() {
    document.getElementById('form-check-in').addEventListener('submit', handleCheckIn);
    document.getElementById('btn-cancel-release').addEventListener('click', handleCancelRelease);

    document.getElementById('toggle-pw-visibility').addEventListener('click', () => {
      const inp = document.getElementById('check-in-password');
      inp.type = inp.type === 'password' ? 'text' : 'password';
    });

    document.querySelectorAll('.seg-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.seg-btn').forEach(b => b.classList.remove('active'));
        btn.classList.add('active');
        const speed = parseInt(btn.dataset.speed, 10);
        sim.timeSpeed = speed;
        logSolanaTx("EngineSpeed", "Updated", `Speed set to ${speed}x`);
      });
    });

    document.querySelectorAll('.step-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        const secs = parseInt(btn.dataset.warp, 10);
        sim.virtualTime += secs;
        evaluateState();
        render();
        logSolanaTx("WarpTime", "Updated", `+${secs}s clock advancement`);
      });
    });

    document.getElementById('jump-warning1').addEventListener('click', () => {
      sim.virtualTime = sim.vault.lastCheckIn + sim.vault.inactivityPeriod + 1;
      evaluateState();
      render();
    });

    document.getElementById('jump-warning2').addEventListener('click', () => {
      if (sim.vault.status === 'Active') {
        sim.vault.status = 'PendingRelease';
        sim.vault.warningLevel = 1;
        sim.vault.pendingSince = sim.virtualTime;
      }
      sim.virtualTime = (sim.vault.pendingSince || sim.virtualTime) + sim.vault.warning1Period + 1;
      evaluateState();
      render();
    });

    document.getElementById('jump-release').addEventListener('click', () => {
      if (sim.vault.status === 'Active') {
        sim.vault.status = 'PendingRelease';
        sim.vault.warningLevel = 1;
        sim.vault.pendingSince = sim.virtualTime;
      }
      if (sim.vault.status === 'PendingRelease') {
        sim.vault.status = 'Warning2';
        sim.vault.warningLevel = 2;
        sim.vault.warning2Since = sim.virtualTime;
      }
      sim.virtualTime = (sim.vault.warning2Since || sim.virtualTime) + sim.vault.warning2Period + 1;
      evaluateState();
      render();
    });

    document.getElementById('btn-trigger-w1-manual').addEventListener('click', () => {
      if (sim.virtualTime < sim.vault.lastCheckIn + sim.vault.inactivityPeriod) {
        alert("Inactivity period has not elapsed yet on the cluster clock.");
        return;
      }
      sim.vault.status = 'PendingRelease';
      sim.vault.warningLevel = 1;
      sim.vault.pendingSince = sim.virtualTime;
      logSolanaTx("InitiateRelease", "Warning 1", "Manual recipient instruction submitted");
      addAlert("Notice 1", "Manual recipient instruction submitted after inactivity deadline passed.", "warning1");
      render();
    });

    document.getElementById('btn-trigger-w2-manual').addEventListener('click', () => {
      if (sim.vault.status !== 'PendingRelease') {
        alert("Vault is not in Warning 1 state.");
        return;
      }
      if (sim.virtualTime < sim.vault.pendingSince + sim.vault.warning1Period) {
        alert("Warning 1 grace period has not elapsed yet.");
        return;
      }
      sim.vault.status = 'Warning2';
      sim.vault.warningLevel = 2;
      sim.vault.warning2Since = sim.virtualTime;
      logSolanaTx("TriggerWarning2", "Warning 2", "Manual recipient escalation submitted");
      addAlert("Notice 2 (Final)", "Recipient submitted TriggerWarning2 on-chain.", "warning2");
      render();
    });

    document.getElementById('btn-reinit-vault').addEventListener('click', () => initVault(false));
    document.getElementById('btn-toggle-tamper').addEventListener('click', handleToggleTamper);
    document.getElementById('btn-claim-secret').addEventListener('click', handleClaimSecret);

    document.getElementById('toggle-config-view').addEventListener('click', () => {
      const body = document.getElementById('config-body');
      const btn = document.getElementById('toggle-config-view');
      if (body.style.display === 'none') {
        body.style.display = 'flex';
        btn.textContent = 'Hide ▴';
      } else {
        body.style.display = 'none';
        btn.textContent = 'Configure ▾';
      }
    });

    document.getElementById('btn-reset-sim').addEventListener('click', () => {
      sim.virtualTime = Math.floor(Date.now() / 1000);
      initVault(true);
    });

    document.getElementById('btn-clear-logs').addEventListener('click', () => {
      sim.logs = [];
      document.getElementById('terminal-logs').innerHTML = '';
    });
  }

  window.addEventListener('DOMContentLoaded', async () => {
    setupEvents();
    await initVault(true);
    requestAnimationFrame(tick);
  });
})();
