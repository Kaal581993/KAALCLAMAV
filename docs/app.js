(() => {
  const tabs = Array.from(document.querySelectorAll('.tablist [role="tab"]'));
  const panels = Array.from(document.querySelectorAll('main [role="tabpanel"]'));

  function selectTab(tab, focusTab = false) {
    if (!tab) return;
    const targetId = tab.dataset.panel;
    for (const t of tabs) {
      const active = t === tab;
      t.setAttribute('aria-selected', String(active));
      t.toggleAttribute('focusgroupstart', active);
      t.setAttribute('tabindex', active ? '0' : '-1');
    }
    for (const p of panels) {
      const show = p.id === targetId;
      if (show) {
        p.removeAttribute('hidden');
        p.setAttribute('tabindex', '0');
      } else {
        p.hidden = 'until-found';
        p.removeAttribute('tabindex');
      }
    }
    tab.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    if (focusTab) tab.focus();
    const hash = '#' + targetId.replace(/^panel-/, '');
    if (location.hash !== hash) {
      history.replaceState(null, '', hash);
    }
  }

  tabs.forEach((tab, idx) => {
    tab.addEventListener('click', () => selectTab(tab, false));
    tab.addEventListener('keydown', (e) => {
      let next = null;
      if (e.key === 'ArrowRight') next = tabs[(idx + 1) % tabs.length];
      else if (e.key === 'ArrowLeft') next = tabs[(idx - 1 + tabs.length) % tabs.length];
      else if (e.key === 'Home') next = tabs[0];
      else if (e.key === 'End') next = tabs[tabs.length - 1];
      if (next) {
        e.preventDefault();
        selectTab(next, true);
      }
    });
  });

  // Sync tab selection when find-in-page matches inside a hidden="until-found" panel
  panels.forEach((panel) => {
    panel.addEventListener('beforematch', () => {
      const matchTab = tabs.find((t) => t.dataset.panel === panel.id);
      if (matchTab) selectTab(matchTab, false);
    });
  });

  // Support in-page jump links pointing to tab hashes
  document.querySelectorAll('[data-goto-tab]').forEach((el) => {
    el.addEventListener('click', (e) => {
      const t = tabs.find((item) => item.dataset.panel === el.dataset.gotoTab);
      if (t) {
        e.preventDefault();
        selectTab(t, true);
      }
    });
  });

  // Initial hash routing
  const initialHash = location.hash.replace('#', '');
  if (initialHash) {
    const t = tabs.find((item) => item.dataset.panel === 'panel-' + initialHash);
    if (t) selectTab(t, false);
  }

  // Copy buttons
  document.addEventListener('click', async (e) => {
    const btn = e.target.closest('.copy-btn');
    if (!btn) return;
    const box = btn.closest('.code-box');
    const code = box ? box.querySelector('code')?.textContent || '' : '';
    try {
      await navigator.clipboard.writeText(code.trim());
      const old = btn.textContent;
      btn.textContent = 'Copied';
      setTimeout(() => { btn.textContent = old; }, 1400);
    } catch {
      btn.textContent = 'Select';
    }
  });

  // Client-side Firewall Policy Builder (mirrors src/net/firewall_builder.c validation)
  const fwBackend = document.getElementById('fw-backend');
  const fwIp = document.getElementById('fw-ip');
  const fwUid = document.getElementById('fw-uid');
  const fwSsh = document.getElementById('fw-ssh');
  const fwDropOut = document.getElementById('fw-dropout');
  const fwOut = document.getElementById('fw-output');
  const fwErr = document.getElementById('fw-error');

  function validCidr(v) {
    return !v || /^[0-9a-fA-F.:/]{1,63}$/.test(v) && (v.match(/\//g) || []).length <= 1;
  }

  function renderFw() {
    if (!fwOut || !fwBackend) return;
    const backend = fwBackend.value;
    const ip = (fwIp.value || '').trim();
    const uid = (fwUid.value || '').trim();
    if (!validCidr(ip)) {
      fwErr.textContent = 'Invalid IP/CIDR — only hex digits, dots, colons, and one slash allowed.';
      return;
    }
    if (uid && (!/^\d+$/.test(uid) || Number(uid) < 1)) {
      fwErr.textContent = 'UID must be a positive integer.';
      return;
    }
    fwErr.textContent = '';

    const allowSsh = fwSsh.checked;
    const dropOut = fwDropOut.checked;
    let lines = [];

    if (backend === 'nftables') {
      lines = [
        '# KAALCLAMAV atomic nftables ruleset (isolated table: inet kaalclamav)',
        'table inet kaalclamav',
        'delete table inet kaalclamav',
        'table inet kaalclamav {',
        '  chain input {',
        '    type filter hook input priority 0; policy drop;',
        '    iifname "lo" accept',
        '    ct state established,related accept',
        '    ct state invalid drop'
      ];
      if (allowSsh) lines.push('    tcp dport 22 ct state new accept');
      if (ip) lines.push(`    ${ip.includes(':') ? 'ip6' : 'ip'} saddr ${ip} drop`);
      lines.push('  }', '  chain output {');
      lines.push(`    type filter hook output priority 0; policy ${dropOut ? 'drop' : 'accept'};`);
      lines.push('    oifname "lo" accept', '    ct state established,related accept');
      if (uid) lines.push(`    meta skuid ${uid} drop`);
      if (ip) lines.push(`    ${ip.includes(':') ? 'ip6' : 'ip'} daddr ${ip} drop`);
      if (dropOut) lines.push('    udp dport 53 accept', '    tcp dport 53 accept', '    tcp dport { 80, 443 } accept');
      lines.push('  }', '}');
    } else if (backend === 'pf') {
      lines = ['# KAALCLAMAV macOS pf anchor (com.kaalclamav)', 'pass quick on lo0 all'];
      if (allowSsh) lines.push('pass in proto tcp to any port 22 keep state');
      if (ip) lines.push(`block drop out quick to ${ip}`);
      if (uid) lines.push(`block drop out quick user ${uid}`);
      lines.push('block drop in all');
    } else if (backend === 'iptables') {
      lines = [
        '# KAALCLAMAV iptables ruleset',
        'iptables -N KAALCLAMAV_OUT 2>/dev/null || iptables -F KAALCLAMAV_OUT',
        'iptables -A KAALCLAMAV_OUT -o lo -j ACCEPT',
        'iptables -A KAALCLAMAV_OUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT'
      ];
      if (uid) lines.push(`iptables -A KAALCLAMAV_OUT -m owner --uid-owner ${uid} -j DROP`);
      if (ip && !ip.includes(':')) lines.push(`iptables -A KAALCLAMAV_OUT -d ${ip} -j DROP`);
      if (dropOut) {
        lines.push('iptables -A KAALCLAMAV_OUT -p udp --dport 53 -j ACCEPT');
        lines.push('iptables -A KAALCLAMAV_OUT -p tcp --dport 443 -j ACCEPT');
        lines.push('iptables -A KAALCLAMAV_OUT -j DROP');
      }
      lines.push('iptables -C OUTPUT -j KAALCLAMAV_OUT 2>/dev/null || iptables -I OUTPUT 1 -j KAALCLAMAV_OUT');
    } else {
      lines = [
        '# KAALCLAMAV Windows Defender Firewall (netsh advfirewall)',
        'netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound'
      ];
      if (ip) lines.push(`netsh advfirewall firewall add rule name="KAALCLAMAV_BLOCK_1" dir=out action=block remoteip=${ip}`);
    }
    fwOut.textContent = lines.join('\n');
  }

  [fwBackend, fwIp, fwUid, fwSsh, fwDropOut].forEach((el) => {
    if (el) el.addEventListener('input', renderFw);
    if (el) el.addEventListener('change', renderFw);
  });
  renderFw();
})();
