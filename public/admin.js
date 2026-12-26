/* 管理员界面前端（2026-12-25）
 * 独立脚本，仅在 src/index.ts 挂载 /api/admin 且登录用户 role='admin' 时启用。
 * 通过 window.SinoAdmin.enable(me.user) 注入导航按钮，render() 渲染 view-admin。
 */
(function () {
  'use strict';

  const TABS = [
    ['overview', '总览'],
    ['users', '用户'],
    ['reviews', '内容审核'],
    ['audit', '操作审计'],
    ['subscriptions', '订阅支付'],
    ['diaries', '公开日记'],
    ['foods', '食品主数据'],
    ['identity', '身份字典'],
    ['care', '照护总览'],
    ['security', '安全设置'],
    ['export', '数据导出'],
  ];

  const ST = {
    enabled: false,
    tab: 'overview',
    admin: null,
    permissions: {},
    otpRequired: false,
    reviewType: 'foods',
    reviewStatus: 'pending',
    page: 0,
    data: null,
  };

  const esc = (v) => String(v == null ? '' : v)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');

  const call = async (path, opts = {}) => {
    try {
      return await api('/admin' + path, opts);
    } catch (e) {
      if (e.status === 403 && e.data && e.data.error === 'admin_otp_required') {
        ST.otpRequired = true;
        render();
      }
      throw e;
    }
  };

  const box = (title, body) => `<div class="card" style="margin-bottom:14px">
    <h4 style="margin:0 0 10px;font-size:15px">${esc(title)}</h4>${body}</div>`;

  const table = (cols, rows, empty = '暂无数据') => {
    if (!rows || !rows.length) return `<p class="muted">${esc(empty)}</p>`;
    const head = cols.map((c) => `<th style="text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);white-space:nowrap">${esc(c[1])}</th>`).join('');
    const body = rows.map((r) => `<tr>` + cols.map((c) => {
      const v = typeof c[0] === 'function' ? c[0](r) : r[c[0]];
      return `<td style="padding:6px 8px;border-bottom:1px solid #f0f1f3;vertical-align:top">${v == null ? '' : (typeof v === 'string' && v.startsWith('<') ? v : esc(v))}</td>`;
    }).join('') + `</tr>`).join('');
    return `<div style="overflow-x:auto"><table style="width:100%;border-collapse:collapse;font-size:12px">`
      + `<thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div>`;
  };

  const pager = (total, limit, offset) => {
    if (!total) return '';
    const prevOff = Math.max(0, offset - limit);
    const nextOff = offset + limit;
    return `<div style="display:flex;gap:8px;align-items:center;margin-top:10px;font-size:12px;color:var(--muted)">
      <span>共 ${total} 条</span>
      ${offset > 0 ? `<button class="ghost" style="padding:4px 10px" onclick="SinoAdmin.go(${prevOff})">上一页</button>` : ''}
      ${nextOff < total ? `<button class="ghost" style="padding:4px 10px" onclick="SinoAdmin.go(${nextOff})">下一页</button>` : ''}
    </div>`;
  };

  const note = (msg, ok = true) => {
    const el = document.getElementById('adm-msg');
    if (!el) return;
    el.textContent = msg;
    el.style.color = ok ? 'var(--brand)' : '#b91c1c';
    el.style.display = 'block';
  };

  const act = async (fn, label = '处理') => {
    try {
      const r = await fn();
      note(label + '成功');
      await loadTab();
      return r;
    } catch (e) {
      note(label + '失败：' + (e.data?.error || e.message || e.status), false);
      return null;
    }
  };

  /* ---------------- 各标签页渲染 ---------------- */

  async function renderOverview() {
    const d = await call('/overview');
    ST.data = d;
    const cards = [
      ['用户', d.users, `活跃 ${d.active_users} / 停用 ${d.disabled_users} / 管理员 ${d.admins}`],
      ['食品待审', d.foods_pending, `已通过 ${d.foods_approved} / 驳回 ${d.foods_rejected}`],
      ['食谱待审', d.recipes_pending, `已通过 ${d.recipes_approved} / 驳回 ${d.recipes_rejected}`],
      ['订阅', d.subscriptions_active, `已支付 ${d.payments_paid} 笔`],
      ['公开日记', d.diaries_public, `照护关系 ${d.care_active}`],
      ['审计记录', d.audit_count, '全部管理写操作留痕'],
    ];
    const grid = `<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px">`
      + cards.map((c) => `<div style="border:1px solid var(--line);border-radius:10px;padding:10px;background:var(--bg)">
        <div class="muted" style="font-size:12px">${esc(c[0])}</div>
        <div style="font-size:24px;font-weight:700;color:var(--brand)">${esc(c[1])}</div>
        <div class="muted" style="font-size:11px">${esc(c[2])}</div></div>`).join('')
      + `</div>`;
    return box('数据总览', grid);
  }

  async function renderUsers() {
    const q = encodeURIComponent(ST.q || '');
    const d = await call(`/users?q=${q}&limit=50&offset=${ST.page}`);
    ST.data = d;
    const can = ST.permissions.users;
    const body = `<div style="display:flex;gap:8px;margin-bottom:10px;flex-wrap:wrap">
      <input id="adm-u-q" placeholder="搜索昵称 / 邮箱" value="${esc(ST.q || '')}" style="flex:1;min-width:160px;padding:7px 10px;border:1px solid var(--line);border-radius:8px">
      <button class="ghost" style="padding:7px 12px" onclick="SinoAdmin.setQuery('adm-u-q','users')">搜索</button>
    </div>` + table([
      ['nickname', '昵称'], ['email', '邮箱'], ['role', '角色'], ['status', '状态'],
      ['created_at', '注册'], ['last_login_at', '最后登录'],
      ...(can ? [[(r) => {
        const dis = r.status === 'active' ? 'disabled' : 'active';
        const label = r.status === 'active' ? '停用' : '恢复';
        return `<button class="ghost" style="padding:3px 8px" onclick="SinoAdmin.userUpdate('${esc(r.id)}','status','${dis}')">${label}</button>`
          + (r.role !== 'admin' ? ` <button class="ghost" style="padding:3px 8px" onclick="SinoAdmin.userUpdate('${esc(r.id)}','role','admin')">设管理员</button>` : '');
      }, '操作']] : []),
    ], d.users, '无匹配用户') + pager(d.total, d.limit, d.offset);
    return box('用户治理', body);
  }

  async function renderReviews() {
    const d = await call(`/reviews?type=${ST.reviewType}&status=${ST.reviewStatus}&limit=50&offset=${ST.page}`);
    ST.data = d;
    const switcher = `<div style="display:flex;gap:8px;margin-bottom:10px;flex-wrap:wrap;align-items:center;font-size:12px">
      <select id="adm-rv-type" onchange="SinoAdmin.setReviews()" style="padding:6px;border:1px solid var(--line);border-radius:8px">
        <option value="foods" ${ST.reviewType === 'foods' ? 'selected' : ''}>食品</option>
        <option value="recipes" ${ST.reviewType === 'recipes' ? 'selected' : ''}>食谱</option>
      </select>
      <select id="adm-rv-status" onchange="SinoAdmin.setReviews()" style="padding:6px;border:1px solid var(--line);border-radius:8px">
        <option value="pending" ${ST.reviewStatus === 'pending' ? 'selected' : ''}>待审核</option>
        <option value="approved" ${ST.reviewStatus === 'approved' ? 'selected' : ''}>已通过</option>
        <option value="rejected" ${ST.reviewStatus === 'rejected' ? 'selected' : ''}>已驳回</option>
      </select>
    </div>`;
    const nameKey = ST.reviewType === 'foods' ? 'name' : 'title';
    const rows = d.items.map((r) => Object.assign({}, r, { _label: r[nameKey] || r.id }));
    const body = switcher + table([
      ['_label', '名称'], ['creator_name', '提交人'], ['status', '状态'],
      ['created_at', '提交时间'], ['reviewer_name', '审核人'], ['reviewed_at', '审核时间'],
      [(r) => (r.status === 'pending'
        ? `<button class="ghost" style="padding:3px 8px" onclick="SinoAdmin.decision('${esc(r.id)}','approve')">通过</button>
           <button class="ghost" style="padding:3px 8px" onclick="SinoAdmin.decision('${esc(r.id)}','reject')">驳回</button>`
        : `<button class="ghost" style="padding:3px 8px" onclick="SinoAdmin.deleteReview('${esc(r.id)}')">删除</button>`),
      '操作'],
    ], rows, '该状态下无内容') + pager(d.total, d.limit, d.offset);
    return box('食品 / 食谱审核闭环', body);
  }

  async function renderAudit() {
    const d = await call(`/audit?limit=50&offset=${ST.page}`);
    ST.data = d;
    const body = table([
      ['created_at', '时间'], ['actor_name', '操作人'], ['action', '动作'],
      ['target_type', '对象类型'], ['target_id', '对象 ID'],
      [(r) => r.detail ? `<code style="font-size:11px">${esc(String(r.detail).slice(0, 160))}</code>` : '', '详情'],
    ], d.items, '暂无审计记录') + pager(d.total, d.limit, d.offset);
    return box('操作审计', body);
  }

  async function renderSubsPayments() {
    const [subs, pays] = await Promise.all([
      call('/subscriptions?limit=30'),
      call('/payments?limit=30'),
    ]);
    const can = ST.permissions.security;
    const subBody = table([
      ['nickname', '用户'], ['plan_code', '套餐'], ['status', '状态'],
      ['started_at', '起'], ['expires_at', '止'],
      ...(can ? [[(r) => `<button class="ghost" style="padding:3px 8px" onclick="SinoAdmin.subUpdate('${esc(r.id)}','active')">激活</button>
        <button class="ghost" style="padding:3px 8px" onclick="SinoAdmin.subUpdate('${esc(r.id)}','cancelled')">取消</button>`, '操作']] : []),
    ], subs.items, '暂无订阅');
    const payBody = table([
      ['nickname', '用户'], ['plan_code', '套餐'], ['amount_cents', '金额(分)'],
      ['provider', '渠道'], ['status', '状态'], ['paid_at', '支付时间'],
    ], pays.items, '暂无支付流水');
    return box('订阅', subBody) + box('支付流水', payBody);
  }

  async function renderDiaries() {
    const d = await call(`/diaries?limit=50&offset=${ST.page}`);
    ST.data = d;
    const body = table([
      ['nickname', '用户'], ['record_date', '日期'],
      [(r) => String(r.content || '').slice(0, 80), '内容'],
      ['is_public', '公开'], ['status', '状态'],
      [(r) => `<button class="ghost" style="padding:3px 8px" onclick="SinoAdmin.diaryUpdate('${esc(r.id)}',${r.is_public === 1 ? 0 : 1})">${r.is_public === 1 ? '转私密' : '转公开'}</button>`
        + (ST.permissions.security ? ` <button class="ghost" style="padding:3px 8px" onclick="SinoAdmin.diaryDelete('${esc(r.id)}')">删除</button>` : ''), '操作'],
    ], d.items, '暂无日记') + pager(d.total, d.limit, d.offset);
    return box('公开日记治理', body);
  }

  async function renderFoods() {
    const q = encodeURIComponent(ST.fq || '');
    const d = await call(`/foods?q=${q}&limit=50&offset=${ST.page}`);
    ST.data = d;
    const body = `<div style="display:flex;gap:8px;margin-bottom:10px">
      <input id="adm-f-q" placeholder="搜索食品名称" value="${esc(ST.fq || '')}" style="flex:1;padding:7px 10px;border:1px solid var(--line);border-radius:8px">
      <button class="ghost" style="padding:7px 12px" onclick="SinoAdmin.setQuery('adm-f-q','foods')">搜索</button>
    </div>` + table([
      ['id', 'ID'], ['name', '名称'], ['category', '分类'], ['source', '来源'], ['status', '状态'],
      [(r) => `<button class="ghost" style="padding:3px 8px" onclick="SinoAdmin.foodStatus('${esc(r.id)}','${r.status === 'approved' ? 'pending' : 'approved'}')">${r.status === 'approved' ? '撤回' : '通过'}</button>`, '操作'],
    ], d.items, '暂无食品') + pager(d.total, d.limit, d.offset);
    return box('食品库主数据', body);
  }

  async function renderIdentity() {
    const d = await call('/identity-types');
    const can = ST.permissions.security;
    const body = table([
      ['code', '代码'], ['label', '名称'], ['description', '说明'], ['sort_order', '排序'],
      ...(can ? [[(r) => `<button class="ghost" style="padding:3px 8px" onclick="SinoAdmin.identityDelete('${esc(r.code)}')">删除</button>`, '操作']] : []),
    ], d.items, '暂无身份类型')
      + (can ? `<div style="display:flex;gap:6px;margin-top:12px;flex-wrap:wrap;font-size:12px">
        <input id="adm-id-code" placeholder="code" style="width:100px;padding:6px;border:1px solid var(--line);border-radius:8px">
        <input id="adm-id-label" placeholder="名称" style="width:120px;padding:6px;border:1px solid var(--line);border-radius:8px">
        <input id="adm-id-desc" placeholder="说明" style="flex:1;min-width:120px;padding:6px;border:1px solid var(--line);border-radius:8px">
        <button class="ghost" style="padding:6px 12px" onclick="SinoAdmin.identityCreate()">新增</button></div>` : '');
    return box('身份类型字典', body);
  }

  async function renderCare() {
    const [ov, rel, sat] = await Promise.all([
      call('/care/overview'), call('/care/relationships?limit=30'), call('/care/satisfaction?limit=30'),
    ]);
    const summary = `<div class="muted" style="font-size:12px;margin-bottom:10px">
      关系 ${ov.relationships}（进行中 ${ov.active} / 待确认 ${ov.pending} / 已结束 ${ov.ended}）·
      评价 ${ov.satisfaction}（已确认 ${ov.confirmed}，均分 ${ov.avg_score == null ? '—' : ov.avg_score}）·
      照护审计 ${ov.care_audit}</div>`;
    return box('照护关系与满意度（只读）', summary
      + `<h5 style="margin:8px 0">关系</h5>` + table([
        ['caregiver_name', '护理员'], ['client_name', '被护理者'], ['status', '状态'], ['started_at', '开始'], ['ended_at', '结束'],
      ], rel.items, '暂无关系')
      + `<h5 style="margin:12px 0 6px">满意度</h5>` + table([
        ['submitter_name', '提交人'], ['submitter_role', '角色'], ['score', '评分'], ['tags', '标签'], ['confirmed_at', '确认时间'],
      ], sat.items, '暂无评价'));
  }

  async function renderSecurity() {
    const d = await call('/security');
    const s = d.security || {};
    const can = ST.permissions.security;
    let body = `<div class="muted" style="font-size:12px">
      当前级别：<b>${esc(s.level || 'super')}</b> · 二次验证：<b>${s.totp_enabled ? '已开启' : '未开启'}</b></div>`;
    if (can) {
      body += `<div style="margin-top:12px;display:flex;gap:8px;flex-wrap:wrap;align-items:center;font-size:12px">
        <button class="ghost" style="padding:6px 12px" onclick="SinoAdmin.totpSetup()">生成 TOTP 密钥</button>
        <input id="adm-otp-code" placeholder="6 位验证码" inputmode="numeric" maxlength="6" style="width:120px;padding:6px;border:1px solid var(--line);border-radius:8px">
        <button class="ghost" style="padding:6px 12px" onclick="SinoAdmin.totpVerify()">验证并启用 / 登录</button>
        ${s.totp_enabled ? `<button class="ghost" style="padding:6px 12px" onclick="SinoAdmin.totpDisable()">关闭二次验证</button>` : ''}
      </div><div id="adm-totp-secret" style="margin-top:10px;font-size:12px;word-break:break-all"></div>`;
    }
    return box('管理员分级与二次验证', body);
  }

  async function renderExport() {
    const kinds = ['users', 'foods', 'subscriptions', 'payments', 'diaries', 'audit', 'identity_types', 'care_relationships'];
    const body = `<div style="display:flex;gap:8px;flex-wrap:wrap;font-size:12px">
      ${kinds.map((k) => `<button class="ghost" style="padding:6px 10px" onclick="SinoAdmin.exportCsv('${k}')">导出 ${esc(k)}</button>`).join('')}
    </div><p class="muted" style="font-size:11px;margin-top:8px">单次最多 5000 行；导出动作写入审计日志。</p>`;
    return box('数据导出（CSV）', body);
  }

  const RENDERERS = {
    overview: renderOverview, users: renderUsers, reviews: renderReviews,
    audit: renderAudit, subscriptions: renderSubsPayments, diaries: renderDiaries,
    foods: renderFoods, identity: renderIdentity, care: renderCare,
    security: renderSecurity, export: renderExport,
  };

  async function loadTab() {
    const host = document.getElementById('view-admin');
    if (!host || !ST.enabled) return;
    if (ST.otpRequired) {
      host.innerHTML = box('管理员二次验证', `<p class="muted" style="font-size:13px">已开启 TOTP 二次验证，请输入 6 位动态码解锁管理界面（有效期 30 分钟）。</p>
        <div style="display:flex;gap:8px;margin-top:10px">
          <input id="adm-unlock-code" placeholder="6 位验证码" inputmode="numeric" maxlength="6" style="padding:8px 10px;border:1px solid var(--line);border-radius:8px">
          <button class="ghost" style="padding:8px 14px" onclick="SinoAdmin.totpVerify()">解锁</button></div>`);
      return;
    }
    try {
      const html = await RENDERERS[ST.tab]();
      host.innerHTML = `<div id="adm-msg" style="display:none;font-size:12px;margin-bottom:10px"></div>
        <div style="display:flex;gap:6px;overflow-x:auto;padding-bottom:10px;margin-bottom:10px;border-bottom:1px solid var(--line)">
          ${TABS.map(([k, label]) => `<button class="ghost" style="white-space:nowrap;padding:6px 10px;background:${ST.tab === k ? 'var(--brand-soft)' : 'transparent'}" onclick="SinoAdmin.tab('${k}')">${esc(label)}</button>`).join('')}
        </div>${html}`;
    } catch (e) {
      host.innerHTML = box('加载失败', `<p class="muted">${esc(e.data?.error || e.message || String(e.status))}</p>`);
    }
  }

  window.SinoAdmin = {
    enable(user) {
      if (!user || user.role !== 'admin') return;
      if (!document.getElementById('nav-admin')) {
        const btn = document.createElement('button');
        btn.id = 'nav-admin';
        btn.dataset.view = 'admin';
        btn.innerHTML = '<span>⚙️</span>管理';
        btn.onclick = () => window.showView('admin');
        document.getElementById('nav')?.appendChild(btn);
      }
      ST.enabled = true;
      call('/me').then((d) => { ST.admin = d.admin; ST.permissions = d.permissions || {}; }).catch(() => {});
    },
    render() { return loadTab(); },
    tab(k) { ST.tab = k; ST.page = 0; return loadTab(); },
    go(offset) { ST.page = offset; return loadTab(); },
    setQuery(id, kind) {
      const v = document.getElementById(id)?.value || '';
      if (kind === 'users') { ST.q = v; ST.tab = 'users'; } else { ST.fq = v; ST.tab = 'foods'; }
      ST.page = 0; return loadTab();
    },
    setReviews() {
      ST.reviewType = document.getElementById('adm-rv-type')?.value || 'foods';
      ST.reviewStatus = document.getElementById('adm-rv-status')?.value || 'pending';
      ST.page = 0; return loadTab();
    },
    userUpdate(id, field, value) {
      return act(() => call(`/users/${encodeURIComponent(id)}`, {
        method: 'PATCH', body: { [field]: value },
      }), '用户更新');
    },
    decision(id, decision) {
      const reason = decision === 'reject'
        ? (window.prompt('请输入驳回理由') || '').trim()
        : '';
      if (decision === 'reject' && !reason) return;
      return act(() => call(`/reviews/${ST.reviewType}/${encodeURIComponent(id)}/decision`, {
        method: 'POST', body: { decision, reason },
      }), decision === 'approve' ? '审核通过' : '驳回');
    },
    deleteReview(id) {
      if (!window.confirm('确认删除该未通过内容？')) return;
      return act(() => call(`/reviews/${ST.reviewType}/${encodeURIComponent(id)}`, { method: 'DELETE' }), '删除');
    },
    subUpdate(id, status) {
      return act(() => call(`/subscriptions/${encodeURIComponent(id)}`, {
        method: 'PATCH', body: { status },
      }), '订阅更新');
    },
    diaryUpdate(id, isPublic) {
      return act(() => call(`/diaries/${encodeURIComponent(id)}`, {
        method: 'PATCH', body: { is_public: isPublic },
      }), '日记更新');
    },
    diaryDelete(id) {
      if (!window.confirm('确认删除该日记？')) return;
      return act(() => call(`/diaries/${encodeURIComponent(id)}`, { method: 'DELETE' }), '删除日记');
    },
    foodStatus(id, status) {
      return act(() => call(`/foods/${encodeURIComponent(id)}`, {
        method: 'PATCH', body: { status },
      }), '食品状态更新');
    },
    identityCreate() {
      const code = document.getElementById('adm-id-code')?.value.trim();
      const label = document.getElementById('adm-id-label')?.value.trim();
      const description = document.getElementById('adm-id-desc')?.value.trim();
      return act(() => call('/identity-types', {
        method: 'POST', body: { code, label, description },
      }), '新增身份类型');
    },
    identityDelete(code) {
      if (!window.confirm('确认删除身份类型 ' + code + '？')) return;
      return act(() => call(`/identity-types/${encodeURIComponent(code)}`, { method: 'DELETE' }), '删除身份类型');
    },
    totpSetup() {
      return act(async () => {
        const d = await call('/security/totp/setup', { method: 'POST', body: {} });
        const el = document.getElementById('adm-totp-secret');
        if (el) el.innerHTML = `请妥善保存密钥（仅显示一次）：<b>${esc(d.secret)}</b><br><span class="muted">${esc(d.otpauth_uri)}</span>`;
      }, '生成密钥');
    },
    totpVerify() {
      const el = document.getElementById('adm-otp-code') || document.getElementById('adm-unlock-code');
      const code = (el?.value || '').trim();
      return act(async () => {
        await call('/security/totp/verify', { method: 'POST', body: { code } });
        ST.otpRequired = false;
      }, '二次验证').then((r) => r ? loadTab() : null);
    },
    totpDisable() {
      const code = (document.getElementById('adm-otp-code')?.value || '').trim();
      return act(() => call('/security/totp/disable', { method: 'POST', body: { code } }), '关闭二次验证');
    },
    async exportCsv(kind) {
      try {
        const d = await call(`/export?kind=${kind}&limit=5000`);
        const csv = [d.columns.join(',')].concat(
          d.rows.map((r) => d.columns.map((c) => JSON.stringify(r[c] == null ? '' : r[c])).join(',')),
        ).join('\r\n');
        const blob = new Blob(['\ufeff' + csv], { type: 'text/csv;charset=utf-8' });
        const a = document.createElement('a');
        a.href = URL.createObjectURL(blob);
        a.download = `admin-${kind}-${new Date().toISOString().slice(0, 10)}.csv`;
        a.click();
        setTimeout(() => URL.revokeObjectURL(a.href), 1000);
        note(`已导出 ${d.count} 行`);
      } catch (e) {
        note('导出失败：' + (e.data?.error || e.message), false);
      }
    },
  };
})();
