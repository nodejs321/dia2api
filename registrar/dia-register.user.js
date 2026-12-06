// ==UserScript==
// @name        Dia 注册机
// @namespace   https://github.com/huajiqaq
// @version     1.0
// @description 自动注册 Dia 账号：网页填邮箱点「开始自动注册」后取注册链接、填验证码与密码、回传导入，需要自己实现 getEmail() 与 MAIL_API；换收信域名时同步头部 @connect
// @author      huajiqaq
// @match       http://127.0.0.1:28190/*
// @match       http://localhost:28190/*
// @match       https://id.atlassian.com/*
// @match       https://auth.diabrowser.com/*
// @run-at      document-start
// @grant       GM_xmlhttpRequest
// @grant       GM_cookie
// @grant       unsafeWindow
// @connect     localhost
// @connect     127.0.0.1
// @connect     *
// @license     MIT
// ==/UserScript==

(function () {
    'use strict';
    const win = (typeof unsafeWindow !== 'undefined' && unsafeWindow) || window;
    const API_BASE = 'http://127.0.0.1:28190';

    // ===== 必填配置 =====
    // 返回随机邮箱；不能为空
    function getEmail() {
        return '';
    }
    // 收信 API，形如 https://.../mails，支持 ?to=<email>
    const MAIL_API = '';

    const LOC = window.location;
    let starting = false;

    function log(...a) { console.log('[Dia注册机]', ...a); }

    function gmFetch(method, url, data, cb, timeout = 20000) {
        let done = false;
        const finish = (err, json) => { if (done) return; done = true; cb(err, json); };
        GM_xmlhttpRequest({
            method, url, timeout,
            headers: { 'Content-Type': 'application/json' },
            data: data ? JSON.stringify(data) : undefined,
            onload: r => { try { finish(null, JSON.parse(r.responseText)); } catch (e) { finish(e, null); } },
            onerror: e => finish(e, null),
            ontimeout: () => finish(new Error('timeout'), null),
        });
    }

    // ===== 邮箱/名字载体：URL 参数 → window.name =====
    // 最后一页的 code JWT 里只有 sub（Atlassian account id），没有邮箱，必须自己带过去。
    // ScriptCat 沙箱里 window 不是页面 window，读写都要走 unsafeWindow。
    function readName() {
        try {
            const v = win.name;
            return typeof v === 'string' ? v : '';
        } catch (e) { return ''; }
    }

    function resolveEmail() {
        try {
            const direct = new URL(location.href).searchParams.get('email') || '';
            if (direct) return direct;
        } catch (e) {}
        const n = readName();
        const i = n.indexOf('dia_');
        if (i >= 0) {
            const v = n.slice(i + 4).split('|')[0];
            if (v.includes('@')) return v;
        }
        return '';
    }

    // 名字：URL 参数 → window.name 的 dia_name= 段
    function resolveName() {
        try {
            const direct = new URL(location.href).searchParams.get('name') || '';
            if (direct) return direct;
        } catch (e) {}
        const n = readName();
        const i = n.indexOf('dia_name=');
        if (i >= 0) return decodeURIComponent(n.slice(i + 9).split('|')[0]);
        return '';
    }

    // 把邮箱和名字写到 window.name，供后续页面读取
    function carryIdentity(email, name) {
        try { win.name = 'dia_' + email + '|dia_name=' + encodeURIComponent(name || ''); } catch (e) {}
    }

    // 名字兜底：邮箱前缀拿不到时随机生成
    function randomName() {
        return 'dia' + Math.random().toString(36).slice(2, 8);
    }

    // ===== DOM 工具 =====
    function isVisible(el) {
        if (!el) return false;
        try {
            const cs = getComputedStyle(el);
            if (cs.visibility === 'hidden' || cs.display === 'none' || cs.opacity === '0') return false;
            const r = el.getBoundingClientRect();
            return r.width > 0 && r.height > 0;
        } catch (e) { return false; }
    }

    function fillInput(el, val) {
        if (!el || el.value === val) return;
        const proto = el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
        Object.getOwnPropertyDescriptor(proto, 'value').set.call(el, val);
        el.dispatchEvent(new Event('input', { bubbles: true }));
        el.dispatchEvent(new Event('change', { bubbles: true }));
    }

    function waitFor(sel, cb, timeout = 90000) {
        const start = Date.now();
        const t = setInterval(() => {
            const el = document.querySelector(sel);
            if (el) { clearInterval(t); cb(el); }
            else if (Date.now() - start > timeout) { clearInterval(t); log('等待超时:', sel); }
        }, 250);
    }

    function captchaVisible() {
        const f = document.querySelector('iframe[src*="/recaptcha/enterprise/bframe"], iframe[src*="/recaptcha/api2/bframe"], .g-recaptcha, [data-sitekey]');
        return isVisible(f);
    }

    function click(el, label) { if (el) { el.click(); log('点击:', label); } }

    function findByText(sel, re) {
        return [...document.querySelectorAll(sel)].find(el => re.test(el.innerText || ''));
    }

    // 点击后等真正完成；若弹出可见 reCAPTCHA，提示用户手动完成，完成后自动重新点
    function clickAndWait(el, label, isDone, onChange) {
        click(el, label);
        let waiting = false, reclicked = false;
        const start = Date.now();
        const t = setInterval(() => {
            try {
                if (isDone()) { clearInterval(t); log('完成:', label); if (onChange) onChange(); return; }
                if (captchaVisible() && !waiting) {
                    waiting = true;
                    log('出现可见 reCAPTCHA，请手动完成后脚本会自动重试');
                    const hint = document.createElement('div');
                    hint.style.cssText = 'position:fixed;top:0;left:0;right:0;z-index:2147483647;background:#fff3cd;color:#7a5b00;padding:12px;text-align:center;font:14px system-ui';
                    hint.textContent = '请手动完成页面上的 Google 验证，完成后脚本会自动继续。';
                    (document.body || document.documentElement).appendChild(hint);
                    win.__diaHint = hint;
                }
                if (waiting && !captchaVisible() && !reclicked) {
                    reclicked = true; waiting = false;
                    if (win.__diaHint) { win.__diaHint.remove(); win.__diaHint = null; }
                    setTimeout(() => click(el, label + '（重试）'), 600);
                }
                if (Date.now() - start > 300000) { clearInterval(t); log('超时:', label); }
            } catch (e) { console.error(e); }
        }, 500);
    }

    // ===== 收件：拉列表 → 统一结构 =====
    // 换邮件服务只改这里：把返回结果映射成 [{from, subject, text}]
    function fetchMails(email, cb) {
        gmFetch('GET', MAIL_API + '?to=' + encodeURIComponent(email), null, (err, json) => {
            if (err || !json || json.code !== 0 || !json.data || !Array.isArray(json.data.list)) {
                cb([]);
                return;
            }
            cb(json.data.list.map(m => ({
                from: String(m.from || m.from_email || m.sender || '').toLowerCase(),
                subject: String(m.subject || ''),
                text: String(m.text || m.body || m.html || ''),
            })));
        });
    }

    // ===== 从邮件里取 6 位验证码 =====
    function fetchCode(email, cb) {
        fetchMails(email, mails => {
            for (const m of mails) {
                if (!m.from.includes('atlassian')) continue;
                // 去掉 URL 和常见英文词，避免匹配到 https 之类的片段
                const text = (m.subject + ' ' + m.text)
                    .replace(/https?:\/\/\S+/gi, ' ')
                    .replace(/\b(https|http|atlassian|verification|confirm|account|security)\b/gi, ' ');
                const match = text.match(/\b([A-Z0-9]{6})\b/);
                if (match) { log('取到验证码:', match[1]); cb(match[1]); return; }
            }
            cb('');
        });
    }

    // ===== 清 cookie =====
    function clearCookies() {
        ['.atlassian.com', '.diabrowser.com'].forEach(domain => {
            try {
                GM_cookie('list', { domain }, cookies => {
                    (cookies || []).forEach(c => GM_cookie('delete', { domain: c.domain, name: c.name, path: c.path || '/' }));
                });
            } catch (e) { log('清 cookie 失败:', domain, e); }
        });
    }

    // ===== 请求注册链接并打开新页 =====
    function openSignup(email, name, onDone) {
        gmFetch('POST', API_BASE + '/auth/method', { email }, (err, data) => {
            if (err || !data || !data.redirect_url) {
                onDone(false, err ? String(err) : '未获取到注册链接');
                return;
            }
            // 先开空窗口写上 name 再跳转，保证新页 document-start 时就能读到邮箱
            const w = window.open('', '_blank');
            if (!w) { onDone(false, '新标签被浏览器拦截'); return; }
            const payload = 'dia_' + email + '|dia_name=' + encodeURIComponent(name || '');
            try { w.name = payload; } catch (e) {}
            try { w.location = data.redirect_url; } catch (e) { w.location.href = data.redirect_url; }
            onDone(true);
        });
    }

    // ===== 在本页用原生弹窗显示导入结果 =====
    function showResult(ok, email, message) {
        const head = (ok ? '注册成功' : '导入失败') + (email ? '：' + email : '');
        const body = message ? '\n' + message : '';
        if (!ok) {
            win.alert(head + body);
            return;
        }
        if (!win.confirm(head + body + '\n\n继续下一个？')) return;
        beginRegistration().then(r => {
            if (!r || !r.ok) win.alert('启动失败：' + ((r && r.error) || '未获取到注册链接'));
        });
    }

    // ===== 导入：拿到 code 后回传 dia2api =====
    function importCode(code, state, email, done) {
        if (!email) {
            log('导入失败：拿不到邮箱');
            done(false, '拿不到邮箱');
            return;
        }
        log('导入 email=', email, 'state=', state);
        // 账号名就是完整邮箱
        const payload = { email, code, state };
        const name = resolveName();
        if (name) payload.name = name;
        gmFetch('POST', API_BASE + '/auth/complete', payload, (err, result) => {
            // 成功返回 {accounts:[...]}；失败是 {type:'error', error:{message}}
            const ok = !err && result && Array.isArray(result.accounts);
            if (!ok) {
                const msg = err ? String(err)
                    : (result && result.error && result.error.message) || JSON.stringify(result || {}).slice(0, 200);
                log('导入失败:', msg);
                done(false, msg);
                return;
            }
            log('导入成功，账号数:', result.accounts.length);
            clearCookies();
            done(true, '账号数：' + result.accounts.length);
        });
    }

    // ===== 发起一轮注册：生成邮箱 → 取链接 → 打开注册页 =====
    function beginRegistration() {
        return new Promise(resolve => {
            if (starting) { resolve({ ok: false, error: '已在自动注册中' }); return; }
            const email = getEmail();
            if (!email) { resolve({ ok: false, error: '邮箱函数返回空' }); return; }
            const name = email.split('@')[0];
            starting = true;
            log('注册邮箱:', email, '名字:', name);
            openSignup(email, name, (ok, error) => {
                starting = false;
                if (!ok) {
                    log('获取链接失败:', error);
                    resolve({ ok: false, error });
                    return;
                }
                log('已打开注册页');
                resolve({ ok: true, email, name });
            });
        });
    }

    // ===== dia2api 页：暴露启动钩子 =====
    if (LOC.hostname === '127.0.0.1' || LOC.hostname === 'localhost') {
        win.__diaRegistrar = { version: '1.0', start: beginRegistration, isRunning: () => starting };
        return;
    }
    // ===== Atlassian 注册流程 =====
    if (LOC.hostname.includes('id.atlassian.com')) {
        const email = resolveEmail();
        const name = resolveName();
        log('Atlassian 流程启动, email=', email, 'name=', name, 'path=', LOC.pathname);

        function stage1() {
            waitFor('[data-testid="dia-signup-email-continue-idf-testid"]', btn => {
                clickAndWait(btn, '继续',
                    () => /verify-email|login|welcome/.test(location.pathname),
                    () => stage2());
            });
        }

        function stage2() {
            waitFor('input[data-testid^="dia-otp-box-"]', () => {
                log('阶段2：等验证码');
                let done = false;
                const start = Date.now();
                const poll = () => {
                    if (done) return;
                    if (Date.now() - start > 180000) { log('等验证码超时'); return; }
                    fetchCode(email, code => {
                        if (done) return;
                        if (!code) { setTimeout(poll, 2000); return; }
                        done = true;
                        fillOtp(code);
                    });
                };
                poll();

                const t = setInterval(() => {
                    if (/welcome|onboarding|security-screen/.test(location.pathname)) { clearInterval(t); stage3(); return; }
                    const q = new URLSearchParams(location.search);
                    // 直接拿到 code 时跳回 SSO 页统一导入
                    if (q.get('code')) {
                        clearInterval(t);
                        carryIdentity(email, name);
                        window.location.href = 'https://auth.diabrowser.com/sso' + location.search;
                    }
                }, 800);
            });
        }

        function fillOtp(code) {
            const boxes = () => [...document.querySelectorAll('input[data-testid^="dia-otp-box-"]')];
            // 逐格延时填，避免 React 重渲染吃掉字符
            code.split('').slice(0, boxes().length).forEach((ch, i) => {
                setTimeout(() => {
                    const b = boxes()[i];
                    if (b) fillInput(b, ch);
                }, i * 150);
            });
            setTimeout(() => {
                const filled = boxes().map(b => b.value).join('');
                log('OTP 已填:', filled);
                if (filled.length < code.length) { log('填写不完整:', filled); return; }
                const btn = findByText('button', /确认|verify|confirm/i);
                if (btn) click(btn, '确认');
            }, code.length * 150 + 400);
        }

        function stage3() {
            waitFor('#password, [data-testid="dia-password-input-idf-testid"]', pwd => {
                const full = document.querySelector('#fullname, [data-testid="dia-full-name-input-idf-testid"]');
                fillInput(pwd, 'Di@' + Math.random().toString(36).slice(2, 12));
                // 名字：网页填的 → 邮箱前缀 → 随机
                if (full) fillInput(full, resolveName() || email.split('@')[0] || randomName());
                const submit = document.querySelector('[data-testid="dia-pii-submit-idf-testid"]')
                    || findByText('button', /创建帐户|create account/i);
                if (submit) clickAndWait(submit, '创建帐户', () => !!new URLSearchParams(location.search).get('code'), null);
            });
        }

        if (/verify-email/.test(LOC.pathname)) stage2();
        else if (/welcome|onboarding|security-screen/.test(LOC.pathname)) stage3();
        else stage1();
        return;
    }

    // ===== 最后一页 auth.diabrowser.com/sso?code=...：导入并在本页显示结果 =====
    if (LOC.hostname.includes('diabrowser.com')) {
        const q = new URLSearchParams(LOC.search);
        const code = q.get('code');
        if (!code) return;
        const email = resolveEmail();
        log('最后一页，导入 email=', email);
        importCode(code, q.get('state') || '', email, (ok, message) => {
            showResult(ok, email, message);
        });
        return;
    }

})();
