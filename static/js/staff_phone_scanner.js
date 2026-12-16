/**
 * SANOVA WMS — Shared Phone Scanner Connector (PC side)
 * Dùng chung cho toàn bộ phân hệ Nhân viên kho (/staff/*).
 *
 * - Tạo phiên kết nối QR + mã 6 số (1 lần, hạn 5 phút)
 * - API Polling mỗi 1.5 giây nhận trạng thái kết nối & mã quét từ điện thoại
 * - Tự động đồng bộ ngữ cảnh nghiệp vụ & điền mã vào đúng ô quét của trang hiện tại
 * - Phản hồi 2 chiều (ack) về điện thoại nếu quét sai mã / trùng mã / hợp lệ
 */
(function (global) {
    'use strict';

    if (global.SanovaPhoneScanner) return;

    const MODULE_META = [
        { match: '/staff/inbound', module: 'inbound', label: 'Nhập kho & lưu trữ' },
        { match: '/staff/scan', module: 'scan', label: 'Quét QR / Barcode' },
        { match: '/staff/picking-returns', module: 'picking-returns', label: 'Lấy hàng & Trả hàng' },
        { match: '/staff/prepacking', module: 'prepacking', label: 'Pre-packing & Combo' },
        { match: '/staff/packing', module: 'packing-handover', label: 'Đóng gói & bàn giao' },
        { match: '/staff/stocktake', module: 'stocktake', label: 'Kiểm kê kho' },
        { match: '/staff/history', module: 'history', label: 'Lịch sử giao dịch' },
        { match: '/staff/dashboard', module: 'scan', label: 'Tổng quan công việc' }
    ];

    function getCurrentModule() {
        const p = (global.location && global.location.pathname) || '';
        for (let i = 0; i < MODULE_META.length; i++) {
            if (p.startsWith(MODULE_META[i].match)) return MODULE_META[i];
        }
        return { module: 'scan', label: 'Quét QR / Barcode' };
    }

    function detectPageContext() {
        const meta = getCurrentModule();
        const params = new URLSearchParams(global.location.search || '');
        let ticketId = (params.get('ticket') || '').trim().toUpperCase();
        let expectedSlot = (params.get('slot') || '').trim().toUpperCase();

        // Đọc thêm từ ô context của staff_scan nếu có
        const ctxTicketEl = document.getElementById('ctxTicketId');
        const ctxSlotEl = document.getElementById('ctxSlotCode');
        if (ctxTicketEl && ctxTicketEl.value.trim()) ticketId = ctxTicketEl.value.trim().toUpperCase();
        if (ctxSlotEl && ctxSlotEl.value.trim()) expectedSlot = ctxSlotEl.value.trim().toUpperCase();

        return {
            business_module: meta.module,
            business_label: meta.label,
            ticket_id: ticketId,
            expected_slot: expectedSlot
        };
    }

    const state = {
        session: null,
        pollTimer: null,
        countdownTimer: null,
        recentEvents: [],
        listeners: [],
        modalOpen: false,
        handledEventIds: new Set()
    };

    function esc(s) {
        return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
            return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
        });
    }

    function notifyListeners() {
        const snapshot = {
            session: state.session,
            recentEvents: state.recentEvents.slice(0, 8)
        };
        state.listeners.forEach(function (fn) {
            try { fn(snapshot); } catch (_) {}
        });
        updateHeaderButton();
        renderModalContent();
    }

    function ensureQrLibrary(cb) {
        if (global.SanovaCodes && typeof global.SanovaCodes.renderQrSvg === 'function') {
            cb();
            return;
        }
        let s = document.querySelector('script[src*="/js/sanova_codes.js"]');
        if (!s) {
            s = document.createElement('script');
            s.src = '/js/sanova_codes.js';
            s.onload = cb;
            document.head.appendChild(s);
        } else {
            setTimeout(cb, 200);
        }
    }

    function injectStyles() {
        if (document.getElementById('sanovaPhoneScannerStyle')) return;
        const st = document.createElement('style');
        st.id = 'sanovaPhoneScannerStyle';
        st.textContent = `
            .sps-inline-trigger {
                display: inline-flex; align-items: center; justify-content: center; gap: 6px;
                height: 36px; padding: 0 12px; border-radius: 10px;
                border: 1px solid #b7e4d3; background: #f2fbf7; color: #066e56;
                font-size: 12.5px; font-weight: 700; cursor: pointer;
                transition: all 0.15s ease; white-space: nowrap;
            }
            .sps-inline-trigger:hover { background: #e1f6ed; border-color: #066e56; }
            .sps-inline-trigger.connected {
                background: #066e56; color: #ffffff; border-color: #066e56;
                box-shadow: 0 3px 10px rgba(6, 110, 86, 0.22);
            }
            .sps-dot { width: 7px; height: 7px; border-radius: 50%; background: #10b981; display: inline-block; flex-shrink: 0; }
            .sps-inline-trigger.connected .sps-dot { background: #86efac; box-shadow: 0 0 0 3px rgba(134,239,172,0.28); }

            .sps-backdrop {
                display: none; position: fixed; inset: 0; background: rgba(15, 23, 42, 0.52);
                z-index: 2500; align-items: center; justify-content: center; padding: 16px;
            }
            .sps-backdrop.open { display: flex; }
            .sps-modal {
                width: 100%; max-width: 520px; background: #ffffff; border-radius: 18px;
                border: 1px solid #e2ece8; box-shadow: 0 24px 56px rgba(15, 23, 42, 0.26);
                overflow: hidden; font-family: 'Be Vietnam Pro', -apple-system, sans-serif;
            }
            .sps-m-head {
                background: #032e22; color: #ffffff; padding: 16px 20px;
                display: flex; align-items: center; justify-content: space-between; gap: 10px;
            }
            .sps-m-body { padding: 18px 20px 20px; }
            .sps-pair-grid {
                display: grid; grid-template-columns: 176px 1fr; gap: 16px; align-items: center;
                background: #f8faf9; border: 1px solid #e2ece8; border-radius: 14px; padding: 14px;
            }
            .sps-qr-box {
                width: 168px; height: 168px; background: #ffffff; border: 1px solid #dce7e2;
                border-radius: 12px; padding: 8px; display: flex; align-items: center; justify-content: center;
            }
            .sps-qr-box svg { width: 100%; height: 100%; display: block; }
            .sps-code-big {
                font-size: 30px; font-weight: 800; letter-spacing: 3px; color: #033d2e; line-height: 1.15; margin: 4px 0;
            }
            .sps-status-bar {
                margin-top: 12px; padding: 10px 14px; border-radius: 11px;
                font-size: 13px; font-weight: 700; display: flex; align-items: center; justify-content: space-between; gap: 8px;
            }
            .sps-status-bar.waiting { background: #fffbeb; border: 1px solid #fde68a; color: #92400e; }
            .sps-status-bar.connected { background: #dcfce7; border: 1px solid #86efac; color: #065f46; }
            .sps-status-bar.expired { background: #fef2f2; border: 1px solid #fecaca; color: #b91c1c; }

            .sps-ev-list { margin-top: 12px; max-height: 150px; overflow-y: auto; display: flex; flex-direction: column; gap: 6px; }
            .sps-ev-item {
                display: flex; align-items: center; justify-content: space-between; gap: 8px;
                padding: 8px 11px; border-radius: 10px; border: 1px solid #e5ecea; background: #ffffff; font-size: 12px;
            }
            .sps-toast {
                position: fixed; right: 20px; bottom: 20px; z-index: 2600;
                background: #032e22; color: #ffffff; border-radius: 12px; padding: 11px 16px;
                font-size: 13px; font-weight: 700; box-shadow: 0 12px 28px rgba(3, 46, 34, 0.3);
                display: none; align-items: center; gap: 9px; max-width: 380px;
            }
            .sps-toast.show { display: flex; }
            .sps-toast.err { background: #b91c1c; }
            .sps-toast.warn { background: #b45309; }
            @media (max-width: 560px) {
                .sps-pair-grid { grid-template-columns: 1fr; justify-items: center; text-align: center; }
            }
        `;
        document.head.appendChild(st);
    }

    let toastTimer = null;
    function showFloatingToast(msg, level) {
        let el = document.getElementById('spsFloatingToast');
        if (!el) {
            el = document.createElement('div');
            el.id = 'spsFloatingToast';
            el.className = 'sps-toast';
            document.body.appendChild(el);
        }
        el.className = 'sps-toast show' + (level === 'error' ? ' err' : (level === 'warn' ? ' warn' : ''));
        el.textContent = msg;
        if (toastTimer) clearTimeout(toastTimer);
        toastTimer = setTimeout(function () { el.classList.remove('show'); }, 3600);
    }

    function ensureModalDom() {
        if (document.getElementById('spsModalBackdrop')) return;
        const wrap = document.createElement('div');
        wrap.id = 'spsModalBackdrop';
        wrap.className = 'sps-backdrop';
        wrap.innerHTML = `
            <div class="sps-modal" role="dialog" aria-modal="true">
                <div class="sps-m-head">
                    <div>
                        <div style="font-size:15.5px;font-weight:800;">Kết nối điện thoại quét QR / Barcode</div>
                        <div style="font-size:11.5px;color:#a7f3d0;margin-top:2px;" id="spsModalSub">Hỗ trợ camera sau trên iPhone &amp; Android · Không cần cài app</div>
                    </div>
                    <button type="button" onclick="window.SanovaPhoneScanner.closeModal()" style="border:none;background:none;color:#d1fae5;font-size:20px;cursor:pointer;line-height:1;">✕</button>
                </div>
                <div class="sps-m-body" id="spsModalBody"></div>
            </div>
        `;
        wrap.addEventListener('click', function (e) {
            if (e.target === wrap) closeModal();
        });
        document.body.appendChild(wrap);
    }

    function updateHeaderButton() {
        const btns = document.querySelectorAll('.sps-inline-trigger');
        if (!btns.length) return;
        const s = state.session;
        let nextKey = 'idle';
        let nextHtml = '<span>📱 Quét bằng ĐT</span>';
        let isConn = false;
        if (s && s.status === 'connected') {
            nextKey = 'connected';
            nextHtml = '<span class="sps-dot"></span><span>ĐT đã kết nối</span>';
            isConn = true;
        } else if (s && s.status === 'waiting') {
            const codeTxt = s.pair_code_formatted || s.pair_code || '';
            nextKey = 'waiting:' + codeTxt;
            nextHtml = '<span>📱 Chờ ĐT (' + esc(codeTxt) + ')</span>';
        }
        btns.forEach(function (btn) {
            if (btn.getAttribute('data-sps-key') === nextKey) return;
            btn.setAttribute('data-sps-key', nextKey);
            btn.classList.toggle('connected', isConn);
            btn.innerHTML = nextHtml;
        });
    }

    function fmtMMSS(sec) {
        const s = Math.max(0, Math.floor(sec || 0));
        const m = Math.floor(s / 60);
        const r = s % 60;
        return m + ':' + (r < 10 ? '0' : '') + r;
    }

    function renderModalContent() {
        const body = document.getElementById('spsModalBody');
        if (!body || !state.modalOpen) return;
        const s = state.session;
        if (!s) {
            body.innerHTML = '<div style="text-align:center;padding:28px 12px;color:#64748b;font-size:13px;">Đang khởi tạo phiên kết nối điện thoại...</div>';
            return;
        }
        const qrSvg = (global.SanovaCodes && typeof global.SanovaCodes.renderQrSvg === 'function')
            ? global.SanovaCodes.renderQrSvg(s.pair_url, { quietModules: 2 })
            : '<div style="font-size:11px;color:#64748b;text-align:center;">Đang tạo QR...</div>';

        const isConn = s.status === 'connected';
        const isExp = s.status === 'expired' || (s.status === 'waiting' && Number(s.pair_remaining_seconds || 0) <= 0);
        const statusClass = isConn ? 'connected' : (isExp ? 'expired' : 'waiting');
        const statusText = isConn
            ? ('● Điện thoại đã kết nối' + (s.device_label ? (' · ' + s.device_label) : ''))
            : (isExp ? '✕ Mã kết nối đã hết hạn (5 phút). Vui lòng tạo mã mới.' : ('● Đang chờ điện thoại quét mã QR hoặc nhập mã 6 số...'));

        let evHtml = '';
        if (state.recentEvents.length) {
            evHtml = '<div style="margin-top:14px;font-size:12px;font-weight:800;color:#334155;">Mã vừa nhận từ điện thoại</div><div class="sps-ev-list">' +
                state.recentEvents.slice(0, 6).map(function (ev) {
                    const col = ev.result_level === 'error' ? '#dc2626' : (ev.result_level === 'warn' ? '#b45309' : '#066e56');
                    return '<div class="sps-ev-item">' +
                        '<div><strong>' + esc(ev.parsed_code || ev.raw_code) + '</strong> <span style="color:#64748b;">(' + esc(ev.code_category) + ')</span></div>' +
                        '<span style="font-weight:700;color:' + col + ';">' + esc(ev.result_message || 'Đã nhận') + '</span>' +
                        '</div>';
                }).join('') + '</div>';
        }

        body.innerHTML = `
            <div style="font-size:12.5px;color:#475569;margin-bottom:12px;display:flex;justify-content:space-between;flex-wrap:wrap;gap:6px;">
                <span>Nghiệp vụ: <strong style="color:#033d2e;">${esc(s.business_label || 'Quét QR / Barcode')}</strong></span>
                ${s.ticket_id ? '<span>Phiếu: <strong style="color:#066e56;">' + esc(s.ticket_id) + '</strong></span>' : ''}
            </div>
            ${isConn ? `
                <div style="background:#f0fdf4;border:1px solid #bbf7d0;border-radius:14px;padding:16px;text-align:center;">
                    <div style="font-size:15px;font-weight:800;color:#065f46;">✓ Điện thoại đang sẵn sàng quét mã</div>
                    <div style="font-size:12.5px;color:#334155;margin-top:5px;">
                        Mọi mã QR/Barcode quét trên điện thoại sẽ tự động chuyển về trang <strong>${esc(s.business_label)}</strong> này.
                    </div>
                    <div style="font-size:12px;color:#64748b;margin-top:6px;">Đã quét trong phiên: <strong>${Number(s.scanned_count || 0)}</strong> mã</div>
                </div>
            ` : `
                <div class="sps-pair-grid">
                    <div class="sps-qr-box">${qrSvg}</div>
                    <div>
                        <div style="font-size:12px;color:#64748b;font-weight:600;">Mã kết nối (dùng 1 lần)</div>
                        <div class="sps-code-big">${esc(s.pair_code_formatted || s.pair_code)}</div>
                        <div style="font-size:12px;color:${isExp ? '#dc2626' : '#066e56'};font-weight:700;" id="spsCountdownTxt">
                            ${isExp ? 'Đã hết hạn' : ('Hết hạn sau ' + fmtMMSS(s.pair_remaining_seconds))}
                        </div>
                        <div style="font-size:11.5px;color:#64748b;margin-top:8px;line-height:1.45;">
                            Dùng camera iPhone/Android quét mã QR, hoặc mở <strong>/mobile-scanner</strong> và nhập 6 chữ số trên.
                        </div>
                    </div>
                </div>
            `}
            <div class="sps-status-bar ${statusClass}">
                <span>${esc(statusText)}</span>
            </div>
            ${evHtml}
            <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-top:16px;flex-wrap:wrap;">
                <div style="display:flex;gap:8px;">
                    ${!isConn ? '<button type="button" onclick="window.SanovaPhoneScanner.createSession({force_new:true})" style="height:36px;padding:0 13px;border-radius:9px;border:1px solid #cbd5e1;background:#ffffff;color:#0f172a;font-size:12.5px;font-weight:700;cursor:pointer;">↻ Tạo mã mới</button>' : ''}
                    ${!isConn ? '<button type="button" onclick="window.SanovaPhoneScanner.copyPairUrl()" style="height:36px;padding:0 13px;border-radius:9px;border:1px solid #b7e4d3;background:#e6f5ef;color:#066e56;font-size:12.5px;font-weight:700;cursor:pointer;">📋 Sao chép link</button>' : ''}
                    ${!isConn ? '<a href="' + esc(s.pair_url) + '" target="_blank" rel="noopener" style="height:36px;padding:0 12px;border-radius:9px;border:1px solid #e2e8f0;background:#f8fafc;color:#334155;font-size:12px;font-weight:700;text-decoration:none;display:inline-flex;align-items:center;">↗ Mở thử</a>' : ''}
                </div>
                <div style="display:flex;gap:8px;">
                    ${(isConn || s.status === 'waiting') ? '<button type="button" onclick="window.SanovaPhoneScanner.disconnect()" style="height:36px;padding:0 13px;border-radius:9px;border:1px solid #fecaca;background:#fef2f2;color:#dc2626;font-size:12.5px;font-weight:700;cursor:pointer;">Ngắt kết nối</button>' : ''}
                    <button type="button" onclick="window.SanovaPhoneScanner.closeModal()" style="height:36px;padding:0 14px;border-radius:9px;border:none;background:#066e56;color:#ffffff;font-size:12.5px;font-weight:700;cursor:pointer;">Đóng</button>
                </div>
            </div>
        `;
    }

    // =========================================================================
    // ĐỊNH TUYẾN MÃ QUÉT TỪ ĐIỆN THOẠI VÀO NGHIỆP VỤ TRÊN TRANG HIỆN TẠI
    // =========================================================================
    function isVisible(el) {
        if (!el) return false;
        return !!(el.offsetWidth || el.offsetHeight || el.getClientRects().length);
    }

    function triggerInputEnter(inp, value) {
        inp.focus();
        inp.value = value;
        inp.dispatchEvent(new Event('input', { bubbles: true }));
        inp.dispatchEvent(new Event('change', { bubbles: true }));
        const evDown = new KeyboardEvent('keydown', { key: 'Enter', code: 'Enter', keyCode: 13, which: 13, bubbles: true });
        inp.dispatchEvent(evDown);
    }

    async function dispatchEventToCurrentPage(ev) {
        if (!ev || !ev.id || state.handledEventIds.has(ev.id)) return;
        state.handledEventIds.add(ev.id);

        const codeToUse = ev.raw_code || ev.parsed_code || '';
        const displayCode = ev.parsed_code || codeToUse;

        // 1. Ưu tiên callback chuyên biệt của trang (ví dụ staff_scan.html)
        if (typeof global.onSanovaPhoneScan === 'function') {
            try {
                const res = await global.onSanovaPhoneScan(ev);
                if (res && typeof res === 'object') {
                    await sendAck(ev.id, res.ok !== false, res.level || (res.ok === false ? 'error' : 'ok'), res.message || '');
                    ev.result_level = res.level || ev.result_level;
                    ev.result_message = res.message || ev.result_message;
                } else {
                    await sendAck(ev.id, true, 'ok', 'Máy tính đã tiếp nhận và tra cứu mã ' + displayCode);
                }
            } catch (e) {
                await sendAck(ev.id, false, 'error', 'Lỗi xử lý trên máy tính: ' + (e && e.message ? e.message : ''));
            }
            state.recentEvents.unshift(ev);
            notifyListeners();
            return;
        }

        // 2. Tự động điền vào ô quét của trang nghiệp vụ hiện tại
        const p = (global.location && global.location.pathname) || '';
        let targetInp = null;
        let targetName = '';

        if (p.startsWith('/staff/inbound')) {
            if (ev.code_category === 'SLOT' && isVisible(document.getElementById('inpQuickScanSlot'))) {
                targetInp = document.getElementById('inpQuickScanSlot');
                targetName = 'ô quét vị trí nhập kho';
            } else if (isVisible(document.getElementById('inpQuickScanBox'))) {
                targetInp = document.getElementById('inpQuickScanBox');
                targetName = 'ô quét Box nhập kho';
            } else if (isVisible(document.getElementById('inpQuickScanSlot'))) {
                targetInp = document.getElementById('inpQuickScanSlot');
                targetName = 'ô quét vị trí nhập kho';
            }
        } else if (p.startsWith('/staff/picking-returns')) {
            targetInp = document.getElementById('inpPickScan');
            targetName = 'ô quét lấy/trả hàng';
        } else if (p.startsWith('/staff/prepacking')) {
            const s4 = document.getElementById('inpStep4Scan');
            const comp = document.getElementById('inpCompScan');
            targetInp = isVisible(s4) ? s4 : (isVisible(comp) ? comp : (s4 || comp));
            targetName = 'ô quét Pre-packing';
        } else if (p.startsWith('/staff/packing')) {
            const ho = document.getElementById('inpHandoverScan');
            const it = document.getElementById('inpItemScan');
            targetInp = isVisible(ho) ? ho : (isVisible(it) ? it : (ho || it));
            targetName = 'ô quét Đóng gói & Bàn giao';
        } else if (p.startsWith('/staff/stocktake')) {
            targetInp = document.getElementById('unifiedScanInput');
            targetName = 'ô quét kiểm kê kho';
        } else if (p.startsWith('/staff/history')) {
            targetInp = document.querySelector('input[type="search"], input[id*="search" i], input[placeholder*="Tìm" i]');
            targetName = 'ô tra cứu lịch sử';
        }

        if (targetInp && isVisible(targetInp)) {
            triggerInputEnter(targetInp, displayCode);
            showFloatingToast('📱 Điện thoại đã quét: ' + displayCode, ev.result_level === 'warn' ? 'warn' : 'ok');
            await sendAck(ev.id, true, ev.result_level === 'warn' ? 'warn' : 'ok', 'Đã chuyển mã ' + displayCode + ' vào ' + targetName + '.');
        } else {
            showFloatingToast('📱 Đã nhận mã ' + displayCode + ' (hãy mở phiếu cần xử lý trên máy tính)', 'warn');
            await sendAck(ev.id, true, 'warn', 'Đã nhận mã ' + displayCode + ', hãy chọn phiếu đang xử lý trên máy tính.');
        }

        state.recentEvents.unshift(ev);
        notifyListeners();
    }

    async function sendAck(eventId, ok, level, message) {
        if (!state.session || !state.session.id || !eventId) return;
        try {
            await global.fetch('/api/scanner/sessions/' + encodeURIComponent(state.session.id) + '/ack', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ event_id: eventId, ok: !!ok, level: level, message: message })
            });
        } catch (_) {}
    }

    function stopTimers() {
        if (state.pollTimer) { clearInterval(state.pollTimer); state.pollTimer = null; }
        if (state.countdownTimer) { clearInterval(state.countdownTimer); state.countdownTimer = null; }
    }

    function startPolling() {
        stopTimers();
        if (!state.session || !state.session.id) return;

        state.countdownTimer = setInterval(function () {
            if (!state.session || state.session.status !== 'waiting') return;
            if (state.session.pair_remaining_seconds > 0) {
                state.session.pair_remaining_seconds -= 1;
                const el = document.getElementById('spsCountdownTxt');
                if (el) el.textContent = 'Hết hạn sau ' + fmtMMSS(state.session.pair_remaining_seconds);
                const inlineCd = document.getElementById('phoneInlineCountdown');
                if (inlineCd) inlineCd.textContent = 'Hết hạn sau ' + fmtMMSS(state.session.pair_remaining_seconds);
            } else {
                state.session.status = 'expired';
                notifyListeners();
            }
        }, 1000);

        state.pollTimer = setInterval(async function () {
            if (!state.session || !state.session.id) return;
            if (state.session.status === 'disconnected' || state.session.status === 'expired') {
                stopTimers();
                return;
            }
            try {
                const res = await global.fetch('/api/scanner/sessions/' + encodeURIComponent(state.session.id) + '/poll');
                if (res.status === 401 || res.status === 404) {
                    stopTimers();
                    return;
                }
                const data = await res.json();
                if (!res.ok || !data.success) return;

                const prevStatus = state.session.status;
                state.session = data.session;
                if (prevStatus === 'waiting' && state.session && state.session.status === 'connected') {
                    showFloatingToast('📱 Điện thoại đã kết nối (' + (state.session.device_label || 'Mobile') + ')', 'ok');
                } else if (prevStatus === 'connected' && state.session && state.session.status !== 'connected') {
                    showFloatingToast('📱 Điện thoại đã ngắt kết nối.', 'warn');
                    stopTimers();
                }

                notifyListeners();

                const events = Array.isArray(data.events) ? data.events : [];
                for (let i = 0; i < events.length; i++) {
                    await dispatchEventToCurrentPage(events[i]);
                }
            } catch (_) {}
        }, 1500);
    }

    async function createSession(opts) {
        const o = opts || {};
        const ctx = Object.assign(detectPageContext(), o);
        const res = await global.fetch('/api/scanner/sessions', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(ctx)
        });
        const data = await res.json();
        if (!res.ok || !data.success) {
            showFloatingToast(data.error || 'Không thể tạo phiên kết nối điện thoại.', 'error');
            return null;
        }
        state.session = data.session;
        state.recentEvents = [];
        notifyListeners();
        startPolling();
        return state.session;
    }

    async function syncContext(partialCtx) {
        if (!state.session || !state.session.id || state.session.status !== 'connected') return;
        const payload = Object.assign(detectPageContext(), partialCtx || {});
        try {
            const res = await global.fetch('/api/scanner/sessions/' + encodeURIComponent(state.session.id), {
                method: 'PATCH',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
            const data = await res.json();
            if (res.ok && data.session) {
                state.session = data.session;
                notifyListeners();
            }
        } catch (_) {}
    }

    async function checkActiveSession() {
        try {
            const res = await global.fetch('/api/scanner/sessions/active');
            if (!res.ok) return null;
            const data = await res.json();
            if (data.success && data.session && data.session.status === 'connected') {
                state.session = data.session;
                notifyListeners();
                startPolling();
                // Cập nhật tên nghiệp vụ theo trang nhân viên vừa mở
                await syncContext();
                return state.session;
            }
        } catch (_) {}
        return null;
    }

    async function disconnect() {
        const sid = state.session && state.session.id;
        stopTimers();
        if (sid) {
            try {
                await global.fetch('/api/scanner/sessions/' + encodeURIComponent(sid), { method: 'DELETE' });
            } catch (_) {}
        }
        state.session = null;
        state.recentEvents = [];
        notifyListeners();
        showFloatingToast('Đã ngắt kết nối điện thoại.', 'warn');
    }

    async function openModal(ctxOverride) {
        injectStyles();
        ensureModalDom();
        state.modalOpen = true;
        document.getElementById('spsModalBackdrop').classList.add('open');
        ensureQrLibrary(async function () {
            if (!state.session || state.session.status === 'disconnected' || state.session.status === 'expired') {
                renderModalContent();
                await createSession(ctxOverride || {});
            } else {
                if (ctxOverride && typeof ctxOverride === 'object') {
                    await syncContext(ctxOverride);
                }
                renderModalContent();
            }
        });
    }

    function closeModal() {
        state.modalOpen = false;
        const bd = document.getElementById('spsModalBackdrop');
        if (bd) bd.classList.remove('open');
    }

    function copyPairUrl() {
        if (!state.session || !state.session.pair_url) return;
        try {
            navigator.clipboard.writeText(state.session.pair_url);
            showFloatingToast('Đã sao chép đường dẫn kết nối điện thoại.', 'ok');
        } catch (_) {
            showFloatingToast(state.session.pair_url, 'ok');
        }
    }

    function subscribe(fn) {
        if (typeof fn === 'function') state.listeners.push(fn);
    }

    global.SanovaPhoneScanner = {
        getState: function () { return { session: state.session, recentEvents: state.recentEvents.slice(0, 8) }; },
        createSession: createSession,
        checkActiveSession: checkActiveSession,
        syncContext: syncContext,
        disconnect: disconnect,
        openModal: openModal,
        closeModal: closeModal,
        copyPairUrl: copyPairUrl,
        sendAck: sendAck,
        subscribe: subscribe,
        formatMMSS: fmtMMSS
    };

    function boot() {
        const p = (global.location && global.location.pathname) || '';
        if (!p.startsWith('/staff/') || p.startsWith('/staff/mobile-scanner')) return;
        injectStyles();
        checkActiveSession();
        // Đồng bộ trạng thái nút .sps-inline-trigger sau khi trang render động (có debounce + chống lặp)
        let obsTimer = null;
        const obs = new MutationObserver(function () {
            if (obsTimer) return;
            obsTimer = setTimeout(function () {
                obsTimer = null;
                updateHeaderButton();
            }, 120);
        });
        if (document.body) {
            obs.observe(document.body, { childList: true, subtree: true });
        }
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', boot);
    } else {
        boot();
    }
})(window);
