/**
 * SANOVA WMS — Session-Wide Phone Scanner Coordinator (PC side)
 *
 * Mô hình: Kết nối MỘT LẦN tại trang Quét QR / Barcode (/staff/scan),
 * sử dụng xuyên suốt ca làm việc qua toàn bộ 6 chức năng nghiệp vụ kho.
 *
 * - Tự động khôi phục kết nối khi chuyển trang / tải lại trang / có mạng lại
 * - Tự động nhận diện bước nghiệp vụ & loại mã đang chờ (4a -> 4b, Lấy hàng 3, Đóng gói 2, ...)
 * - Tự động chuyển sang trạng thái "Đã kết nối – Tạm chờ" ở các bước không cần quét
 * - Kiểm soát nhiều tab: chỉ tab đang hiển thị/thao tác mới nhận mã
 * - Chuyển phiếu khác: backend tự vô hiệu hóa mã đang chờ của phiếu cũ
 */
(function (global) {
    'use strict';

    if (global.SanovaPhoneScanner) return;

    function getOrCreateTabId() {
        try {
            let tid = sessionStorage.getItem('sanova_scanner_tab_id');
            if (!tid) {
                tid = 'tab_' + Date.now().toString(36) + '_' + Math.random().toString(36).slice(2, 8);
                sessionStorage.setItem('sanova_scanner_tab_id', tid);
            }
            return tid;
        } catch (_) {
            return 'tab_' + Math.random().toString(36).slice(2, 10);
        }
    }

    const TAB_ID = getOrCreateTabId();

    const state = {
        session: null,
        pollTimer: null,
        countdownTimer: null,
        lastSyncSig: '',
        recentEvents: [],
        listeners: [],
        handledEventIds: new Set(),
        isActiveTab: true
    };

    function esc(s) {
        return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
            return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
        });
    }

    function isVisible(el) {
        if (!el) return false;
        return !!(el.offsetWidth || el.offsetHeight || el.getClientRects().length);
    }

    function fmtMMSS(sec) {
        const s = Math.max(0, Math.floor(sec || 0));
        const m = Math.floor(s / 60);
        const r = s % 60;
        return m + ':' + (r < 10 ? '0' : '') + r;
    }

    // =========================================================================
    // TỰ ĐỘNG NHẬN DIỆN CHỨC NĂNG, PHIẾU, BƯỚC NGHIỆP VỤ & LOẠI MÃ CẦN QUÉT
    // =========================================================================
    function extractActiveTicketId() {
        const params = new URLSearchParams(global.location.search || '');
        let tid = (params.get('ticket') || '').trim().toUpperCase();
        const ctxTicketEl = document.getElementById('ctxTicketId');
        if (ctxTicketEl && ctxTicketEl.value.trim()) return ctxTicketEl.value.trim().toUpperCase();

        // Đọc mã phiếu đang chọn từ text trang (nếu có)
        const textCandidates = document.querySelectorAll('.detail-title, .ticket-code, .active-ticket-id, [data-active-ticket]');
        for (let i = 0; i < textCandidates.length; i++) {
            const m = (textCandidates[i].textContent || '').match(/\b(NK|PN|PX|PK|RT|PP|DG|KK|DH)-\d{6,10}-\d{2,4}\b/i);
            if (m) return m[0].toUpperCase();
        }
        return tid;
    }

    function detectActiveStepContext() {
        const p = (global.location && global.location.pathname) || '';
        const params = new URLSearchParams(global.location.search || '');
        const ticketId = extractActiveTicketId();
        let expectedSlot = (params.get('slot') || '').trim().toUpperCase();
        const ctxSlotEl = document.getElementById('ctxSlotCode');
        if (ctxSlotEl && ctxSlotEl.value.trim()) expectedSlot = ctxSlotEl.value.trim().toUpperCase();

        // 1. Trang trung tâm Quét QR / Barcode
        if (p.startsWith('/staff/scan')) {
            const activeModeBtn = document.querySelector('#modeTabs .mode-tab.active');
            const mode = (activeModeBtn && activeModeBtn.dataset && activeModeBtn.dataset.mode) || 'AUTO';
            const expMap = { AUTO: 'ANY', BOX: 'BOX', SLOT: 'SLOT' };
            const lblMap = { AUTO: 'Tra cứu QR / Barcode', BOX: 'Tra cứu Mã Box', SLOT: 'Tra cứu QR vị trí' };
            return {
                business_module: 'scan',
                business_label: 'Quét QR / Barcode',
                ticket_id: ticketId,
                expected_slot: expectedSlot,
                scan_mode: mode,
                step_code: 'SCAN_LOOKUP_' + mode,
                step_label: lblMap[mode] || 'Tra cứu QR / Barcode',
                expected_code_types: expMap[mode] || 'ANY',
                device_state: 'ready',
                active_tab_id: TAB_ID
            };
        }

        // 2. Nhập kho & lưu trữ: tự phân biệt Bước 4a (QR vị trí) vs Bước 4b (QR Box) vs Tạm chờ
        if (p.startsWith('/staff/inbound')) {
            const inpSlot = document.getElementById('inpQuickScanSlot');
            const inpBox = document.getElementById('inpQuickScanBox');
            if (isVisible(inpSlot)) {
                return {
                    business_module: 'inbound',
                    business_label: 'Nhập kho & lưu trữ',
                    ticket_id: ticketId,
                    expected_slot: expectedSlot,
                    scan_mode: 'SLOT',
                    step_code: 'INBOUND_4A',
                    step_label: 'Bước 4a – Quét QR vị trí đích',
                    expected_code_types: 'SLOT',
                    device_state: 'ready',
                    active_tab_id: TAB_ID
                };
            }
            if (isVisible(inpBox)) {
                return {
                    business_module: 'inbound',
                    business_label: 'Nhập kho & lưu trữ',
                    ticket_id: ticketId,
                    expected_slot: expectedSlot,
                    scan_mode: 'BOX',
                    step_code: 'INBOUND_4B',
                    step_label: 'Bước 4b – Quét QR / Barcode Box',
                    expected_code_types: 'BOX',
                    device_state: 'ready',
                    active_tab_id: TAB_ID
                };
            }
            return {
                business_module: 'inbound',
                business_label: 'Nhập kho & lưu trữ',
                ticket_id: ticketId,
                expected_slot: expectedSlot,
                scan_mode: 'AUTO',
                step_code: 'STANDBY',
                step_label: 'Đã kết nối – Tạm chờ',
                expected_code_types: 'NONE',
                device_state: 'standby',
                active_tab_id: TAB_ID
            };
        }

        // 3. Lấy hàng & Trả hàng: Bước 3 quét QR Box
        if (p.startsWith('/staff/picking-returns')) {
            const inpPick = document.getElementById('inpPickScan');
            if (isVisible(inpPick)) {
                return {
                    business_module: 'picking-returns',
                    business_label: 'Lấy hàng & Trả hàng',
                    ticket_id: ticketId,
                    expected_slot: expectedSlot,
                    scan_mode: 'BOX',
                    step_code: 'PICKING_3',
                    step_label: 'Bước 3 – Quét QR Box lấy hàng',
                    expected_code_types: 'BOX',
                    device_state: 'ready',
                    active_tab_id: TAB_ID
                };
            }
            return {
                business_module: 'picking-returns',
                business_label: 'Lấy hàng & Trả hàng',
                ticket_id: ticketId,
                expected_slot: expectedSlot,
                scan_mode: 'AUTO',
                step_code: 'STANDBY',
                step_label: 'Đã kết nối – Tạm chờ',
                expected_code_types: 'NONE',
                device_state: 'standby',
                active_tab_id: TAB_ID
            };
        }

        // 4. Pre-packing & Combo: Bước 2 (Box/SKU) & Bước 4 (Combo/Vị trí PRE)
        if (p.startsWith('/staff/prepacking')) {
            const inpComp = document.getElementById('inpCompScan');
            const inpStep4 = document.getElementById('inpStep4Scan');
            if (isVisible(inpStep4)) {
                return {
                    business_module: 'prepacking',
                    business_label: 'Pre-packing & Combo',
                    ticket_id: ticketId,
                    expected_slot: expectedSlot,
                    scan_mode: 'AUTO',
                    step_code: 'PREPACK_4',
                    step_label: 'Bước 4 – Quét mã Combo / vị trí PRE',
                    expected_code_types: 'BOX,SKU,SLOT,ORDER',
                    device_state: 'ready',
                    active_tab_id: TAB_ID
                };
            }
            if (isVisible(inpComp)) {
                return {
                    business_module: 'prepacking',
                    business_label: 'Pre-packing & Combo',
                    ticket_id: ticketId,
                    expected_slot: expectedSlot,
                    scan_mode: 'AUTO',
                    step_code: 'PREPACK_2',
                    step_label: 'Bước 2 – Quét mã Box hoặc SKU thành phần',
                    expected_code_types: 'BOX,SKU',
                    device_state: 'ready',
                    active_tab_id: TAB_ID
                };
            }
            return {
                business_module: 'prepacking',
                business_label: 'Pre-packing & Combo',
                ticket_id: ticketId,
                expected_slot: expectedSlot,
                scan_mode: 'AUTO',
                step_code: 'STANDBY',
                step_label: 'Đã kết nối – Tạm chờ',
                expected_code_types: 'NONE',
                device_state: 'standby',
                active_tab_id: TAB_ID
            };
        }

        // 5. Đóng gói & Bàn giao: Bước 2 (Box/SKU/Combo) & Bước 4 (Kiện/Vận đơn)
        if (p.startsWith('/staff/packing')) {
            const inpItem = document.getElementById('inpItemScan');
            const inpHo = document.getElementById('inpHandoverScan');
            if (isVisible(inpItem)) {
                return {
                    business_module: 'packing-handover',
                    business_label: 'Đóng gói & bàn giao',
                    ticket_id: ticketId,
                    expected_slot: expectedSlot,
                    scan_mode: 'AUTO',
                    step_code: 'PACKING_2',
                    step_label: 'Bước 2 – Đối chiếu Box / SKU / Combo',
                    expected_code_types: 'BOX,SKU,ORDER',
                    device_state: 'ready',
                    active_tab_id: TAB_ID
                };
            }
            if (isVisible(inpHo)) {
                return {
                    business_module: 'packing-handover',
                    business_label: 'Đóng gói & bàn giao',
                    ticket_id: ticketId,
                    expected_slot: expectedSlot,
                    scan_mode: 'AUTO',
                    step_code: 'HANDOVER_4',
                    step_label: 'Bước 4 – Quét mã kiện / vận đơn',
                    expected_code_types: 'ORDER,BOX',
                    device_state: 'ready',
                    active_tab_id: TAB_ID
                };
            }
            return {
                business_module: 'packing-handover',
                business_label: 'Đóng gói & bàn giao',
                ticket_id: ticketId,
                expected_slot: expectedSlot,
                scan_mode: 'AUTO',
                step_code: 'STANDBY',
                step_label: 'Đã kết nối – Tạm chờ',
                expected_code_types: 'NONE',
                device_state: 'standby',
                active_tab_id: TAB_ID
            };
        }

        // 6. Kiểm kê kho: Vị trí hoặc Box kiểm đếm
        if (p.startsWith('/staff/stocktake')) {
            const inpSt = document.getElementById('unifiedScanInput');
            const activeSlotBox = document.getElementById('activeSlotBox');
            if (isVisible(inpSt)) {
                const inBoxCount = isVisible(activeSlotBox);
                return {
                    business_module: 'stocktake',
                    business_label: 'Kiểm kê kho',
                    ticket_id: ticketId,
                    expected_slot: expectedSlot,
                    scan_mode: 'AUTO',
                    step_code: inBoxCount ? 'STOCKTAKE_BOX' : 'STOCKTAKE_SLOT',
                    step_label: inBoxCount ? 'Kiểm đếm Box tại vị trí' : 'Xác nhận QR vị trí / Box kiểm kê',
                    expected_code_types: 'SLOT,BOX',
                    device_state: 'ready',
                    active_tab_id: TAB_ID
                };
            }
            return {
                business_module: 'stocktake',
                business_label: 'Kiểm kê kho',
                ticket_id: ticketId,
                expected_slot: expectedSlot,
                scan_mode: 'AUTO',
                step_code: 'STANDBY',
                step_label: 'Đã kết nối – Tạm chờ',
                expected_code_types: 'NONE',
                device_state: 'standby',
                active_tab_id: TAB_ID
            };
        }

        // Các trang khác (Tổng quan, Lịch sử, Hồ sơ): giữ kết nối ở chế độ Tạm chờ
        return {
            business_module: 'standby',
            business_label: 'Tạm chờ',
            ticket_id: '',
            expected_slot: '',
            scan_mode: 'AUTO',
            step_code: 'STANDBY',
            step_label: 'Đã kết nối – Tạm chờ',
            expected_code_types: 'NONE',
            device_state: 'standby',
            active_tab_id: TAB_ID
        };
    }

    // =========================================================================
    // THANH TRẠNG THÁI GỌN GÓC DƯỚI PHẢI (CHỈ HIỆN KHI ĐANG KẾT NỐI ĐIỆN THOẠI)
    // =========================================================================
    function injectStyles() {
        if (document.getElementById('sanovaPhoneScannerStyle')) return;
        const st = document.createElement('style');
        st.id = 'sanovaPhoneScannerStyle';
        st.textContent = `
            .sps-dock {
                position: fixed; right: 18px; bottom: 18px; z-index: 2400;
                display: none; align-items: center; gap: 10px;
                padding: 9px 14px; border-radius: 999px;
                background: #032e22; color: #ffffff;
                box-shadow: 0 10px 26px rgba(3, 46, 34, 0.28);
                font-family: 'Be Vietnam Pro', -apple-system, sans-serif;
                font-size: 12px; font-weight: 700; max-width: calc(100vw - 32px);
            }
            .sps-dock.show { display: inline-flex; }
            .sps-dock.standby { background: #334155; }
            .sps-dock.inactive-tab { background: #64748b; }
            .sps-dock-dot { width: 8px; height: 8px; border-radius: 50%; background: #34d399; flex-shrink: 0; }
            .sps-dock.standby .sps-dock-dot { background: #fbbf24; }
            .sps-dock.inactive-tab .sps-dock-dot { background: #cbd5e1; }
            .sps-dock-link {
                color: #a7f3d0; text-decoration: none; font-weight: 800;
                border-left: 1px solid rgba(255,255,255,0.22); padding-left: 9px; white-space: nowrap;
            }
            .sps-dock-link:hover { color: #ffffff; text-decoration: underline; }
            .sps-toast {
                position: fixed; right: 18px; bottom: 66px; z-index: 2600;
                background: #065f46; color: #ffffff; border-radius: 11px; padding: 10px 15px;
                font-size: 12.5px; font-weight: 700; box-shadow: 0 10px 24px rgba(3, 46, 34, 0.28);
                display: none; align-items: center; gap: 8px; max-width: 380px;
            }
            .sps-toast.show { display: flex; }
            .sps-toast.err { background: #b91c1c; }
            .sps-toast.warn { background: #b45309; }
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
        toastTimer = setTimeout(function () { el.classList.remove('show'); }, 3500);
    }

    function updateStatusDock() {
        const p = (global.location && global.location.pathname) || '';
        // Trên /staff/scan đã có bảng điều khiển trung tâm đầy đủ -> không cần dock nổi
        if (p.startsWith('/staff/scan')) {
            const old = document.getElementById('spsStatusDock');
            if (old) old.classList.remove('show');
            return;
        }
        let dock = document.getElementById('spsStatusDock');
        const s = state.session;
        if (!s || s.status !== 'connected') {
            if (dock) dock.classList.remove('show');
            return;
        }
        if (!dock) {
            dock = document.createElement('div');
            dock.id = 'spsStatusDock';
            dock.className = 'sps-dock';
            document.body.appendChild(dock);
        }
        const isStandby = s.device_state === 'standby' || s.expected_code_types === 'NONE';
        let cls = 'sps-dock show';
        let label = '';
        if (!state.isActiveTab) {
            cls += ' inactive-tab';
            label = 'Điện thoại đang hoạt động ở tab khác (nhấn vào đây để tiếp nhận)';
            dock.onclick = function () { syncContextNow(true); };
            dock.style.cursor = 'pointer';
        } else if (isStandby) {
            cls += ' standby';
            label = 'Điện thoại đã kết nối – Tạm chờ';
            dock.onclick = null;
            dock.style.cursor = 'default';
        } else {
            label = 'Điện thoại sẵn sàng · ' + (s.step_label || ('Chờ: ' + (s.expected_hint || 'QR')));
            dock.onclick = null;
            dock.style.cursor = 'default';
        }
        const key = cls + '|' + label;
        if (dock.getAttribute('data-sps-dock') === key) return;
        dock.setAttribute('data-sps-dock', key);
        dock.className = cls;
        dock.innerHTML = '<span class="sps-dock-dot"></span><span>' + esc(label) + '</span>' +
            '<a class="sps-dock-link" href="/staff/scan" title="Mở trung tâm quản lý thiết bị quét">Thiết bị</a>';
    }

    function notifyListeners() {
        const snapshot = {
            session: state.session,
            isActiveTab: state.isActiveTab,
            recentEvents: state.recentEvents.slice(0, 8)
        };
        state.listeners.forEach(function (fn) {
            try { fn(snapshot); } catch (_) {}
        });
        updateStatusDock();
    }

    // =========================================================================
    // ĐỊNH TUYẾN MÃ QUÉT VÀO ĐÚNG Ô NGHIỆP VỤ CỦA TRANG HIỆN TẠI
    // =========================================================================
    function triggerInputEnter(inp, value) {
        inp.focus();
        inp.value = value;
        inp.dispatchEvent(new Event('input', { bubbles: true }));
        inp.dispatchEvent(new Event('change', { bubbles: true }));
        inp.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', code: 'Enter', keyCode: 13, which: 13, bubbles: true }));
    }

    function playPcAlertBeep() {
        try {
            const AudioCtx = global.AudioContext || global.webkitAudioContext;
            if (!AudioCtx) return;
            const actx = new AudioCtx();
            [0, 0.16].forEach(function (delay) {
                const osc = actx.createOscillator();
                const gain = actx.createGain();
                osc.type = 'sawtooth';
                osc.frequency.value = 260;
                gain.gain.value = 0.14;
                osc.connect(gain);
                gain.connect(actx.destination);
                osc.start(actx.currentTime + delay);
                osc.stop(actx.currentTime + delay + 0.12);
            });
        } catch (_) {}
    }

    async function dispatchEventToCurrentPage(ev) {
        if (!ev || !ev.id || state.handledEventIds.has(ev.id)) return;
        state.handledEventIds.add(ev.id);

        const codeToUse = ev.raw_code || ev.parsed_code || '';
        const displayCode = ev.parsed_code || codeToUse;
        const isAlertEv = ev.result_level === 'error' || ev.result_level === 'warn' || ev.code_category === 'UNKNOWN';

        if (typeof global.onSanovaPhoneScan === 'function') {
            if (isAlertEv) {
                playPcAlertBeep();
                showFloatingToast('⚠ ' + (ev.result_message || ('Mã ' + displayCode + ' không thuộc hệ thống SANOVA!')), 'error');
            }
            try {
                const res = await global.onSanovaPhoneScan(ev);
                if (res && typeof res === 'object') {
                    await sendAck(ev.id, res.ok !== false, res.level || (res.ok === false ? 'error' : 'ok'), res.message || '');
                } else {
                    await sendAck(ev.id, !isAlertEv, isAlertEv ? 'error' : 'ok', isAlertEv ? (ev.result_message || 'Mã không thuộc hệ thống SANOVA') : ('Đã tra cứu mã ' + displayCode));
                }
            } catch (e) {
                await sendAck(ev.id, false, 'error', 'Lỗi xử lý trên máy tính');
            }
            state.recentEvents.unshift(ev);
            notifyListeners();
            return;
        }

        // Ở các trang nghiệp vụ (Nhập kho, Lấy hàng, Đóng gói, Kiểm kê...): nếu là mã cảnh báo/lạ -> kêu bíp & hiện cảnh báo đỏ, KHÔNG điền mã lạ vào ô nghiệp vụ
        if (isAlertEv) {
            playPcAlertBeep();
            showFloatingToast('⚠ ' + (ev.result_message || ('Mã ' + displayCode + ' không thuộc hệ thống SANOVA!')), 'error');
            await sendAck(ev.id, false, ev.result_level || 'error', ev.result_message || 'Mã không thuộc hệ thống kho SANOVA.');
            state.recentEvents.unshift(ev);
            notifyListeners();
            return;
        }

        const p = (global.location && global.location.pathname) || '';
        let targetInp = null;
        let stepDesc = '';

        if (p.startsWith('/staff/inbound')) {
            const slotInp = document.getElementById('inpQuickScanSlot');
            const boxInp = document.getElementById('inpQuickScanBox');
            if (isVisible(slotInp)) {
                targetInp = slotInp;
                stepDesc = 'Bước 4a (vị trí đích)';
            } else if (isVisible(boxInp)) {
                targetInp = boxInp;
                stepDesc = 'Bước 4b (quét Box)';
            }
        } else if (p.startsWith('/staff/picking-returns')) {
            const pickInp = document.getElementById('inpPickScan');
            if (isVisible(pickInp)) { targetInp = pickInp; stepDesc = 'Bước 3 (lấy hàng)'; }
        } else if (p.startsWith('/staff/prepacking')) {
            const s4 = document.getElementById('inpStep4Scan');
            const c2 = document.getElementById('inpCompScan');
            if (isVisible(s4)) { targetInp = s4; stepDesc = 'Bước 4 (Pre-packing)'; }
            else if (isVisible(c2)) { targetInp = c2; stepDesc = 'Bước 2 (nguyên liệu)'; }
        } else if (p.startsWith('/staff/packing')) {
            const it = document.getElementById('inpItemScan');
            const ho = document.getElementById('inpHandoverScan');
            if (isVisible(it)) { targetInp = it; stepDesc = 'Bước 2 (đối chiếu)'; }
            else if (isVisible(ho)) { targetInp = ho; stepDesc = 'Bước 4 (bàn giao)'; }
        } else if (p.startsWith('/staff/stocktake')) {
            const st = document.getElementById('unifiedScanInput');
            if (isVisible(st)) { targetInp = st; stepDesc = 'Kiểm kê kho'; }
        }

        if (targetInp) {
            triggerInputEnter(targetInp, displayCode);
            showFloatingToast('📱 Điện thoại đã quét: ' + displayCode, 'ok');
            await sendAck(ev.id, true, 'ok', 'Đã nhập mã ' + displayCode + ' vào ' + stepDesc + '.');
            // Sau khi quét 4a xong có thể tự chuyển sang 4b -> đồng bộ lại ngữ cảnh sau 500ms
            setTimeout(function () { syncContextNow(false); }, 550);
        } else {
            showFloatingToast('📱 Máy tính đang ở bước Tạm chờ (chưa mở ô quét).', 'warn');
            await sendAck(ev.id, false, 'warn', 'Máy tính đang ở bước không cần quét.');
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

    async function syncContextNow(forceClaim) {
        if (!state.session || !state.session.id || state.session.status !== 'connected') return;
        if (!forceClaim && document.visibilityState !== 'visible') return;
        const ctx = detectActiveStepContext();
        const sig = [
            ctx.business_module, ctx.ticket_id, ctx.expected_slot,
            ctx.step_code, ctx.expected_code_types, ctx.device_state, ctx.active_tab_id
        ].join('|');
        if (!forceClaim && sig === state.lastSyncSig) return;
        state.lastSyncSig = sig;
        try {
            const res = await global.fetch('/api/scanner/sessions/' + encodeURIComponent(state.session.id), {
                method: 'PATCH',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(ctx)
            });
            const data = await res.json();
            if (res.ok && data.session) {
                state.session = data.session;
                state.isActiveTab = true;
                notifyListeners();
            }
        } catch (_) {}
    }

    function startPolling() {
        stopTimers();
        if (!state.session || !state.session.id) return;

        state.countdownTimer = setInterval(function () {
            if (!state.session || state.session.status !== 'waiting') return;
            if (state.session.pair_remaining_seconds > 0) {
                state.session.pair_remaining_seconds -= 1;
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
            // Tab đang ẩn thì không poll lấy sự kiện để tiết kiệm và tránh tranh chấp
            if (document.visibilityState !== 'visible' && state.session.status === 'connected') return;

            try {
                const url = '/api/scanner/sessions/' + encodeURIComponent(state.session.id) + '/poll?tab_id=' + encodeURIComponent(TAB_ID) + '&_t=' + Date.now();
                const res = await global.fetch(url, { cache: 'no-store' });
                if (res.status === 401 || res.status === 404) {
                    stopTimers();
                    return;
                }
                const data = await res.json();
                if (!res.ok || !data.success) return;

                const prevStatus = state.session.status;
                state.session = data.session;
                state.isActiveTab = data.is_active_tab !== false;

                if (prevStatus === 'waiting' && state.session && state.session.status === 'connected') {
                    showFloatingToast('📱 Điện thoại đã kết nối (' + (state.session.device_label || 'Mobile') + ') — sẵn sàng dùng cho cả 6 chức năng!', 'ok');
                    await syncContextNow(true);
                } else if (prevStatus === 'connected' && state.session && state.session.status !== 'connected') {
                    showFloatingToast('📱 Điện thoại đã ngắt kết nối hoặc hết hạn phiên.', 'warn');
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
        const ctx = Object.assign(detectActiveStepContext(), o);
        const res = await global.fetch('/api/scanner/sessions', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(ctx)
        });
        const data = await res.json();
        if (res.status === 409 && data.error_code === 'ACTIVE_DEVICE_EXISTS') {
            const devName = (data.existing_session && data.existing_session.device_label) || 'thiết bị hiện tại';
            const okReplace = global.confirm(
                'Đang có điện thoại kết nối (' + devName + ').\nBạn có chắc muốn ngắt thiết bị cũ và kết nối điện thoại mới không?'
            );
            if (!okReplace) return state.session;
            return await createSession(Object.assign({}, o, { confirm_replace: true }));
        }
        if (!res.ok || !data.success) {
            showFloatingToast(data.error || 'Không thể tạo phiên kết nối điện thoại.', 'error');
            return null;
        }
        state.session = data.session;
        state.lastSyncSig = '';
        state.recentEvents = [];
        notifyListeners();
        startPolling();
        return state.session;
    }

    async function extendSession() {
        if (!state.session || !state.session.id) return false;
        const res = await global.fetch('/api/scanner/sessions/' + encodeURIComponent(state.session.id) + '/extend', {
            method: 'POST'
        });
        const data = await res.json();
        if (res.ok && data.session) {
            state.session = data.session;
            showFloatingToast('Đã gia hạn phiên kết nối điện thoại thêm 8 giờ.', 'ok');
            notifyListeners();
            return true;
        }
        showFloatingToast(data.error || 'Không thể gia hạn phiên, vui lòng ghép nối lại.', 'error');
        return false;
    }

    async function checkActiveSession() {
        try {
            const res = await global.fetch('/api/scanner/sessions/active?_t=' + Date.now(), { cache: 'no-store' });
            if (!res.ok) return null;
            const data = await res.json();
            if (data.success && data.session && data.session.status === 'connected') {
                state.session = data.session;
                state.lastSyncSig = '';
                notifyListeners();
                startPolling();
                if (document.visibilityState === 'visible') {
                    await syncContextNow(true);
                }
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
        state.lastSyncSig = '';
        state.recentEvents = [];
        notifyListeners();
        showFloatingToast('Đã ngắt kết nối thiết bị quét điện thoại.', 'warn');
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
        getState: function () {
            return { session: state.session, isActiveTab: state.isActiveTab, recentEvents: state.recentEvents.slice(0, 8) };
        },
        createSession: createSession,
        extendSession: extendSession,
        checkActiveSession: checkActiveSession,
        syncContext: function () { return syncContextNow(false); },
        claimActiveTab: function () { return syncContextNow(true); },
        disconnect: disconnect,
        copyPairUrl: copyPairUrl,
        sendAck: sendAck,
        subscribe: subscribe,
        formatMMSS: fmtMMSS,
        tabId: TAB_ID
    };

    function boot() {
        const p = (global.location && global.location.pathname) || '';
        if (!p.startsWith('/staff/') || p.startsWith('/staff/mobile-scanner')) return;
        injectStyles();
        checkActiveSession();

        // Khi người dùng quay lại tab này hoặc có mạng trở lại -> khôi phục & nhận quyền tab active
        document.addEventListener('visibilitychange', function () {
            if (document.visibilityState === 'visible') {
                if (state.session && state.session.status === 'connected') {
                    syncContextNow(true);
                } else {
                    checkActiveSession();
                }
            }
        });
        global.addEventListener('focus', function () {
            if (state.session && state.session.status === 'connected') syncContextNow(true);
        });
        global.addEventListener('online', function () {
            if (state.session && state.session.status === 'connected') syncContextNow(true);
            else checkActiveSession();
        });

        // Tự động phát hiện khi nhân viên chuyển bước / chuyển phiếu trong trang (debounce 250ms, chống lặp)
        let ctxTimer = null;
        const obs = new MutationObserver(function () {
            if (!state.session || state.session.status !== 'connected') return;
            if (ctxTimer) return;
            ctxTimer = setTimeout(function () {
                ctxTimer = null;
                syncContextNow(false);
            }, 250);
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
