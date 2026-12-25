(function (global) {
    const nativeFetch = global.fetch.bind(global);

    function getToken() {
        return localStorage.getItem("sanova_token") || "";
    }

    // Tự động đính kèm Authorization Bearer cho mọi request API Admin/Auth trên Cloudflare Worker
    global.fetch = function (input, init) {
        const url = typeof input === "string" ? input : (input && input.url) || "";
        const isApi = url.startsWith("/admin/") || url.startsWith("/api/");
        if (isApi) {
            const token = getToken();
            const opts = Object.assign({}, init || {});
            const headers = new Headers(opts.headers || (typeof input !== "string" && input ? input.headers : undefined));
            if (token && !headers.has("Authorization")) {
                headers.set("Authorization", "Bearer " + token);
            }
            opts.headers = headers;
            return nativeFetch(input, opts);
        }
        return nativeFetch(input, init);
    };

    function escapeHtml(s) {
        return String(s ?? "").replace(/[&<>"']/g, function (c) {
            return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
        });
    }

    async function ensureAdminAuth() {
        let res = null;
        for (let attempt = 0; attempt < 2; attempt++) {
            try {
                res = await global.fetch("/api/auth/me");
                if (res.status < 500 && res.status !== 429) break;
            } catch (_) {
                res = null;
            }
            if (attempt === 0) {
                await new Promise(function (r) { setTimeout(r, 400); });
            }
        }
        if (!res) {
            return null;
        }
        if (res.status === 401) {
            localStorage.removeItem("sanova_token");
            localStorage.removeItem("sanova_user");
            global.location.href = "/login";
            return null;
        }
        if (!res.ok) {
            return null;
        }
        try {
            const data = await res.json();
            const user = data.user || {};
            if (!(user.role || "").includes("Quản trị viên")) {
                global.location.href = data.redirect_to || "/login";
                return null;
            }
            localStorage.setItem("sanova_user", JSON.stringify(user));

            // Điền tên Admin đang đăng nhập vào thanh trên cùng
            document.querySelectorAll(".admin-profile-pill span").forEach(function (el) {
                el.textContent = user.name || user.username || "Admin";
            });
            const headerName = document.getElementById("headerNameLabel");
            if (headerName) headerName.textContent = user.name || user.username || "Admin";

            return user;
        } catch (err) {
            return null;
        }
    }

    async function handleLogout(e) {
        if (e) e.preventDefault();
        try {
            await global.fetch("/api/auth/logout", { method: "POST" });
        } catch (_) {}
        localStorage.removeItem("sanova_token");
        localStorage.removeItem("sanova_user");
        global.location.href = "/login";
    }

    document.addEventListener("DOMContentLoaded", function () {
        document.querySelectorAll('a[href="/logout"]').forEach(function (a) {
            a.addEventListener("click", handleLogout);
        });
        ensureAdminAuth();
    });
    document.addEventListener('DOMContentLoaded', () => {
    const curPath = window.location.pathname.replace(/\/+$/, '') || '/admin';
    document.querySelectorAll('.sidebar .nav-link').forEach(link => {
        const target = (link.getAttribute('data-nav') || link.getAttribute('href') || '').replace(/\/+$/, '');
        if (target === curPath || (target !== '/admin' && curPath.startsWith(target))) {
            link.classList.add('active');
        } else {
            link.classList.remove('active');
        }
    });
});
    global.SanovaAdmin = {
        ensureAdminAuth,
        handleLogout,
        escapeHtml,
        getToken,
    };
})(window);
(function initGlobalAdminNotificationBell() {
    let cachedNotis = [];
    let currentTab = 'all';

    function esc(s) {
        return String(s ?? '').replace(/[&<>"']/g, c => ({
            '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
        }[c]));
    }

    function injectBellStyles() {
        if (document.getElementById('sanovaGlobalBellStyle')) return;
        const style = document.createElement('style');
        style.id = 'sanovaGlobalBellStyle';
        style.textContent = `
            .noti-bell-wrapper { position: relative; display: inline-flex; align-items: center; }
            .bell-btn {
                width: 40px; height: 40px; border-radius: 50%; background: #ffffff;
                border: 1px solid #e2e8f0; display: flex; align-items: center; justify-content: center;
                color: #1e293b; cursor: pointer; position: relative; transition: 0.2s;
            }
            .bell-btn:hover { background: #f8fafc; border-color: #cbd5e1; }
            .bell-dot {
                width: 9px; height: 9px; background: #ef4444; border-radius: 50%;
                position: absolute; top: 8px; right: 9px; border: 2px solid #fff; display: none;
            }
            .bell-count-badge {
                position: absolute; top: -4px; right: -4px; min-width: 18px; height: 18px;
                padding: 0 4px; border-radius: 999px; background: #ef4444; color: #ffffff;
                font-size: 10.5px; font-weight: 800; display: none; align-items: center;
                justify-content: center; border: 2px solid #ffffff;
            }
            .noti-dropdown {
                position: absolute; top: 48px; right: 0; width: 390px; background: #ffffff;
                border: 1px solid #e2e8f0; border-radius: 16px;
                box-shadow: 0 18px 38px rgba(15, 23, 42, 0.14); z-index: 9999;
                display: none; flex-direction: column; overflow: hidden; text-align: left;
            }
            .noti-dropdown.show { display: flex; }
            .noti-head { display: flex; justify-content: space-between; align-items: center; padding: 16px 18px 12px; }
            .noti-head-left { display: flex; align-items: center; gap: 10px; }
            .noti-head-title { font-size: 16px; font-weight: 800; color: #0f172a; }
            .noti-unread-pill { background: #fee2e2; color: #dc2626; font-size: 11.5px; font-weight: 700; padding: 3px 10px; border-radius: 999px; }
            .noti-mark-all { background: none; border: none; font-size: 12.5px; font-weight: 600; color: #475569; cursor: pointer; }
            .noti-mark-all:hover { color: #057a55; text-decoration: underline; }
            .noti-tabs { display: grid; grid-template-columns: 1fr 1fr; background: #f8fafc; margin: 0 16px 10px; padding: 4px; border-radius: 999px; border: 1px solid #f1f5f9; }
            .noti-tab-btn { border: none; background: transparent; padding: 6px 12px; border-radius: 999px; font-size: 12.5px; font-weight: 700; color: #64748b; cursor: pointer; }
            .noti-tab-btn.active { background: #ffffff; color: #0f172a; box-shadow: 0 1px 3px rgba(0,0,0,0.08); }
            .noti-list { max-height: 340px; overflow-y: auto; padding: 4px 8px; }
            .noti-item { display: flex; align-items: flex-start; gap: 12px; padding: 11px 10px; border-radius: 10px; cursor: pointer; transition: 0.15s; }
            .noti-item:hover { background: #f8fafc; }
            .noti-item.unread { background: #f0f9ff; }
            .noti-footer { padding: 12px 16px; border-top: 1px solid #f1f5f9; }
            .btn-view-all-noti { display: block; width: 100%; text-align: center; padding: 8px 14px; border: 1px solid #e2e8f0; border-radius: 999px; font-size: 13px; font-weight: 700; color: #1e293b; text-decoration: none; }
            .btn-view-all-noti:hover { background: #f8fafc; }
        `;
        document.head.appendChild(style);
    }

    function renderDropdownItems() {
        const listEl = document.getElementById('adminNotiList');
        if (!listEl) return;
        const items = currentTab === 'unread' ? cachedNotis.filter(n => !n.is_read) : cachedNotis;
        if (!items.length) {
            listEl.innerHTML = '<div style="text-align:center; padding:24px; font-size:13px; color:#64748b;">Không có thông báo nào.</div>';
            return;
        }
        listEl.innerHTML = items.slice(0, 8).map(n => `
            <div class="noti-item ${n.is_read ? '' : 'unread'}" data-noti-id="${esc(n.id)}" data-noti-url="${esc(n.target_url || '/admin/notifications')}">
                <div style="width:8px; height:8px; border-radius:50%; background:${n.is_read ? '#cbd5e1' : '#ef4444'}; margin-top:6px; flex-shrink:0;"></div>
                <div style="flex:1; min-width:0;">
                    <div style="font-size:13px; font-weight:700; color:#0f172a;">${esc(n.title)}</div>
                    <div style="font-size:12px; color:#475569; margin-top:2px; line-height:1.4;">${esc(n.message)}</div>
                    <div style="font-size:11px; color:#94a3b8; margin-top:4px;">${esc(n.time_ago || '')}</div>
                </div>
            </div>
        `).join('');

        listEl.querySelectorAll('.noti-item').forEach(el => {
            el.addEventListener('click', async () => {
                const id = el.getAttribute('data-noti-id');
                const url = el.getAttribute('data-noti-url');
                try {
                    await fetch(`/admin/api/notifications/read/${encodeURIComponent(id)}`, { method: 'POST', credentials: 'include' });
                } catch (_) {}
                window.location.href = url;
            });
        });
    }

    async function syncNotis() {
        try {
            const res = await fetch('/admin/api/notifications', { credentials: 'include' });
            if (!res.ok) return;
            const d = await res.json();
            if (!d.success) return;

            cachedNotis = d.notifications || [];
            const unread = Number(d.unread_count || 0);

            const badge = document.getElementById('adminNotiBellCount');
            const dot = document.getElementById('adminBellRedDot');
            const pill = document.getElementById('notiHeaderUnreadPill');

            if (badge && dot) {
                if (unread > 0) {
                    badge.style.display = 'flex';
                    badge.textContent = unread > 99 ? '99+' : unread;
                    dot.style.display = 'block';
                } else {
                    badge.style.display = 'none';
                    dot.style.display = 'none';
                }
            }
            if (pill) pill.textContent = `${unread} chưa đọc`;
            renderDropdownItems();
        } catch (_) {}
    }

    function upgradeHeaderBellLink() {
        // Nếu trang đã có sẵn dropdown (như admin_dashboard.html) thì chỉ chạy đồng bộ
        if (document.getElementById('adminNotiBellWrap')) {
            syncNotis();
            return;
        }

        // Tìm thẻ <a href="/admin/notifications"> trên header các trang khác và thay bằng dropdown
        const bellLink = document.querySelector('header a[href="/admin/notifications"]');
        if (!bellLink) return;

        injectBellStyles();

        const wrapper = document.createElement('div');
        wrapper.className = 'noti-bell-wrapper';
        wrapper.id = 'adminNotiBellWrap';
        wrapper.innerHTML = `
            <button type="button" class="bell-btn" id="adminNotiBellBtn" title="Thông báo hệ thống">
                <svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                    <path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"></path>
                    <path d="M13.73 21a2 2 0 0 1-3.46 0"></path>
                </svg>
                <span class="bell-dot" id="adminBellRedDot"></span>
                <span class="bell-count-badge" id="adminNotiBellCount">0</span>
            </button>
            <div class="noti-dropdown" id="adminNotiDropdown">
                <div class="noti-head">
                    <div class="noti-head-left">
                        <span class="noti-head-title">Thông báo</span>
                        <span class="noti-unread-pill" id="notiHeaderUnreadPill">0 chưa đọc</span>
                    </div>
                    <button type="button" class="noti-mark-all" id="globalNotiMarkAllBtn">Đánh dấu đã đọc</button>
                </div>
                <div class="noti-tabs">
                    <button type="button" class="noti-tab-btn active" id="notiTabAll">Tất cả</button>
                    <button type="button" class="noti-tab-btn" id="notiTabUnread">Chưa đọc</button>
                </div>
                <div class="noti-list" id="adminNotiList">
                    <div style="text-align:center; padding:24px; font-size:13px; color:#64748b;">Đang tải thông báo...</div>
                </div>
                <div class="noti-footer">
                    <a href="/admin/notifications" class="btn-view-all-noti">Xem tất cả thông báo</a>
                </div>
            </div>
        `;

        bellLink.replaceWith(wrapper);

        const btn = document.getElementById('adminNotiBellBtn');
        const dd = document.getElementById('adminNotiDropdown');
        btn.addEventListener('click', (e) => {
            e.stopPropagation();
            dd.classList.toggle('show');
            if (dd.classList.contains('show')) syncNotis();
        });

        document.addEventListener('click', (e) => {
            if (!wrapper.contains(e.target)) dd.classList.remove('show');
        });

        document.getElementById('notiTabAll').addEventListener('click', (e) => {
            e.stopPropagation();
            currentTab = 'all';
            document.getElementById('notiTabAll').classList.add('active');
            document.getElementById('notiTabUnread').classList.remove('active');
            renderDropdownItems();
        });

        document.getElementById('notiTabUnread').addEventListener('click', (e) => {
            e.stopPropagation();
            currentTab = 'unread';
            document.getElementById('notiTabUnread').classList.add('active');
            document.getElementById('notiTabAll').classList.remove('active');
            renderDropdownItems();
        });

        document.getElementById('globalNotiMarkAllBtn').addEventListener('click', async (e) => {
            e.stopPropagation();
            await fetch('/admin/api/notifications/read-all', { method: 'POST', credentials: 'include' });
            await syncNotis();
        });

        syncNotis();
        setInterval(syncNotis, 10000);
    }

    function unifyAdminSidebar() {
        if (document.getElementById('sanovaUnifiedAdminSidebarStyle')) return;
        const st = document.createElement('style');
        st.id = 'sanovaUnifiedAdminSidebarStyle';
        st.textContent = `
            aside.sidebar {
                width: 248px !important;
                min-width: 248px !important;
                max-width: 248px !important;
                flex: 0 0 248px !important;
                padding: 20px 14px 16px !important;
                box-sizing: border-box !important;
            }
            aside.sidebar .brand-header {
                padding: 4px 10px 16px !important;
            }
            aside.sidebar .brand-name {
                font-size: 23px !important;
                font-weight: 800 !important;
                letter-spacing: 0.6px !important;
                line-height: 1.1 !important;
            }
            aside.sidebar .nav-category {
                font-size: 10.5px !important;
                font-weight: 700 !important;
                letter-spacing: 0.6px !important;
                padding: 10px 13px 4px !important;
            }
            aside.sidebar .nav-list {
                display: flex !important;
                flex-direction: column !important;
                gap: 4px !important;
            }
            aside.sidebar .nav-link {
                display: flex !important;
                align-items: center !important;
                gap: 11px !important;
                padding: 10px 13px !important;
                min-height: 40px !important;
                border-radius: 10px !important;
                font-size: 13.5px !important;
                font-weight: 600 !important;
                line-height: 1.3 !important;
                box-sizing: border-box !important;
            }
            aside.sidebar .nav-link svg {
                width: 17px !important;
                height: 17px !important;
                flex-shrink: 0 !important;
            }
            aside.sidebar .nav-link.active {
                font-weight: 700 !important;
            }
            aside.sidebar .sidebar-footer {
                padding: 12px 0 0 !important;
                margin-top: 12px !important;
            }
        `;
        document.head.appendChild(st);
    }

    document.addEventListener('DOMContentLoaded', () => {
        unifyAdminSidebar();
        upgradeHeaderBellLink();
    });
})();