(function (global) {
    const nativeFetch = global.fetch.bind(global);

    function getToken() {
        return localStorage.getItem("sanova_token") || "";
    }

    // Tự động gắn Authorization: Bearer cho mọi request API khi chạy trên Cloudflare Workers
    global.fetch = function (input, init) {
        const url = typeof input === "string" ? input : (input && input.url) || "";
        const isApi =
            url.startsWith("/api/") ||
            url.startsWith("/manager/api/") ||
            url.startsWith("/warehouse/api/") ||
            url.startsWith("/admin/api/");
        let reqPromise;
        if (isApi) {
            const token = getToken();
            const opts = Object.assign({}, init || {});
            const headers = new Headers(
                opts.headers || (typeof input !== "string" && input ? input.headers : undefined)
            );
            if (token && !headers.has("Authorization")) {
                headers.set("Authorization", "Bearer " + token);
            }
            opts.headers = headers;
            reqPromise = nativeFetch(input, opts);
        } else {
            reqPromise = nativeFetch(input, init);
        }

        // Sau mọi thao tác ghi (POST/PUT/PATCH/DELETE) trên trang Manager, tự động đồng bộ lại chuông thông báo
        const method = ((init && init.method) || "GET").toUpperCase();
        if (
            global.location &&
            global.location.pathname.startsWith("/manager") &&
            ["POST", "PUT", "PATCH", "DELETE"].includes(method) &&
            !url.includes("/api/auth/")
        ) {
            reqPromise.then(function (resp) {
                if (resp && resp.ok && typeof global.refreshManagerNotifications === "function") {
                    setTimeout(function () {
                        global.refreshManagerNotifications();
                    }, 200);
                }
            }).catch(function () {});
        }

        return reqPromise;
    };

    async function ensureRoleAuth() {
        try {
            const res = await global.fetch("/api/auth/me");
            if (!res.ok) {
                localStorage.removeItem("sanova_token");
                localStorage.removeItem("sanova_user");
                global.location.href = "/login";
                return null;
            }
            const data = await res.json();
            const user = data.user || {};
            localStorage.setItem("sanova_user", JSON.stringify(user));

            // Đồng bộ tên hiển thị người dùng đang đăng nhập trên thanh header / profile pill
            document.querySelectorAll("[data-sanova-user-name]").forEach(function (el) {
                el.textContent = user.name || user.username || el.textContent;
            });
            return user;
        } catch (_) {
            global.location.href = "/login";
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

    // =========================================================================
    // CHUÔNG THÔNG BÁO ĐỒNG BỘ CHO TOÀN BỘ GIAO DIỆN QUẢN LÝ KHO (/manager*)
    // =========================================================================
    function initUnifiedManagerBell() {
        if (!global.location || !global.location.pathname.startsWith("/manager")) return;

        // 1. Đảm bảo không hiển thị badge đỏ trên bất kỳ mục menu nào ở Sidebar Quản lý kho
        document
            .querySelectorAll(".sidebar .badge-count, .sidebar .nav-badge, #badgeApprovals, #badgeStocktake, #sbBadgeApprovals, #sbBadgeStocktake")
            .forEach(function (el) {
                el.remove();
            });

        if (document.getElementById("sanovaMgrBellWrap")) return;

        // 2. Chèn CSS chuẩn đồng bộ cho Chuông thông báo Quản lý kho
        if (!document.getElementById("sanovaMgrBellStyle")) {
            const st = document.createElement("style");
            st.id = "sanovaMgrBellStyle";
            st.textContent = `
                .sanova-mgr-bell-wrap { position: relative; display: inline-flex; align-items: center; }
                .sanova-mgr-bell-btn {
                    width: 38px; height: 38px; border-radius: 50%;
                    border: 1px solid #e2e8f0; background: #ffffff; color: #334155;
                    display: inline-flex; align-items: center; justify-content: center;
                    cursor: pointer; position: relative; transition: all 0.16s ease;
                    padding: 0;
                }
                .sanova-mgr-bell-btn:hover { border-color: #10b981; color: #065f46; background: #f0fdf4; }
                .sanova-mgr-bell-badge {
                    position: absolute; top: -4px; right: -4px;
                    min-width: 18px; height: 18px; padding: 0 5px;
                    border-radius: 999px; background: #ef4444; color: #ffffff;
                    font-size: 10px; font-weight: 800; line-height: 1;
                    display: none; align-items: center; justify-content: center;
                    border: 2px solid #ffffff; box-shadow: 0 2px 6px rgba(239,68,68,0.35);
                }
                .sanova-mgr-noti-dd {
                    display: none; position: absolute; right: 0; top: 46px;
                    width: 390px; max-width: calc(100vw - 24px);
                    background: #ffffff; border: 1px solid #e2e8f0; border-radius: 16px;
                    box-shadow: 0 18px 42px rgba(15, 23, 42, 0.18);
                    z-index: 1200; overflow: hidden; text-align: left;
                }
                .sanova-mgr-noti-dd.open { display: block; }
                .sanova-mgr-noti-head {
                    padding: 13px 16px; border-bottom: 1px solid #f1f5f9;
                    display: flex; justify-content: space-between; align-items: center; gap: 8px;
                }
                .sanova-mgr-noti-title {
                    font-size: 14px; font-weight: 800; color: #0f172a;
                    display: inline-flex; align-items: center; gap: 7px;
                }
                .sanova-mgr-noti-pill {
                    background: #fee2e2; color: #dc2626;
                    font-size: 10.5px; font-weight: 800; padding: 2px 8px; border-radius: 999px;
                }
                .sanova-mgr-noti-pill.zero { background: #ecfdf5; color: #059669; }
                .sanova-mgr-mark-read {
                    border: none; background: transparent; color: #065f46;
                    font-size: 11.5px; font-weight: 700; cursor: pointer; padding: 3px 6px; border-radius: 6px;
                }
                .sanova-mgr-mark-read:hover { background: #ecfdf5; }
                .sanova-mgr-noti-tabs {
                    display: flex; gap: 5px; flex-wrap: wrap;
                    padding: 8px 14px; background: #f8fafc; border-bottom: 1px solid #f1f5f9;
                }
                .sanova-mgr-ntab {
                    border: 1px solid #e2e8f0; background: #ffffff; color: #475569;
                    padding: 4px 9px; border-radius: 999px; font-size: 11px; font-weight: 700; cursor: pointer;
                }
                .sanova-mgr-ntab.active { background: #033928; color: #ffffff; border-color: #033928; }
                .sanova-mgr-noti-list { max-height: 340px; overflow-y: auto; }
                .sanova-mgr-noti-item {
                    display: flex; flex-direction: column; gap: 4px;
                    padding: 11px 15px; border-bottom: 1px solid #f1f5f9;
                    text-decoration: none; color: inherit; transition: background 0.14s;
                }
                .sanova-mgr-noti-item:hover { background: #f0fdf4; }
                .sanova-mgr-noti-item.is-unread { background: #f8fafc; }
                .sanova-mgr-noti-item:last-child { border-bottom: none; }
                .sanova-mgr-noti-top { display: flex; justify-content: space-between; align-items: center; gap: 8px; }
                .sanova-mgr-ntag {
                    font-size: 10.5px; font-weight: 800; padding: 2px 7px; border-radius: 6px;
                    display: inline-flex; align-items: center; gap: 4px;
                }
                .sntag-urgent { background: #fee2e2; color: #dc2626; }
                .sntag-warn { background: #fef3c7; color: #b45309; }
                .sntag-app { background: #e0f2fe; color: #0369a1; }
                .sntag-close { background: #dcfce7; color: #15803d; }
                .sanova-mgr-udot {
                    width: 7px; height: 7px; border-radius: 50%; background: #10b981;
                    display: inline-block; margin-right: 4px; flex-shrink: 0;
                }
                .sanova-mgr-ntime { font-size: 11px; color: #94a3b8; white-space: nowrap; }
                .sanova-mgr-ntitle { font-size: 12.5px; font-weight: 700; color: #0f172a; line-height: 1.35; }
                .sanova-mgr-nmsg { font-size: 11.5px; color: #475569; line-height: 1.35; }
                .sanova-mgr-noti-foot {
                    padding: 10px 14px; background: #f8fafc; border-top: 1px solid #f1f5f9;
                    display: grid; grid-template-columns: 1fr 1fr; gap: 8px;
                }
                .sanova-mgr-nfoot-link {
                    text-align: center; font-size: 11.5px; font-weight: 700; color: #065f46;
                    text-decoration: none; padding: 6px 8px; border-radius: 8px;
                    background: #ffffff; border: 1px solid #e2e8f0;
                }
                .sanova-mgr-nfoot-link:hover { background: #ecfdf5; border-color: #a7f3d0; }
            `;
            document.head.appendChild(st);
        }

        // 3. Tạo widget chuông hợp nhất
        const wrap = document.createElement("div");
        wrap.className = "sanova-mgr-bell-wrap";
        wrap.id = "sanovaMgrBellWrap";
        wrap.innerHTML = `
            <button type="button" class="sanova-mgr-bell-btn" id="sanovaMgrBellBtn" title="Thông báo điều hành kho">
                <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                    <path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"></path>
                    <path d="M13.73 21a2 2 0 0 1-3.46 0"></path>
                </svg>
                <span class="sanova-mgr-bell-badge" id="sanovaMgrBellBadge">0</span>
            </button>
            <div class="sanova-mgr-noti-dd" id="sanovaMgrNotiDd">
                <div class="sanova-mgr-noti-head">
                    <div class="sanova-mgr-noti-title">
                        <span>Thông báo kho</span>
                        <span class="sanova-mgr-noti-pill" id="sanovaMgrNotiPill">0</span>
                    </div>
                    <button type="button" class="sanova-mgr-mark-read" id="sanovaMgrMarkReadBtn">Đánh dấu đã đọc</button>
                </div>
                <div class="sanova-mgr-noti-tabs">
                    <button type="button" class="sanova-mgr-ntab active" data-grp="ALL">Tất cả (<span data-cnt="ALL">0</span>)</button>
                    <button type="button" class="sanova-mgr-ntab" data-grp="APPROVAL">Duyệt phiếu (<span data-cnt="APPROVAL">0</span>)</button>
                    <button type="button" class="sanova-mgr-ntab" data-grp="STOCKTAKE">Kiểm kê (<span data-cnt="STOCKTAKE">0</span>)</button>
                    <button type="button" class="sanova-mgr-ntab" data-grp="INVENTORY">Tồn kho (<span data-cnt="INVENTORY">0</span>)</button>
                    <button type="button" class="sanova-mgr-ntab" data-grp="CLOSING">Chốt tồn (<span data-cnt="CLOSING">0</span>)</button>
                </div>
                <div class="sanova-mgr-noti-list" id="sanovaMgrNotiList">
                    <div style="padding:20px;text-align:center;font-size:12px;color:#64748b;">Đang đồng bộ thông báo...</div>
                </div>
                <div class="sanova-mgr-noti-foot">
                    <a href="/manager/approvals" class="sanova-mgr-nfoot-link">Duyệt &amp; xác nhận &rarr;</a>
                    <a href="/manager/inventory" class="sanova-mgr-nfoot-link">Giám sát tồn kho &rarr;</a>
                </div>
            </div>
        `;

        // 4. Thay thế chuông cũ hoặc gắn mới ngay trước user-pill / profile-pill ở top-header
        const header = document.querySelector("header.top-header") || document.querySelector(".top-header") || document.querySelector("header");
        const existingNotiWrapper = header ? header.querySelector(".noti-wrapper") : null;
        const existingBell = header ? header.querySelector(".bell-btn") : null;

        if (existingNotiWrapper && existingNotiWrapper.parentNode) {
            existingNotiWrapper.parentNode.replaceChild(wrap, existingNotiWrapper);
        } else if (existingBell && existingBell.parentNode) {
            existingBell.parentNode.replaceChild(wrap, existingBell);
        } else if (header) {
            const userPill = header.querySelector(".user-pill, .profile-pill");
            if (userPill && userPill.parentNode) {
                userPill.parentNode.insertBefore(wrap, userPill);
            } else {
                const container = header.querySelector(".header-controls, .header-actions, .header-user-row") || header;
                container.appendChild(wrap);
            }
        } else {
            return;
        }

        const READ_KEY = "sanova_mgr_read_notis_v1";
        let cachedNotis = [];
        let cachedCounts = { ALL: 0, APPROVAL: 0, STOCKTAKE: 0, INVENTORY: 0, CLOSING: 0 };
        let activeGrp = "ALL";

        function escHtml(s) {
            return String(s ?? "").replace(/[&<>"']/g, function (c) {
                return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
            });
        }

        function getReadSet() {
            try {
                const raw = JSON.parse(localStorage.getItem(READ_KEY) || "[]");
                return new Set(Array.isArray(raw) ? raw : []);
            } catch (_) {
                return new Set();
            }
        }

        function saveReadSet(setObj) {
            try {
                localStorage.setItem(READ_KEY, JSON.stringify(Array.from(setObj).slice(-200)));
            } catch (_) {}
        }

        function getTagClass(n) {
            if (n.severity === "urgent") return "sntag-urgent";
            if (n.severity === "warning") return "sntag-warn";
            if (n.group === "CLOSING") return "sntag-close";
            return "sntag-app";
        }

        function renderBellState() {
            const readSet = getReadSet();
            const unreadCount = cachedNotis.filter(function (n) { return !readSet.has(n.id); }).length;

            const badge = document.getElementById("sanovaMgrBellBadge");
            const pill = document.getElementById("sanovaMgrNotiPill");
            if (badge) {
                badge.textContent = unreadCount > 99 ? "99+" : String(unreadCount);
                badge.style.display = unreadCount > 0 ? "inline-flex" : "none";
            }
            if (pill) {
                pill.textContent = unreadCount > 0 ? `${unreadCount} chưa đọc` : `${cachedNotis.length} thông báo`;
                pill.classList.toggle("zero", unreadCount === 0);
            }

            ["ALL", "APPROVAL", "STOCKTAKE", "INVENTORY", "CLOSING"].forEach(function (g) {
                const sp = wrap.querySelector(`[data-cnt="${g}"]`);
                if (sp) sp.textContent = String(cachedCounts[g] || 0);
            });

            const listEl = document.getElementById("sanovaMgrNotiList");
            if (!listEl) return;

            const items = activeGrp === "ALL"
                ? cachedNotis
                : cachedNotis.filter(function (n) { return n.group === activeGrp; });

            if (!items.length) {
                listEl.innerHTML = `<div style="padding:24px 16px;text-align:center;font-size:12.5px;color:#64748b;">Không có thông báo nào cần xử lý ở mục này.</div>`;
                return;
            }

            listEl.innerHTML = items.map(function (n) {
                const isUnread = !readSet.has(n.id);
                return `
                    <a href="${escHtml(n.url || "/manager")}" class="sanova-mgr-noti-item ${isUnread ? "is-unread" : ""}" data-noti-id="${escHtml(n.id)}">
                        <div class="sanova-mgr-noti-top">
                            <span class="sanova-mgr-ntag ${getTagClass(n)}">${escHtml(n.tag || "Thông báo")}</span>
                            <span class="sanova-mgr-ntime">${escHtml(n.time || "")}</span>
                        </div>
                        <div class="sanova-mgr-ntitle">${isUnread ? '<span class="sanova-mgr-udot"></span>' : ""}${escHtml(n.title || "")}</div>
                        <div class="sanova-mgr-nmsg">${escHtml(n.message || "")}</div>
                    </a>
                `;
            }).join("");

            listEl.querySelectorAll(".sanova-mgr-noti-item").forEach(function (a) {
                a.addEventListener("click", function () {
                    const nid = a.getAttribute("data-noti-id");
                    if (nid) {
                        const rs = getReadSet();
                        rs.add(nid);
                        saveReadSet(rs);
                    }
                });
            });
        }

        async function refreshManagerNotifications() {
            try {
                const res = await global.fetch("/manager/api/notifications");
                if (!res.ok) return;
                const data = await res.json();
                if (!data || !data.success) return;
                cachedNotis = Array.isArray(data.notifications) ? data.notifications : [];
                cachedCounts = data.counts || {
                    ALL: cachedNotis.length,
                    APPROVAL: Number(data.approvals_count || 0),
                    STOCKTAKE: Number(data.stocktake_count || 0),
                    INVENTORY: Number(data.inventory_alert_count || 0),
                    CLOSING: Number(data.closing_count || 0),
                };
                renderBellState();
            } catch (_) {}
        }

        global.refreshManagerNotifications = refreshManagerNotifications;
        global.syncManagerSidebar = refreshManagerNotifications;

        const btn = document.getElementById("sanovaMgrBellBtn");
        const dd = document.getElementById("sanovaMgrNotiDd");
        const markBtn = document.getElementById("sanovaMgrMarkReadBtn");

        btn.addEventListener("click", function (e) {
            e.preventDefault();
            e.stopPropagation();
            dd.classList.toggle("open");
            if (dd.classList.contains("open")) {
                refreshManagerNotifications();
            }
        });

        markBtn.addEventListener("click", function (e) {
            e.stopPropagation();
            const rs = getReadSet();
            cachedNotis.forEach(function (n) { if (n.id) rs.add(n.id); });
            saveReadSet(rs);
            renderBellState();
        });

        wrap.querySelectorAll(".sanova-mgr-ntab").forEach(function (tabBtn) {
            tabBtn.addEventListener("click", function (e) {
                e.stopPropagation();
                activeGrp = tabBtn.getAttribute("data-grp") || "ALL";
                wrap.querySelectorAll(".sanova-mgr-ntab").forEach(function (b) {
                    b.classList.toggle("active", b === tabBtn);
                });
                renderBellState();
            });
        });

        document.addEventListener("click", function (e) {
            if (!wrap.contains(e.target)) {
                dd.classList.remove("open");
            }
        });

        refreshManagerNotifications();
        setInterval(refreshManagerNotifications, 15000);
    }

    // Tự động nạp bộ đa ngôn ngữ & giao diện toàn hệ thống (/js/manager_i18n.js) cho mọi trang Manager / Staff / Dispatcher
    function ensureSystemI18nLoaded() {
        if (global.__SANOVA_SYSTEM_I18N_LOADED__ || document.querySelector('script[src*="/js/manager_i18n.js"]')) {
            return;
        }
        const sc = document.createElement("script");
        sc.src = "/js/manager_i18n.js?v=5";
        sc.async = false;
        document.head.appendChild(sc);
    }
    ensureSystemI18nLoaded();

    document.addEventListener("DOMContentLoaded", function () {
        document.querySelectorAll('a[href="/logout"]').forEach(function (a) {
            a.addEventListener("click", handleLogout);
        });
        ensureRoleAuth().then(function (user) {
            if (user && global.SanovaI18n) {
                if (!localStorage.getItem("sanova_lang") && (user.lang === "en" || user.lang === "vi")) {
                    global.SanovaI18n.setLanguage(user.lang, false);
                }
                if (!localStorage.getItem("sanova_theme") && (user.theme === "dark" || user.theme === "light")) {
                    global.SanovaI18n.setTheme(user.theme, false);
                }
            }
        });
        initUnifiedManagerBell();
    });

    global.SanovaRoleCommon = {
        ensureRoleAuth,
        handleLogout,
        getToken,
    };
})(window);
