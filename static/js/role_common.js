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
            localStorage.setItem("sanova_user", JSON.stringify(user));

            // Đồng bộ tên hiển thị người dùng đang đăng nhập trên thanh header / profile pill
            document.querySelectorAll("[data-sanova-user-name]").forEach(function (el) {
                el.textContent = user.name || user.username || el.textContent;
            });
            return user;
        } catch (_) {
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

    // =========================================================================
    // ĐỒNG BỘ BỘ CHỌN KHO & SIDEBAR CHO TOÀN BỘ 9 TRANG QUẢN LÝ KHO (/manager*)
    // =========================================================================
    const WH_STORAGE_KEY = "sanova_selected_warehouse";
    const WH_LIST_CACHE_KEY = "sanova_warehouses_cache_v1";

    function formatWarehouseLabel(w) {
        const wid = String((w && (w.warehouse_id || w.id)) || "").trim().toUpperCase();
        let wname = String((w && (w.warehouse_name || w.name)) || wid).trim();
        if (wid) {
            wname = wname.replace(new RegExp("\\s*\\(" + wid.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "\\)\\s*$", "i"), "").trim();
            if (wname.toUpperCase().startsWith(wid + " ")) {
                wname = wname.slice(wid.length).replace(/^[\s–\-]+/, "").trim();
            }
        }
        return wid ? (wname && wname.toUpperCase() !== wid ? `${wid} – ${wname}` : wid) : wname;
    }

    function getCachedWarehouses() {
        try {
            const raw = sessionStorage.getItem(WH_LIST_CACHE_KEY);
            if (raw) {
                const arr = JSON.parse(raw);
                if (Array.isArray(arr) && arr.length) return arr;
            }
        } catch (_) {}
        return [
            { id: "KHO-01", name: "Kho chính" },
            { id: "KHO-RT", name: "Kho trả hàng" },
        ];
    }

    function initUnifiedManagerSidebar() {
        if (!global.location || !global.location.pathname.startsWith("/manager")) return;
        const navList = document.querySelector(".sidebar .nav-list");
        if (!navList) return;
        const hasDataMgmt = Array.from(navList.querySelectorAll("a")).some(function (a) {
            return (a.textContent || "").includes("Quản lý dữ liệu");
        });
        if (!hasDataMgmt) {
            const li = document.createElement("li");
            li.innerHTML =
                '<a href="/manager/data-management" class="nav-link">' +
                '<div class="nav-link-left">' +
                '<svg class="nav-icon" width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><ellipse cx="12" cy="5" rx="9" ry="3"></ellipse><path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3"></path><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"></path></svg>' +
                '<div class="nav-text-group"><span class="nav-title">Quản lý dữ liệu</span><span class="nav-subtitle">Import Excel · Đồng bộ</span></div>' +
                '</div></a>';
            navList.appendChild(li);
        }
    }

    function initUnifiedManagerWarehouseSelector() {
        if (!global.location || !global.location.pathname.startsWith("/manager")) return;

        if (!document.getElementById("sanovaMgrWhStyle")) {
            const st = document.createElement("style");
            st.id = "sanovaMgrWhStyle";
            st.textContent = `
                .top-header {
                    display: flex !important;
                    justify-content: space-between !important;
                    align-items: center !important;
                    flex-wrap: nowrap !important;
                    gap: 14px !important;
                }
                .top-header > div:first-child {
                    flex: 1 1 auto !important;
                    min-width: 0 !important;
                }
                .header-controls {
                    display: flex !important;
                    align-items: center !important;
                    justify-content: flex-end !important;
                    flex-wrap: nowrap !important;
                    flex-shrink: 0 !important;
                    margin-left: auto !important;
                    gap: 8px !important;
                }
                @media (max-width: 980px) {
                    .top-header { flex-wrap: wrap !important; }
                    .header-controls { flex-wrap: wrap !important; width: 100%; justify-content: flex-end !important; }
                }
                .sanova-wh-pill {
                    height: 38px !important;
                    border: 1px solid #d9e3e0 !important;
                    background: #ffffff !important;
                    border-radius: 999px !important;
                    padding: 0 13px !important;
                    display: inline-flex !important;
                    align-items: center !important;
                    gap: 6px !important;
                    box-shadow: 0 1px 3px rgba(15, 23, 42, 0.03);
                    transition: border-color 0.15s ease;
                }
                .sanova-wh-pill:hover { border-color: #10b981 !important; }
                .sanova-wh-pill select {
                    border: none !important;
                    outline: none !important;
                    background: transparent !important;
                    font-size: 12.8px !important;
                    font-weight: 700 !important;
                    color: #0f172a !important;
                    cursor: pointer !important;
                    padding-right: 4px !important;
                    font-family: inherit !important;
                }
            `;
            document.head.appendChild(st);
        }

        const hdrControls = document.querySelector(".header-controls");
        if (!hdrControls) return;

        // Tìm dropdown chọn kho hiện có trên thanh header của trang
        let whSel =
            hdrControls.querySelector("#topWhFilter") ||
            hdrControls.querySelector("#topWhSelect") ||
            hdrControls.querySelector("#whSelect") ||
            hdrControls.querySelector("#whFilterTop");

        let pillWrap = null;
        if (whSel) {
            pillWrap = whSel.closest(".ctrl-pill, .wh-select-pill");
            if (pillWrap) {
                pillWrap.classList.add("sanova-wh-pill");
                const hasPin = Array.from(pillWrap.childNodes).some(function (n) {
                    return n.nodeType === 1 && n !== whSel && ((n.textContent || "").includes("📍") || n.classList.contains("sanova-wh-pin"));
                });
                if (!hasPin) {
                    const pin = document.createElement("span");
                    pin.className = "sanova-wh-pin";
                    pin.textContent = "📍";
                    pillWrap.insertBefore(pin, whSel);
                }
            }
        } else {
            // Trang chưa có dropdown kho (ví dụ: Tài khoản cá nhân / hoặc thẻ tĩnh) -> chèn pill đồng bộ vào đầu .header-controls
            const staticPill = Array.from(hdrControls.querySelectorAll(".ctrl-pill")).find(function (el) {
                return (el.textContent || "").includes("Kho chính") || (el.textContent || "").includes("KHO-01");
            });
            if (staticPill) {
                staticPill.classList.add("sanova-wh-pill");
                staticPill.innerHTML = '<span class="sanova-wh-pin">📍</span><select id="topWhSelect" aria-label="Chọn kho"></select>';
                whSel = staticPill.querySelector("select");
                pillWrap = staticPill;
            } else {
                pillWrap = document.createElement("div");
                pillWrap.className = "ctrl-pill sanova-wh-pill";
                pillWrap.innerHTML = '<span class="sanova-wh-pin">📍</span><select id="topWhSelect" aria-label="Chọn kho"></select>';
                hdrControls.insertBefore(pillWrap, hdrControls.firstChild);
                whSel = pillWrap.querySelector("select");
            }
        }

        if (!whSel) return;
        whSel.setAttribute("data-sanova-wh-sync", "1");

        function populateOptions(whList, triggerOnMismatch) {
            const saved = localStorage.getItem(WH_STORAGE_KEY) || "ALL";
            const prevVal = whSel.value;
            const optsHtml =
                '<option value="ALL">Tất cả kho</option>' +
                whList.map(function (w) {
                    const id = String(w.warehouse_id || w.id || "").trim().toUpperCase();
                    const lbl = formatWarehouseLabel(w);
                    return '<option value="' + id.replace(/"/g, "&quot;") + '">' + lbl.replace(/</g, "&lt;") + "</option>";
                }).join("");
            whSel.innerHTML = optsHtml;
            const validVals = Array.from(whSel.options).map(function (o) { return o.value; });
            const targetVal = validVals.includes(saved) ? saved : "ALL";
            whSel.value = targetVal;
            if (triggerOnMismatch && targetVal !== prevVal && targetVal !== "ALL") {
                setTimeout(function () {
                    whSel.dispatchEvent(new Event("change", { bubbles: true }));
                }, 80);
            }
        }

        // Gắn listener đồng bộ localStorage khi người dùng đổi kho trên bất kỳ trang nào
        if (!whSel.dataset.sanovaWhBound) {
            whSel.dataset.sanovaWhBound = "1";
            whSel.addEventListener("change", function () {
                const v = whSel.value || "ALL";
                try { localStorage.setItem(WH_STORAGE_KEY, v); } catch (_) {}
                global.dispatchEvent(new CustomEvent("sanova:warehouse-changed", { detail: { warehouseId: v } }));
            });
        }

        // 1. Render ngay từ cache để tránh giật màn hình
        populateOptions(getCachedWarehouses(), true);

        // 2. Nạp danh sách kho thực tế mới nhất từ Cloudflare D1 (/manager/api/warehouse-config)
        global.fetch("/manager/api/warehouse-config")
            .then(function (r) { return r.ok ? r.json() : null; })
            .then(function (data) {
                const whs = data && data.config && Array.isArray(data.config.warehouses) ? data.config.warehouses : [];
                if (!whs.length) return;
                const clean = whs.map(function (w) {
                    return { id: w.warehouse_id, name: w.warehouse_name };
                });
                try { sessionStorage.setItem(WH_LIST_CACHE_KEY, JSON.stringify(clean)); } catch (_) {}
                populateOptions(clean, false);
            })
            .catch(function () {});

        // Expose helper để các trang khác gọi khi cập nhật lại danh sách kho
        global.SanovaWarehouseSync = {
            getSelected: function () { return localStorage.getItem(WH_STORAGE_KEY) || "ALL"; },
            setSelected: function (wid) {
                const v = wid || "ALL";
                try { localStorage.setItem(WH_STORAGE_KEY, v); } catch (_) {}
                if (whSel && Array.from(whSel.options).some(function (o) { return o.value === v; })) {
                    whSel.value = v;
                }
            },
            refreshList: function (whs) {
                if (Array.isArray(whs) && whs.length) {
                    const clean = whs.map(function (w) {
                        return { id: w.warehouse_id || w.id, name: w.warehouse_name || w.name };
                    });
                    try { sessionStorage.setItem(WH_LIST_CACHE_KEY, JSON.stringify(clean)); } catch (_) {}
                    populateOptions(clean, false);
                }
            },
        };
    }

    // Tự động nạp bộ đa ngôn ngữ & giao diện toàn hệ thống (/js/manager_i18n.js) cho mọi trang Manager / Staff / Dispatcher
    let _pendingUserPrefs = null;
    function applyPendingUserPrefs() {
        if (!_pendingUserPrefs || !global.SanovaI18n) return;
        const user = _pendingUserPrefs;
        _pendingUserPrefs = null;
        if (user.lang === "en" || user.lang === "vi") {
            global.SanovaI18n.setLanguage(user.lang, false);
        }
        if (!localStorage.getItem("sanova_theme") && (user.theme === "dark" || user.theme === "light")) {
            global.SanovaI18n.setTheme(user.theme, false);
        }
        global.SanovaI18n.translate();
    }
    function ensureSystemI18nLoaded() {
        if (global.__SANOVA_SYSTEM_I18N_LOADED__ || document.querySelector('script[src*="/js/manager_i18n.js"]')) {
            return;
        }
        const sc = document.createElement("script");
        sc.src = "/js/manager_i18n.js?v=7";
        sc.async = false;
        sc.onload = function () {
            applyPendingUserPrefs();
            if (global.SanovaI18n) global.SanovaI18n.translate();
        };
        document.head.appendChild(sc);
    }
    ensureSystemI18nLoaded();

    document.addEventListener("DOMContentLoaded", function () {
        document.querySelectorAll('a[href="/logout"]').forEach(function (a) {
            a.addEventListener("click", handleLogout);
        });
        ensureRoleAuth().then(function (user) {
            if (user) {
                _pendingUserPrefs = user;
                applyPendingUserPrefs();
            }
        });
        initUnifiedManagerSidebar();
        initUnifiedManagerWarehouseSelector();
        initUnifiedManagerBell();
        initUnifiedDispatcherBell();
        initUnifiedStaffSidebar();
        initUnifiedStaffBell();
        if (global.SanovaI18n) global.SanovaI18n.translate();
    });

    function initUnifiedDispatcherBell() {
        if (!global.location || !global.location.pathname.startsWith("/dispatcher")) return;
        if (document.getElementById("sanovaDispBellWrap")) return;

        // Thay thế hoàn toàn các chuông cũ cục bộ (#bellPopover / .bell-wrap / #bellBtn) để ĐỒNG BỘ 100% trên cả 7 trang Điều phối
        const legacyBellPopover = document.getElementById("bellPopover");
        const legacyWrapper = legacyBellPopover ? legacyBellPopover.parentElement : null;
        const userPill = document.querySelector(".top-header .user-pill, .top-navbar .user-chip, .user-pill, .user-chip, .profile-pill");
        if (!legacyWrapper && (!userPill || !userPill.parentNode)) return;

        if (!document.getElementById("sanovaDispBellStyle")) {
            const st = document.createElement("style");
            st.id = "sanovaDispBellStyle";
            st.textContent = `
                .sanova-disp-bell-wrap { position: relative; display: inline-flex; align-items: center; }
                .sanova-disp-bell-btn {
                    width: 38px; height: 38px; border-radius: 10px;
                    border: 1px solid #dfe8e4; background: #ffffff; color: #334155;
                    display: inline-grid; place-items: center; cursor: pointer; position: relative;
                }
                .sanova-disp-bell-btn:hover { border-color: #10b981; color: #065f46; background: #f0fdf4; }
                .sanova-disp-bell-dot {
                    position: absolute; top: -4px; right: -4px; min-width: 18px; height: 18px; padding: 0 4px;
                    border-radius: 999px; background: #dc2626; color: #ffffff; font-size: 10px; font-weight: 800;
                    display: none; align-items: center; justify-content: center;
                }
                .sanova-disp-bell-pop {
                    position: absolute; top: 46px; right: 0; width: 410px; max-width: 92vw; background: #ffffff;
                    border: 1px solid #dfe8e4; border-radius: 16px; box-shadow: 0 18px 44px rgba(15,23,42,0.18);
                    display: none; z-index: 900; overflow: hidden; text-align: left;
                }
                .sanova-disp-bell-pop.open { display: block; }
                .sanova-disp-fb {
                    display: flex; gap: 9px; align-items: flex-start; padding: 10px 11px; border-radius: 11px;
                    background: #ffffff; border: 1px solid #e2ece8; font-size: 12px; margin-bottom: 7px; cursor: pointer;
                    transition: background 0.12s, border-color 0.12s;
                }
                .sanova-disp-fb:hover { background: #f8fafc; border-color: #cbd5e1; }
                .sanova-disp-fb.unread { background: #f0fdf8; border-color: #bce5d5; }
                .sanova-disp-modal-bg {
                    position: fixed; inset: 0; background: rgba(15,23,42,0.45); display: none;
                    align-items: center; justify-content: center; z-index: 9999; padding: 16px;
                }
                .sanova-disp-modal-bg.open { display: flex; }
                .sanova-disp-modal {
                    background: #fff; border-radius: 16px; width: 460px; max-width: 95vw;
                    box-shadow: 0 24px 60px rgba(15,23,42,0.28); overflow: hidden; border: 1px solid #e2e8f0;
                }
            `;
            document.head.appendChild(st);
        }

        const wrap = document.createElement("div");
        wrap.id = "sanovaDispBellWrap";
        wrap.className = "sanova-disp-bell-wrap";
        wrap.innerHTML = `
            <button type="button" class="sanova-disp-bell-btn" id="sanovaDispBellBtn" title="Thông báo đồng bộ Điều phối">
                <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"></path><path d="M13.73 21a2 2 0 0 1-3.46 0"></path></svg>
                <span class="sanova-disp-bell-dot" id="sanovaDispBellDot">0</span>
            </button>
            <div class="sanova-disp-bell-pop" id="sanovaDispBellPop">
                <div style="padding:12px 14px;border-bottom:1px solid #e2ece8;display:flex;justify-content:space-between;align-items:center;gap:8px;">
                    <div>
                        <strong style="font-size:13.5px;color:#053829;">Thông báo Điều phối</strong>
                        <span id="sanovaDispUnreadPill" style="margin-left:6px;font-size:11px;font-weight:700;padding:2px 8px;border-radius:999px;background:#fef2f2;color:#dc2626;display:none;">0 chưa đọc</span>
                    </div>
                    <button type="button" id="sanovaDispReadAllBtn" style="border:none;background:none;color:#066e56;font-size:11.5px;font-weight:700;cursor:pointer;">Đánh dấu đã đọc tất cả</button>
                </div>
                <div id="sanovaDispBellTabs" style="display:flex;gap:6px;padding:8px 12px;background:#f8faf9;border-bottom:1px solid #e2ece8;">
                    <button type="button" data-dtab="UNREAD" class="sanova-disp-tab active" style="border:1px solid #a7f3d0;background:#ecfdf5;color:#065f46;padding:4px 10px;border-radius:999px;font-size:11.5px;font-weight:700;cursor:pointer;">Chưa đọc (0)</button>
                    <button type="button" data-dtab="ALL" class="sanova-disp-tab" style="border:1px solid transparent;background:transparent;color:#64748b;padding:4px 10px;border-radius:999px;font-size:11.5px;font-weight:700;cursor:pointer;">Tất cả (0)</button>
                    <button type="button" data-dtab="WARN" class="sanova-disp-tab" style="border:1px solid transparent;background:transparent;color:#64748b;padding:4px 10px;border-radius:999px;font-size:11.5px;font-weight:700;cursor:pointer;">Cảnh báo</button>
                </div>
                <div id="sanovaDispBellList" style="max-height:350px;overflow-y:auto;padding:10px 11px;"></div>
                <div style="padding:8px 14px;border-top:1px solid #e2ece8;background:#f8faf9;text-align:right;">
                    <a href="/dispatcher/reports" style="font-size:12px;font-weight:700;color:#066e56;text-decoration:none;">Xem toàn bộ lịch sử ›</a>
                </div>
            </div>
        `;

        // Modal xác nhận chi tiết & dẫn tới vị trí thông báo (giống hệt Admin)
        let modalBg = document.getElementById("sanovaDispNotiModalBg");
        if (!modalBg) {
            modalBg = document.createElement("div");
            modalBg.id = "sanovaDispNotiModalBg";
            modalBg.className = "sanova-disp-modal-bg";
            modalBg.innerHTML = `
                <div class="sanova-disp-modal">
                    <div style="padding:14px 18px;border-bottom:1px solid #e2e8f0;display:flex;justify-content:space-between;align-items:center;">
                        <strong id="sdmTitle" style="font-size:15px;color:#053829;">Chi tiết thông báo</strong>
                        <button type="button" id="sdmCloseX" style="border:none;background:none;font-size:18px;color:#64748b;cursor:pointer;">✕</button>
                    </div>
                    <div style="padding:16px 18px;font-size:13px;line-height:1.6;color:#334155;">
                        <div id="sdmMeta" style="font-size:11.5px;color:#64748b;margin-bottom:8px;"></div>
                        <div id="sdmDetail" style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:10px;padding:11px 13px;"></div>
                    </div>
                    <div style="padding:12px 18px;border-top:1px solid #e2e8f0;background:#f8fafc;display:flex;justify-content:flex-end;gap:8px;">
                        <button type="button" id="sdmCloseBtn" style="height:36px;padding:0 14px;border-radius:9px;border:1px solid #cbd5e1;background:#fff;color:#334155;font-weight:700;cursor:pointer;">Đóng</button>
                        <a href="/dispatcher/order-tracking" id="sdmGoBtn" style="height:36px;padding:0 16px;border-radius:9px;background:#066e56;color:#fff;font-weight:700;text-decoration:none;display:inline-flex;align-items:center;">Đi tới vị trí xử lý →</a>
                    </div>
                </div>
            `;
            document.body.appendChild(modalBg);
        }

        if (legacyWrapper && legacyWrapper.parentNode) {
            legacyWrapper.parentNode.replaceChild(wrap, legacyWrapper);
        } else if (userPill.parentNode.classList.contains("top-header") || userPill.parentNode.classList.contains("top-navbar")) {
            const group = document.createElement("div");
            group.style.cssText = "display:inline-flex;align-items:center;gap:8px;flex-shrink:0;";
            userPill.parentNode.insertBefore(group, userPill);
            group.appendChild(wrap);
            group.appendChild(userPill);
        } else {
            userPill.parentNode.insertBefore(wrap, userPill);
        }

        const SYNC_KEY = "sanova_disp_noti_sync_v2";
        const btn = document.getElementById("sanovaDispBellBtn");
        const pop = document.getElementById("sanovaDispBellPop");
        const dot = document.getElementById("sanovaDispBellDot");
        const pill = document.getElementById("sanovaDispUnreadPill");
        const listEl = document.getElementById("sanovaDispBellList");
        const readBtn = document.getElementById("sanovaDispReadAllBtn");
        const sdmGoBtn = document.getElementById("sdmGoBtn");
        const sdmCloseBtn = document.getElementById("sdmCloseBtn");
        const sdmCloseX = document.getElementById("sdmCloseX");

        const escHtml = (s) => String(s || "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
        let _dispItems = [];
        let _dispTab = "UNREAD";
        let _activeModalItem = null;
        const _pendingDispReads = new Map();

        function markDispReadServer(nid) {
            if (!nid) return Promise.resolve();
            if (_pendingDispReads.has(nid)) return _pendingDispReads.get(nid);
            const p = global.fetch("/api/coordinator/notifications/read", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ id: nid }),
                keepalive: true
            })
                .then((r) => r.json().catch(() => ({})))
                .then(() => {
                    try { localStorage.setItem(SYNC_KEY, `${nid}:${Date.now()}`); } catch (_) {}
                })
                .catch(() => {})
                .finally(() => { _pendingDispReads.delete(nid); });
            _pendingDispReads.set(nid, p);
            return p;
        }

        function openDispDetailModal(fb) {
            _activeModalItem = fb;
            document.getElementById("sdmTitle").textContent = fb.title || fb.event_type || "Thông báo Điều phối";
            document.getElementById("sdmMeta").textContent = `${fb.actor || "Hệ thống"} · ${fb.time || ""}${fb.ticket_id ? ` · Phiếu ${fb.ticket_id}` : ""}`;
            document.getElementById("sdmDetail").textContent = fb.detail || fb.system_response || "Cập nhật nghiệp vụ kho.";
            sdmGoBtn.setAttribute("href", fb.url || fb.href || "/dispatcher/order-tracking");
            pop.classList.remove("open");
            modalBg.classList.add("open");
        }

        function closeDispDetailModal() {
            modalBg.classList.remove("open");
        }
        sdmCloseBtn.addEventListener("click", closeDispDetailModal);
        sdmCloseX.addEventListener("click", closeDispDetailModal);
        modalBg.addEventListener("click", function (e) { if (e.target === modalBg) closeDispDetailModal(); });

        sdmGoBtn.addEventListener("click", async function (e) {
            e.preventDefault();
            const target = sdmGoBtn.getAttribute("href") || "/dispatcher/order-tracking";
            if (_activeModalItem) {
                if (!_activeModalItem.read) {
                    _activeModalItem.read = true;
                    renderDispItems();
                }
                await Promise.race([markDispReadServer(_activeModalItem.id), new Promise((r) => setTimeout(r, 650))]);
            }
            closeDispDetailModal();
            global.location.href = target;
        });

        function renderDispItems() {
            const unreadCnt = _dispItems.filter((fb) => !fb.read).length;
            dot.textContent = unreadCnt > 99 ? "99+" : String(unreadCnt);
            dot.style.display = unreadCnt > 0 ? "flex" : "none";
            if (pill) {
                pill.textContent = `${unreadCnt} chưa đọc`;
                pill.style.display = unreadCnt > 0 ? "inline-flex" : "none";
            }
            const tUnread = wrap.querySelector('[data-dtab="UNREAD"]');
            const tAll = wrap.querySelector('[data-dtab="ALL"]');
            if (tUnread) tUnread.textContent = `Chưa đọc (${unreadCnt})`;
            if (tAll) tAll.textContent = `Tất cả (${_dispItems.length})`;

            const filtered = _dispItems.filter((fb) => {
                if (_dispTab === "UNREAD") return !fb.read;
                if (_dispTab === "WARN") return fb.level === "HIGH" || /thiếu|sai lệch/i.test(`${fb.event_type || ""} ${fb.title || ""}`);
                return true;
            });
            if (!filtered.length) {
                listEl.innerHTML = `<div style="text-align:center;color:#64748b;padding:22px;font-size:12px;">${_dispTab === "UNREAD" ? "Bạn đã đọc tất cả thông báo." : "Chưa có thông báo nào."}</div>`;
                return;
            }
            listEl.innerHTML = filtered.slice(0, 20).map((fb) => {
                const col = fb.level === "HIGH" ? "#dc2626" : (fb.level === "OK" ? "#059669" : "#2563eb");
                return `
                    <div data-nid="${escHtml(fb.id || "")}" class="sanova-disp-fb ${!fb.read ? "unread" : ""}">
                        <span style="width:8px;height:8px;border-radius:50%;background:${!fb.read ? col : "#cbd5e1"};margin-top:5px;flex-shrink:0;"></span>
                        <div style="min-width:0;flex:1;">
                            ${fb.event_type ? `<div style="font-size:10px;font-weight:800;color:#065f46;margin-bottom:2px;">${escHtml(fb.event_type)}</div>` : ""}
                            <div style="font-weight:700;color:#0f172a;">${escHtml(fb.title || "Cập nhật nghiệp vụ")}</div>
                            <div style="color:#475569;margin-top:2px;">${escHtml(fb.detail || "")}</div>
                            <div style="color:#94a3b8;font-size:10.5px;margin-top:2px;">${escHtml(fb.actor || "Hệ thống")} · ${escHtml(fb.time || "")}</div>
                        </div>
                    </div>
                `;
            }).join("");

            listEl.querySelectorAll(".sanova-disp-fb").forEach((el) => {
                el.addEventListener("click", function (e) {
                    e.stopPropagation();
                    const nid = el.getAttribute("data-nid");
                    const it = _dispItems.find((x) => String(x.id || "") === String(nid));
                    if (!it) return;
                    if (!it.read) {
                        it.read = true;
                        renderDispItems();
                        markDispReadServer(nid);
                    }
                    openDispDetailModal(it);
                });
            });
        }

        wrap.querySelectorAll(".sanova-disp-tab").forEach((tb) => {
            tb.addEventListener("click", function (e) {
                e.stopPropagation();
                _dispTab = tb.getAttribute("data-dtab") || "UNREAD";
                wrap.querySelectorAll(".sanova-disp-tab").forEach((x) => {
                    const act = x === tb;
                    x.style.background = act ? "#ecfdf5" : "transparent";
                    x.style.borderColor = act ? "#a7f3d0" : "transparent";
                    x.style.color = act ? "#065f46" : "#64748b";
                });
                renderDispItems();
            });
        });

        async function loadDispatcherBell() {
            if (document.hidden) return;
            try {
                const res = await global.fetch("/api/coordinator/notifications?_t=" + Date.now(), { cache: "no-store" });
                if (!res.ok) return;
                const d = await res.json();
                _dispItems = d.notifications || d.items || [];
                renderDispItems();
            } catch (_) {}
        }

        btn.addEventListener("click", function (e) {
            e.stopPropagation();
            pop.classList.toggle("open");
            if (pop.classList.contains("open")) loadDispatcherBell();
        });
        document.addEventListener("click", function (e) {
            if (!e.target.closest("#sanovaDispBellWrap")) pop.classList.remove("open");
        });
        readBtn.addEventListener("click", async function (e) {
            e.stopPropagation();
            _dispItems.forEach((x) => { x.read = true; });
            renderDispItems();
            try {
                await global.fetch("/api/coordinator/notifications/read", {
                    method: "POST", headers: { "Content-Type": "application/json" }, body: "{}"
                });
                try { localStorage.setItem(SYNC_KEY, `ALL:${Date.now()}`); } catch (_) {}
            } catch (_) {}
            pop.classList.remove("open");
        });

        global.addEventListener("storage", function (e) {
            if (e.key === SYNC_KEY) loadDispatcherBell();
        });

        global.refreshDispatcherNotifications = loadDispatcherBell;
        loadDispatcherBell();
        setInterval(loadDispatcherBell, 15000);
    }

    function initUnifiedStaffSidebar() {
        const p = (global.location && global.location.pathname) || "";
        const isRolePage = p.startsWith("/staff/") || p.startsWith("/manager") || p.startsWith("/dispatcher");
        if (!isRolePage || p.startsWith("/staff/mobile-scanner")) return;
        const aside = document.querySelector("aside.sidebar");
        if (!aside || document.getElementById("sanovaUnifiedStaffSidebarStyle")) return;

        // Đồng bộ 100% phần đầu sidebar (Logo SANOVA + role pill) cho Nhân viên kho và Quản lý kho
        if (p.startsWith("/staff/") || p.startsWith("/manager")) {
            const roleLabel = p.startsWith("/manager") ? "QUẢN LÝ KHO" : "NHÂN VIÊN KHO";
            const oldBrand = aside.querySelector(".brand-header, .brand-wrap, .sb-brand");
            if (oldBrand) {
                oldBrand.className = "brand-wrap";
                oldBrand.innerHTML = `<div class="brand-title">SANOVA</div><span class="role-pill">${roleLabel}</span>`;
            }
            aside.querySelectorAll(".nav-category").forEach(function (el) {
                el.style.display = "none";
            });
        }

        const st = document.createElement("style");
        st.id = "sanovaUnifiedStaffSidebarStyle";
        st.textContent = `
            #modeBadge, .mode-pill, #dataModeBadge { display: none !important; }
            aside.sidebar {
                width: 248px !important;
                min-width: 248px !important;
                max-width: 248px !important;
                flex: 0 0 248px !important;
                height: 100vh !important;
                min-height: 100vh !important;
                position: sticky !important;
                top: 0 !important;
                background: #032e22 !important;
                color: #d1fae5 !important;
                padding: 20px 14px 16px !important;
                display: flex !important;
                flex-direction: column !important;
                justify-content: space-between !important;
                box-sizing: border-box !important;
                overflow-y: auto !important;
            }
            aside.sidebar .sidebar-top {
                display: flex !important;
                flex-direction: column !important;
                flex: 1 !important;
            }
            aside.sidebar .brand-wrap,
            aside.sidebar .sb-brand,
            aside.sidebar .brand-header {
                padding: 4px 10px 18px !important;
                margin: 0 !important;
                border: none !important;
                display: flex !important;
                flex-direction: column !important;
                align-items: flex-start !important;
                gap: 6px !important;
            }
            aside.sidebar .brand-title,
            aside.sidebar .sb-logo,
            aside.sidebar .brand-name {
                font-size: 23px !important;
                font-weight: 800 !important;
                letter-spacing: 0.6px !important;
                color: #ffffff !important;
                line-height: 1.1 !important;
                margin: 0 !important;
            }
            aside.sidebar .role-pill,
            aside.sidebar .sb-role-pill {
                display: inline-flex !important;
                align-items: center !important;
                padding: 4px 11px !important;
                border-radius: 999px !important;
                background: rgba(255, 255, 255, 0.12) !important;
                color: #d1fae5 !important;
                font-size: 10.5px !important;
                font-weight: 700 !important;
                letter-spacing: 0.5px !important;
                text-transform: uppercase !important;
                margin: 0 !important;
            }
            aside.sidebar .nav-list {
                list-style: none !important;
                display: flex !important;
                flex-direction: column !important;
                gap: 4px !important;
                padding: 0 !important;
                margin: 0 !important;
                flex: 1 !important;
            }
            aside.sidebar .nav-item {
                margin: 0 !important;
                padding: 0 !important;
            }
            aside.sidebar .nav-category {
                font-size: 10.5px !important;
                font-weight: 700 !important;
                letter-spacing: 0.6px !important;
                padding: 10px 13px 4px !important;
                color: rgba(209, 250, 229, 0.55) !important;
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
                color: #d1fae5 !important;
                text-decoration: none !important;
                box-sizing: border-box !important;
            }
            aside.sidebar .nav-title {
                font-size: 13.5px !important;
                font-weight: 600 !important;
                line-height: 1.3 !important;
            }
            aside.sidebar .nav-link svg {
                width: 17px !important;
                height: 17px !important;
                flex-shrink: 0 !important;
            }
            aside.sidebar .nav-link:hover {
                background: rgba(255, 255, 255, 0.08) !important;
                color: #ffffff !important;
            }
            aside.sidebar .nav-link.active {
                background: #0c7c69 !important;
                color: #ffffff !important;
                font-weight: 700 !important;
            }
            aside.sidebar .sb-footer,
            aside.sidebar .sidebar-footer {
                border-top: 1px solid rgba(255, 255, 255, 0.12) !important;
                padding: 12px 0 0 !important;
                margin-top: 12px !important;
                display: flex !important;
                flex-direction: column !important;
                gap: 4px !important;
            }
            aside.sidebar .nav-link.logout-link {
                color: #fca5a5 !important;
            }
            aside.sidebar .nav-link.logout-link:hover {
                background: rgba(239, 68, 68, 0.16) !important;
                color: #fecaca !important;
            }
        `;
        document.head.appendChild(st);
    }

    function initUnifiedStaffBell() {
        if (!global.location || !global.location.pathname.startsWith("/staff")) return;
        // Trang staff_dashboard đã có sẵn #bellDd riêng
        if (document.getElementById("bellDd") || document.getElementById("sanovaStaffBellWrap")) return;

        // Tìm nút chuông tĩnh hiện có (<a href="/staff/dashboard" class="circle-icon-btn|icon-bell">...</a>) hoặc user-chip / top-actions để gắn chuông đồng bộ
        const staticBellLink = document.querySelector('a.circle-icon-btn[href="/staff/dashboard"], a.icon-bell[href="/staff/dashboard"]');
        const userChip = document.querySelector(".top-actions .user-chip, .top-navbar .user-chip, .header-right .user-chip, .user-chip, .user-pill");
        const anchor = staticBellLink || userChip;
        if (!anchor || !anchor.parentNode) return;

        if (!document.getElementById("sanovaStaffBellStyle")) {
            const st = document.createElement("style");
            st.id = "sanovaStaffBellStyle";
            st.textContent = `
                .sanova-staff-bell-wrap { position: relative; display: inline-flex; align-items: center; }
                .sanova-staff-bell-btn {
                    width: 38px; height: 38px; border-radius: 12px;
                    border: 1px solid #dfe8e4; background: #ffffff; color: #334155;
                    display: inline-grid; place-items: center; cursor: pointer; position: relative;
                }
                .sanova-staff-bell-btn:hover { border-color: #93d0be; background: #f8fbfa; }
                .sanova-staff-bell-dot {
                    position: absolute; top: -4px; right: -4px; min-width: 18px; height: 18px; padding: 0 4px;
                    border-radius: 999px; background: #dc2626; color: #ffffff; font-size: 10px; font-weight: 800;
                    display: none; align-items: center; justify-content: center;
                }
                .sanova-staff-bell-pop {
                    position: absolute; top: 46px; right: 0; width: 390px; max-width: 92vw; background: #ffffff;
                    border: 1px solid #dfe8e4; border-radius: 16px; box-shadow: 0 18px 44px rgba(15,23,42,0.18);
                    display: none; z-index: 420; overflow: hidden; text-align: left;
                }
                .sanova-staff-bell-pop.open { display: block; }
                .sanova-staff-noti-item {
                    display: flex; gap: 9px; align-items: flex-start; padding: 9px 11px;
                    border-radius: 11px; background: #f0fdf8; border: 1px solid #bce5d5;
                    margin-bottom: 7px; text-decoration: none; color: inherit; cursor: pointer;
                }
                .sanova-staff-noti-item:hover { background: #e6faef; }
            `;
            document.head.appendChild(st);
        }

        const wrap = document.createElement("div");
        wrap.id = "sanovaStaffBellWrap";
        wrap.className = "sanova-staff-bell-wrap";
        wrap.innerHTML = `
            <button type="button" class="sanova-staff-bell-btn" id="sanovaStaffBellBtn" title="Thông báo công việc">
                <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"></path><path d="M13.73 21a2 2 0 0 1-3.46 0"></path></svg>
                <span class="sanova-staff-bell-dot" id="sanovaStaffBellDot">0</span>
            </button>
            <div class="sanova-staff-bell-pop" id="sanovaStaffBellPop">
                <div style="padding:11px 14px;border-bottom:1px solid #e2ece8;display:flex;justify-content:space-between;align-items:center;">
                    <strong style="font-size:13px;color:#053829;">🔔 Thông báo công việc</strong>
                    <button type="button" id="sanovaStaffReadAllBtn" style="border:none;background:none;color:#066e56;font-size:11.5px;font-weight:700;cursor:pointer;">Đánh dấu đã đọc</button>
                </div>
                <div id="sanovaStaffBellList" style="max-height:340px;overflow-y:auto;padding:10px 11px;"></div>
            </div>
        `;

        if (staticBellLink) {
            staticBellLink.parentNode.replaceChild(wrap, staticBellLink);
        } else {
            anchor.parentNode.insertBefore(wrap, anchor);
        }

        const btn = document.getElementById("sanovaStaffBellBtn");
        const pop = document.getElementById("sanovaStaffBellPop");
        const dot = document.getElementById("sanovaStaffBellDot");
        const listEl = document.getElementById("sanovaStaffBellList");
        const readAllBtn = document.getElementById("sanovaStaffReadAllBtn");
        const escHtml = (s) => String(s || "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

        let _staffNotis = [];

        function renderStaffBell() {
            const active = _staffNotis.filter((n) => !n.is_read);
            dot.textContent = active.length > 99 ? "99+" : String(active.length);
            dot.style.display = active.length > 0 ? "flex" : "none";
            if (!active.length) {
                listEl.innerHTML = '<div style="padding:16px;text-align:center;color:#64748b;font-size:12px;">Không có thông báo công việc mới.</div>';
                return;
            }
            listEl.innerHTML = active.map((n) => `
                <a class="sanova-staff-noti-item" href="${escHtml(n.target_url || "/staff/dashboard")}" data-nid="${escHtml(n.id)}">
                    <span style="font-size:10px;font-weight:800;padding:2px 7px;border-radius:999px;background:#dcfce7;color:#166534;white-space:nowrap;">${escHtml(n.category || "Việc mới")}</span>
                    <div style="min-width:0;flex:1;">
                        <div style="font-size:12px;font-weight:700;color:#053829;line-height:1.35;">${escHtml(n.title)}</div>
                        <div style="display:flex;justify-content:space-between;gap:6px;margin-top:2px;font-size:11px;color:#64748b;">
                            <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escHtml(n.message || "")}</span>
                            <span style="white-space:nowrap;color:#94a3b8;">${escHtml(n.time || "")}</span>
                        </div>
                    </div>
                </a>
            `).join("");

            listEl.querySelectorAll("a.sanova-staff-noti-item").forEach((a) => {
                a.addEventListener("click", async function (e) {
                    e.preventDefault();
                    const nid = a.getAttribute("data-nid");
                    const target = a.getAttribute("href") || "/staff/dashboard";
                    const it = _staffNotis.find((x) => String(x.id) === String(nid));
                    if (it) it.is_read = true;
                    renderStaffBell();
                    try {
                        await global.fetch(`/api/staff/notifications/${encodeURIComponent(nid)}/read`, { method: "POST", credentials: "include", keepalive: true });
                    } catch (_) {}
                    global.location.href = target;
                });
            });
        }

        async function loadStaffBell() {
            try {
                const res = await global.fetch("/api/staff/dashboard?scope=today", { credentials: "include", cache: "no-store" });
                if (!res.ok) return;
                const d = await res.json();
                _staffNotis = Array.isArray(d.notifications) ? d.notifications : [];
                renderStaffBell();
            } catch (_) {}
        }

        btn.addEventListener("click", function (e) {
            e.stopPropagation();
            pop.classList.toggle("open");
        });
        document.addEventListener("click", function (e) {
            if (!e.target.closest("#sanovaStaffBellWrap")) pop.classList.remove("open");
        });
        readAllBtn.addEventListener("click", async function () {
            const unreadList = _staffNotis.filter((n) => !n.is_read);
            unreadList.forEach((n) => { n.is_read = true; });
            renderStaffBell();
            pop.classList.remove("open");
            await Promise.all(unreadList.map((n) => global.fetch(`/api/staff/notifications/${encodeURIComponent(n.id)}/read`, { method: "POST", credentials: "include" }).catch(() => {})));
        });

        global.refreshStaffNotifications = loadStaffBell;
        loadStaffBell();
    }

    // Tự động nạp module Quét QR/Barcode bằng điện thoại dùng chung cho toàn bộ phân hệ Nhân viên kho
    (function initSharedStaffPhoneScanner() {
        const p = (global.location && global.location.pathname) || "";
        if (!p.startsWith("/staff/") || p.startsWith("/staff/mobile-scanner")) return;
        if (document.querySelector('script[src*="/js/staff_phone_scanner.js"]')) return;
        const sc = document.createElement("script");
        sc.src = "/js/staff_phone_scanner.js";
        sc.defer = true;
        document.head.appendChild(sc);
    })();

    global.SanovaRoleCommon = {
        ensureRoleAuth,
        handleLogout,
        getToken,
    };
})(window);
