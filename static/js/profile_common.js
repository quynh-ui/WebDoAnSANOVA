(function (global) {
    let profileDataCache = null;
    let isEditingProfile = false;
    let selectedLang = "vi";

    function t(viText) {
        if (global.SanovaI18n && typeof global.SanovaI18n.t === "function") {
            return global.SanovaI18n.t(viText);
        }
        return viText;
    }

    function esc(s) {
        return String(s ?? "").replace(/[&<>"']/g, function (c) {
            return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
        });
    }

    function showToast(msg, type) {
        if (typeof global.sanovaToast === "function") {
            global.sanovaToast(msg, type || "success");
            return;
        }
        let wrap = document.getElementById("sanovaProfileToastWrap");
        if (!wrap) {
            wrap = document.createElement("div");
            wrap.id = "sanovaProfileToastWrap";
            wrap.style.cssText =
                "position:fixed;top:20px;right:20px;z-index:99999;display:flex;flex-direction:column;gap:8px;max-width:380px;";
            document.body.appendChild(wrap);
        }
        const colors = {
            success: { bg: "#ecfdf5", bd: "#10b981", fg: "#065f46" },
            error: { bg: "#fef2f2", bd: "#ef4444", fg: "#991b1b" },
            warning: { bg: "#fffbeb", bd: "#f59e0b", fg: "#92400e" },
        };
        const c = colors[type] || colors.success;
        const el = document.createElement("div");
        el.style.cssText = `background:${c.bg};border:1px solid ${c.bd};color:${c.fg};padding:12px 16px;border-radius:12px;font-size:13.5px;font-weight:600;box-shadow:0 8px 24px rgba(15,23,42,0.12);`;
        el.textContent = msg;
        wrap.appendChild(el);
        setTimeout(function () {
            el.remove();
        }, 3600);
    }

    function applyLangPreview(lang) {
        const next = lang === "en" ? "en" : "vi";
        if (global.SanovaI18n) {
            if (typeof global.SanovaI18n.setLanguage === "function") {
                global.SanovaI18n.setLanguage(next, false);
            } else if (typeof global.SanovaI18n.setLang === "function") {
                global.SanovaI18n.setLang(next);
            }
            if (typeof global.SanovaI18n.translate === "function") {
                global.SanovaI18n.translate();
            }
        }
    }

    function renderLangPills(lang) {
        selectedLang = lang === "en" ? "en" : "vi";
        const viPill = document.getElementById("langPillVi");
        const enPill = document.getElementById("langPillEn");
        const viRadio = document.getElementById("langRadioVi");
        const enRadio = document.getElementById("langRadioEn");
        if (viPill) viPill.classList.toggle("active", selectedLang === "vi");
        if (enPill) enPill.classList.toggle("active", selectedLang === "en");
        if (viRadio) viRadio.checked = selectedLang === "vi";
        if (enRadio) enRadio.checked = selectedLang === "en";
    }

    function switchProfileTab(tabId) {
        document.querySelectorAll(".tab-pill").forEach(function (btn) {
            btn.classList.toggle("active", btn.dataset.tab === tabId);
        });
        document.querySelectorAll(".tab-pane").forEach(function (pane) {
            pane.classList.toggle("active", pane.id === tabId);
        });
        if (tabId === "tabSecurity") {
            loadSessions();
        }
    }

    async function loadProfile() {
        try {
            const res = await global.fetch("/api/profile", {
                credentials: "same-origin",
                cache: "no-store",
            });
            if (res.status === 401 || res.status === 403) {
                global.location.href = "/login";
                return;
            }
            if (!res.ok) return;
            const data = await res.json();
            profileDataCache = data;

            const u = data.user || {};
            const shift = data.shift || u.shift || {};
            const initials = (u.name || "NV")
                .trim()
                .split(/\s+/)
                .slice(-2)
                .map(function (w) { return w[0] || ""; })
                .join("")
                .toUpperCase();

            const elInit = document.getElementById("heroAvatarInitials");
            if (elInit) elInit.textContent = initials || "NV";
            const elName = document.getElementById("heroFullName");
            if (elName) elName.textContent = u.name || "--";
            const elSub = document.getElementById("heroCodeRole");
            if (elSub) elSub.textContent = `${u.staff_code || "--"} · ${u.role || "--"}`;

            const elStatus = document.getElementById("heroStatusBadge");
            if (elStatus) {
                const isActive = u.status === "Hoạt động";
                elStatus.textContent = isActive ? `✓ ${u.status}` : `✕ ${u.status || "Tạm khóa"}`;
                elStatus.classList.toggle("locked", !isActive);
            }

            const elWh = document.getElementById("heroWarehouse");
            if (elWh) elWh.textContent = u.warehouse || u.scope || "Kho chính - SANOVA";
            const elSh = document.getElementById("heroShift");
            if (elSh) {
                const sName = shift.shift_name || "Ca hiện tại";
                const sTime = shift.time_range ? ` (${shift.time_range})` : "";
                elSh.textContent = `${sName}${sTime}`;
            }

            // Tab 1: Thông tin cá nhân
            const inpName = document.getElementById("inpFullName");
            const inpCode = document.getElementById("inpStaffCode");
            const inpPhone = document.getElementById("inpPhone");
            const inpEmail = document.getElementById("inpEmail");
            if (inpName) inpName.value = u.name || "";
            if (inpCode) inpCode.value = u.staff_code || "";
            if (inpPhone) inpPhone.value = u.phone || "";
            if (inpEmail) inpEmail.value = u.email || "";

            const userLang = u.lang === "en" ? "en" : "vi";
            renderLangPills(userLang);
            localStorage.setItem("sanova_lang", userLang);
            localStorage.setItem("sanova_admin_lang", userLang);
            applyLangPreview(userLang);

            // Tab 2: Công việc & quyền
            const setText = function (id, val) {
                const el = document.getElementById(id);
                if (el) el.textContent = val;
            };
            setText("wkStaffCode", u.staff_code || "--");
            setText("wkUsername", u.username || "--");
            setText("wkRole", u.role || "--");
            setText("wkWarehouse", u.warehouse || u.scope || "Kho chính - SANOVA");
            setText("wkShift", `${shift.shift_name || "--"}${shift.time_range ? " (" + shift.time_range + ")" : ""}`);
            setText("wkStatus", u.status || "Hoạt động");
            setText("wkCreatedAt", u.created_at || "Theo dữ liệu hệ thống");

            const permsWrap = document.getElementById("wkPermissionsList");
            if (permsWrap) {
                const perms = Array.isArray(data.permissions) ? data.permissions : [];
                permsWrap.innerHTML = perms
                    .map(function (p) {
                        const allowed = !!p.allowed;
                        const cls = allowed ? "perm-row allowed" : "perm-row denied";
                        const badgeCls = allowed ? "perm-badge ok" : "perm-badge no";
                        const badgeText = allowed ? "Được phép thực hiện" : "Không có quyền";
                        return `<div class="${cls}">
                            <span class="perm-label">${esc(p.label)}</span>
                            <span class="${badgeCls}">${allowed ? "✓" : "✕"} ${esc(badgeText)}</span>
                        </div>`;
                    })
                    .join("");
            }

            // Tab 3: Bảo mật
            setText("secLastLoginLabel", `Đăng nhập gần nhất: ${u.last_login || "--"}`);
            if (data.password_policy_text) {
                setText("pwdPolicyHint", data.password_policy_text);
            }
            renderSessionsList(data.sessions || []);
        } catch (e) {
            showToast(t("Không thể tải thông tin tài khoản."), "error");
        }
    }

    function toggleEditProfileMode() {
        isEditingProfile = true;
        const phoneInp = document.getElementById("inpPhone");
        if (phoneInp) {
            phoneInp.readOnly = false;
            phoneInp.classList.add("editable-active");
            phoneInp.focus();
        }
        const actions = document.getElementById("editProfileActions");
        if (actions) actions.style.display = "flex";
    }

    function selectLanguageOption(lang) {
        renderLangPills(lang);
        applyLangPreview(lang);
        const actions = document.getElementById("editProfileActions");
        if (actions) actions.style.display = "flex";
    }

    function cancelEditProfile() {
        isEditingProfile = false;
        const phoneInp = document.getElementById("inpPhone");
        if (phoneInp) {
            phoneInp.readOnly = true;
            phoneInp.classList.remove("editable-active");
            if (profileDataCache && profileDataCache.user) {
                phoneInp.value = profileDataCache.user.phone || "";
            }
        }
        if (profileDataCache && profileDataCache.user) {
            const origLang = profileDataCache.user.lang === "en" ? "en" : "vi";
            renderLangPills(origLang);
            applyLangPreview(origLang);
        }
        const actions = document.getElementById("editProfileActions");
        if (actions) actions.style.display = "none";
    }

    async function saveProfileChanges() {
        const phone = (document.getElementById("inpPhone")?.value || "").trim();
        if (phone && !/^(0|\+84)[0-9]{8,10}$/.test(phone.replace(/[\s.\-()]+/g, ""))) {
            showToast(t("Số điện thoại không hợp lệ (VD: 0912345678, gồm 9–11 chữ số)."), "error");
            return;
        }
        try {
            const res = await global.fetch("/api/profile", {
                method: "PATCH",
                headers: { "Content-Type": "application/json" },
                credentials: "same-origin",
                body: JSON.stringify({ phone: phone, lang: selectedLang }),
            });
            const data = await res.json().catch(function () { return {}; });
            if (!res.ok) {
                showToast(data.error || t("Không thể lưu thay đổi."), "error");
                return;
            }
            localStorage.setItem("sanova_lang", selectedLang);
            localStorage.setItem("sanova_admin_lang", selectedLang);
            applyLangPreview(selectedLang);
            showToast(data.message || t("Đã cập nhật thông tin cá nhân."), "success");
            isEditingProfile = false;
            const phoneInp = document.getElementById("inpPhone");
            if (phoneInp) {
                phoneInp.readOnly = true;
                phoneInp.classList.remove("editable-active");
            }
            const actions = document.getElementById("editProfileActions");
            if (actions) actions.style.display = "none";
            await loadProfile();
        } catch (e) {
            showToast(t("Lỗi kết nối máy chủ khi lưu thay đổi."), "error");
        }
    }

    async function submitChangePassword() {
        const curPwd = document.getElementById("pwdCurrent")?.value || "";
        const newPwd = document.getElementById("pwdNew")?.value || "";
        const cfmPwd = document.getElementById("pwdConfirm")?.value || "";
        const revokeOthers = document.getElementById("chkRevokeOthers")
            ? document.getElementById("chkRevokeOthers").checked
            : true;

        if (!curPwd || !newPwd || !cfmPwd) {
            showToast(t("Vui lòng nhập đầy đủ mật khẩu hiện tại, mật khẩu mới và xác nhận mật khẩu."), "warning");
            return;
        }
        if (newPwd !== cfmPwd) {
            showToast(t("Xác nhận mật khẩu mới không khớp."), "error");
            return;
        }

        try {
            const res = await global.fetch("/api/profile/change-password", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                credentials: "same-origin",
                body: JSON.stringify({
                    current_password: curPwd,
                    new_password: newPwd,
                    confirm_password: cfmPwd,
                    revoke_other_sessions: revokeOthers,
                }),
            });
            const data = await res.json().catch(function () { return {}; });
            if (!res.ok) {
                showToast(data.error || t("Đổi mật khẩu thất bại."), "error");
                return;
            }
            showToast(data.message || t("Đổi mật khẩu thành công."), "success");
            if (document.getElementById("pwdCurrent")) document.getElementById("pwdCurrent").value = "";
            if (document.getElementById("pwdNew")) document.getElementById("pwdNew").value = "";
            if (document.getElementById("pwdConfirm")) document.getElementById("pwdConfirm").value = "";
            await loadSessions();
        } catch (e) {
            showToast(t("Lỗi kết nối khi đổi mật khẩu."), "error");
        }
    }

    function renderSessionsList(sessions) {
        const container = document.getElementById("sessionsListContainer");
        if (!container) return;
        if (!sessions || sessions.length === 0) {
            container.innerHTML = `<div style="font-size:13px; color:#64748b;">Không có dữ liệu phiên đăng nhập nào.</div>`;
            return;
        }
        container.innerHTML = sessions
            .map(function (s) {
                const curBadge = s.is_current
                    ? `<span style="color:#059669; font-size:12px; font-weight:700;"> (Phiên hiện tại)</span>`
                    : "";
                const btn = !s.is_current
                    ? `<button type="button" class="btn-danger-sm" onclick="SanovaProfile.revokeSession('${esc(s.id)}')">Thu hồi phiên</button>`
                    : "";
                return `<div class="session-row">
                    <div>
                        <strong style="font-size:13.5px; color:#0f172a;">${esc(s.device)}${curBadge}</strong>
                        <div style="font-size:12px; color:#64748b; margin-top:2px;">IP: ${esc(s.ip)} · Hoạt động: ${esc(s.last_active || s.time)} · Hết hạn: ${esc(s.expires_at || "--")}</div>
                    </div>
                    ${btn}
                </div>`;
            })
            .join("");
    }

    async function loadSessions() {
        try {
            const res = await global.fetch("/api/profile/sessions", {
                credentials: "same-origin",
                cache: "no-store",
            });
            if (!res.ok) return;
            const data = await res.json();
            renderSessionsList(data.sessions || []);
        } catch (_) {}
    }

    async function revokeSession(sessId) {
        try {
            const res = await global.fetch(`/api/profile/sessions/${encodeURIComponent(sessId)}`, {
                method: "DELETE",
                credentials: "same-origin",
            });
            const data = await res.json().catch(function () { return {}; });
            if (res.ok) {
                showToast(data.message || t("Đã thu hồi phiên đăng nhập thành công."), "success");
                await loadSessions();
            } else {
                showToast(data.error || t("Không thể thu hồi phiên."), "error");
            }
        } catch (_) {
            showToast(t("Lỗi kết nối khi thu hồi phiên."), "error");
        }
    }

    async function revokeOtherSessions() {
        try {
            const res = await global.fetch("/api/profile/sessions/revoke-others", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                credentials: "same-origin",
                body: JSON.stringify({ keep_current: true }),
            });
            const data = await res.json().catch(function () { return {}; });
            if (res.ok) {
                showToast(data.message || t("Đã đăng xuất khỏi các thiết bị khác."), "success");
                await loadSessions();
            } else {
                showToast(data.error || t("Không thể đăng xuất các thiết bị khác."), "error");
            }
        } catch (_) {
            showToast(t("Lỗi kết nối khi đăng xuất thiết bị khác."), "error");
        }
    }

    function injectUnifiedProfileStyles() {
        if (document.getElementById("sanovaUnifiedProfileStyles")) return;
        const st = document.createElement("style");
        st.id = "sanovaUnifiedProfileStyles";
        st.textContent = `
            .sanova-prof-main { flex:1; padding:26px 34px; overflow-y:auto; min-width:0; }
            .sanova-prof-main .top-header { display:flex; align-items:center; justify-content:space-between; margin-bottom:22px; gap:14px; }
            .sanova-prof-main .page-title { font-size:26px; font-weight:800; color:#063b2c; letter-spacing:-0.4px; margin:0; }
            .sanova-prof-main .page-sub { font-size:13.5px; color:#64748b; margin:3px 0 0; }
            .sanova-prof-main .circle-icon-btn { width:40px; height:40px; border-radius:50%; background:#fff; border:1px solid #e2e8f0; display:inline-flex; align-items:center; justify-content:center; color:#475569; text-decoration:none; cursor:pointer; }
            .sanova-prof-main .profile-hero-card { background:#fff; border:1px solid #e2e8f0; border-radius:16px; padding:22px 24px; margin-bottom:18px; }
            .sanova-prof-main .hero-top-row { display:flex; align-items:center; gap:18px; padding-bottom:18px; border-bottom:1px solid #f1f5f9; }
            .sanova-prof-main .avatar-circle { width:64px; height:64px; border-radius:50%; background:#dcfce7; color:#065f46; font-size:22px; font-weight:800; display:flex; align-items:center; justify-content:center; flex-shrink:0; }
            .sanova-prof-main .hero-name { font-size:20px; font-weight:800; color:#0f172a; margin:0; }
            .sanova-prof-main .hero-sub { font-size:13.5px; color:#64748b; margin-top:2px; }
            .sanova-prof-main .status-active-pill { display:inline-flex; align-items:center; gap:5px; background:#dcfce7; color:#15803d; font-size:12px; font-weight:700; padding:3px 10px; border-radius:999px; margin-top:6px; }
            .sanova-prof-main .status-active-pill.locked { background:#fef2f2; color:#dc2626; }
            .sanova-prof-main .hero-bottom-grid { display:grid; grid-template-columns:1fr 1fr; gap:16px; padding-top:16px; }
            .sanova-prof-main .hero-meta-item span { display:block; font-size:12px; color:#64748b; margin-bottom:2px; }
            .sanova-prof-main .hero-meta-item strong { font-size:14.5px; font-weight:800; color:#0f172a; }
            .sanova-prof-main .workspace-card { background:#fff; border:1px solid #e2e8f0; border-radius:16px; padding:20px 24px; }
            .sanova-prof-main .tabs-row { display:flex; gap:10px; flex-wrap:wrap; margin-bottom:22px; border-bottom:1px solid #f1f5f9; padding-bottom:14px; }
            .sanova-prof-main .tab-pill { padding:8px 18px; border-radius:999px; border:1px solid #e2e8f0; background:#fff; color:#475569; font-size:13.5px; font-weight:600; cursor:pointer; }
            .sanova-prof-main .tab-pill.active { background:#dcfce7; color:#065f46; border-color:#bbf7d0; font-weight:700; }
            .sanova-prof-main .tab-pane { display:none; }
            .sanova-prof-main .tab-pane.active { display:block; }
            .sanova-prof-main .pane-header { display:flex; align-items:center; justify-content:space-between; margin-bottom:18px; gap:10px; }
            .sanova-prof-main .pane-title { font-size:16.5px; font-weight:800; color:#063b2c; margin:0; }
            .sanova-prof-main .btn-edit-pill { display:inline-flex; align-items:center; gap:6px; padding:7px 14px; border:1px solid #cbd5e1; border-radius:10px; background:#fff; color:#334155; font-size:13px; font-weight:600; cursor:pointer; }
            .sanova-prof-main .btn-edit-pill:hover { border-color:#0f766e; color:#0f766e; background:#f0fdf9; }
            .sanova-prof-main .fields-grid-2 { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:16px 20px; }
            @media (max-width:768px) { .sanova-prof-main .fields-grid-2 { grid-template-columns:1fr; } }
            .sanova-prof-main .field-group { margin-bottom:16px; }
            .sanova-prof-main .field-group label { display:block; font-size:13px; font-weight:700; color:#334155; margin-bottom:6px; }
            .sanova-prof-main .input-wrapper { position:relative; }
            .sanova-prof-main .profile-input { width:100%; height:46px; border:1px solid #e2e8f0; border-radius:12px; padding:0 16px; font-size:14.5px; font-weight:500; color:#0f172a; background:#f4f7f6; outline:none; }
            .sanova-prof-main .profile-input.locked-input { background:#fff; color:#334155; padding-right:42px; cursor:not-allowed; }
            .sanova-prof-main .profile-input.editable-active { background:#fff; border-color:#0f766e; box-shadow:0 0 0 3px rgba(15,118,110,0.1); }
            .sanova-prof-main .lock-icon-right { position:absolute; right:14px; top:50%; transform:translateY(-50%); color:#94a3b8; }
            .sanova-prof-main .lang-section { margin-top:20px; padding-top:18px; border-top:1px solid #f1f5f9; display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap; gap:14px; }
            .sanova-prof-main .lang-pills-row { display:flex; gap:12px; flex-wrap:wrap; }
            .sanova-prof-main .lang-pill { display:inline-flex; align-items:center; gap:10px; padding:10px 18px; border:1.5px solid #e2e8f0; border-radius:12px; background:#fff; font-size:14px; font-weight:600; color:#334155; cursor:pointer; }
            .sanova-prof-main .lang-pill.active { border-color:#10b981; background:#ecfdf5; color:#065f46; font-weight:700; }
            .sanova-prof-main .lang-pill input[type="radio"] { accent-color:#059669; width:16px; height:16px; margin:0; }
            .sanova-prof-main .btn-primary { background:#0f766e; color:#fff; border:none; padding:10px 20px; border-radius:10px; font-size:13.5px; font-weight:700; cursor:pointer; }
            .sanova-prof-main .btn-danger-sm { background:#fee2e2; color:#b91c1c; border:none; padding:6px 12px; border-radius:8px; font-size:12px; font-weight:700; cursor:pointer; }
            .sanova-prof-main .info-grid-2 { display:grid; grid-template-columns:1fr 1fr; gap:14px; margin-bottom:20px; }
            .sanova-prof-main .work-box { background:#f8fafc; border:1px solid #e2e8f0; border-radius:12px; padding:13px 16px; }
            .sanova-prof-main .work-box span { display:block; font-size:12px; color:#64748b; margin-bottom:3px; }
            .sanova-prof-main .work-box strong { font-size:14px; font-weight:700; color:#0f172a; }
            .sanova-prof-main .perm-tags-wrap { display:flex; flex-direction:column; gap:8px; margin-bottom:20px; }
            .sanova-prof-main .perm-row { display:flex; align-items:center; justify-content:space-between; gap:12px; padding:10px 14px; border-radius:10px; border:1px solid #e2e8f0; background:#f8fafc; width:100%; }
            .sanova-prof-main .perm-row.allowed { background:#f0fdf4; border-color:#bbf7d0; }
            .sanova-prof-main .perm-row.denied { background:#f8fafc; border-color:#e2e8f0; opacity:0.9; }
            .sanova-prof-main .perm-label { font-size:13.5px; font-weight:600; color:#0f172a; }
            .sanova-prof-main .perm-badge { font-size:12px; font-weight:700; padding:4px 10px; border-radius:999px; white-space:nowrap; }
            .sanova-prof-main .perm-badge.ok { background:#dcfce7; color:#15803d; }
            .sanova-prof-main .perm-badge.no { background:#f1f5f9; color:#64748b; }
            .sanova-prof-main .admin-support-card { background:#f8fafc; border:1px dashed #cbd5e1; border-radius:12px; padding:14px 16px; font-size:13px; color:#475569; line-height:1.6; }
            .sanova-prof-main .security-subcard { background:#f8fafc; border:1px solid #e2e8f0; border-radius:14px; padding:18px 20px; margin-bottom:16px; }
            .sanova-prof-main .security-subcard h4 { font-size:14.5px; font-weight:800; color:#0f172a; margin:0 0 12px; }
            .sanova-prof-main .session-row { display:flex; justify-content:space-between; align-items:center; padding:10px 12px; background:#fff; border:1px solid #e2e8f0; border-radius:10px; margin-top:8px; gap:10px; }
        `;
        document.head.appendChild(st);
    }

    function mountUnifiedProfileMarkup(container, opts) {
        if (!container) return;
        injectUnifiedProfileStyles();
        container.classList.add("sanova-prof-main");
        const bellIdAttr = opts && opts.isAdmin ? ' id="adminNotiBellLink"' : "";
        const bellHref = (opts && opts.bellHref) || "/notifications";
        container.innerHTML = `
        <header class="top-header">
            <div>
                <h1 class="page-title">Tài khoản cá nhân</h1>
                <p class="page-sub">Quản lý hồ sơ và bảo mật tài khoản</p>
            </div>
            <div class="header-controls" style="display:flex;align-items:center;gap:10px;">
                <a href="${esc(bellHref)}"${bellIdAttr} class="circle-icon-btn" title="Thông báo">
                    <svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"></path><path d="M13.73 21a2 2 0 0 1-3.46 0"></path></svg>
                </a>
            </div>
        </header>

        <section class="profile-hero-card">
            <div class="hero-top-row">
                <div class="avatar-circle" id="heroAvatarInitials">NV</div>
                <div>
                    <h2 class="hero-name" id="heroFullName">--</h2>
                    <div class="hero-sub" id="heroCodeRole">-- · --</div>
                    <span class="status-active-pill" id="heroStatusBadge">✓ Hoạt động</span>
                </div>
            </div>
            <div class="hero-bottom-grid">
                <div class="hero-meta-item">
                    <span>Kho làm việc</span>
                    <strong id="heroWarehouse">--</strong>
                </div>
                <div class="hero-meta-item">
                    <span>Ca làm</span>
                    <strong id="heroShift">--</strong>
                </div>
            </div>
        </section>

        <section class="workspace-card">
            <div class="tabs-row">
                <button type="button" class="tab-pill active" data-tab="tabPersonal" onclick="SanovaProfile.switchTab('tabPersonal')">Thông tin cá nhân</button>
                <button type="button" class="tab-pill" data-tab="tabWork" onclick="SanovaProfile.switchTab('tabWork')">Công việc &amp; quyền</button>
                <button type="button" class="tab-pill" data-tab="tabSecurity" onclick="SanovaProfile.switchTab('tabSecurity')">Bảo mật</button>
            </div>

            <div class="tab-pane active" id="tabPersonal">
                <div class="pane-header">
                    <h3 class="pane-title">Thông tin cá nhân</h3>
                    <button type="button" class="btn-edit-pill" id="btnToggleEditProfile" onclick="SanovaProfile.toggleEdit()">
                        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M17 3a2.828 2.828 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5L17 3z"></path></svg>
                        <span>Chỉnh sửa</span>
                    </button>
                </div>

                <div class="fields-grid-2">
                    <div class="field-group" style="margin-bottom:0;">
                        <label>Họ và tên (Do Admin quản lý)</label>
                        <div class="input-wrapper">
                            <input type="text" class="profile-input locked-input" id="inpFullName" readonly>
                            <svg class="lock-icon-right" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect><path d="M7 11V7a5 5 0 0 1 10 0v4"></path></svg>
                        </div>
                    </div>
                    <div class="field-group" style="margin-bottom:0;">
                        <label>Mã nhân viên (Không thể tự sửa)</label>
                        <div class="input-wrapper">
                            <input type="text" class="profile-input locked-input" id="inpStaffCode" readonly>
                            <svg class="lock-icon-right" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect><path d="M7 11V7a5 5 0 0 1 10 0v4"></path></svg>
                        </div>
                    </div>
                    <div class="field-group" style="margin-bottom:0;">
                        <label>Số điện thoại</label>
                        <input type="text" class="profile-input" id="inpPhone" readonly placeholder="Nhập số điện thoại liên hệ...">
                    </div>
                    <div class="field-group" style="margin-bottom:0;">
                        <label>Email liên hệ (Đồng bộ từ Admin)</label>
                        <div class="input-wrapper">
                            <input type="email" class="profile-input locked-input" id="inpEmail" readonly>
                            <svg class="lock-icon-right" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect><path d="M7 11V7a5 5 0 0 1 10 0v4"></path></svg>
                        </div>
                    </div>
                </div>

                <div class="lang-section">
                    <div>
                        <div style="font-size:14px; font-weight:700; color:#0f172a;">Ngôn ngữ giao diện</div>
                        <div style="font-size:12.5px; color:#64748b; margin-top:2px;">Áp dụng cho toàn bộ hệ thống SANOVA.</div>
                    </div>
                    <div class="lang-pills-row">
                        <label class="lang-pill active" id="langPillVi" onclick="SanovaProfile.selectLang('vi')">
                            <input type="radio" name="profileLang" id="langRadioVi" value="vi" checked>
                            <span>Tiếng Việt</span>
                        </label>
                        <label class="lang-pill" id="langPillEn" onclick="SanovaProfile.selectLang('en')">
                            <input type="radio" name="profileLang" id="langRadioEn" value="en">
                            <span>English</span>
                        </label>
                    </div>
                </div>

                <div id="editProfileActions" style="display:none; justify-content:flex-end; gap:10px; margin-top:18px;">
                    <button type="button" class="btn-edit-pill" onclick="SanovaProfile.cancelEdit()">Hủy</button>
                    <button type="button" class="btn-primary" onclick="SanovaProfile.save()">Lưu thay đổi</button>
                </div>
            </div>

            <div class="tab-pane" id="tabWork">
                <div class="pane-header">
                    <h3 class="pane-title">Thông tin công việc &amp; Phân quyền</h3>
                    <span style="font-size:12px; color:#64748b;">Chỉ xem · Quản lý bởi Admin</span>
                </div>
                <div class="info-grid-2">
                    <div class="work-box"><span>Mã nhân viên</span><strong id="wkStaffCode">--</strong></div>
                    <div class="work-box"><span>Tên đăng nhập</span><strong id="wkUsername">--</strong></div>
                    <div class="work-box"><span>Vai trò hệ thống</span><strong id="wkRole">--</strong></div>
                    <div class="work-box"><span>Bộ phận</span><strong>Kho vận SANOVA</strong></div>
                    <div class="work-box"><span>Kho làm việc được phân công</span><strong id="wkWarehouse">--</strong></div>
                    <div class="work-box"><span>Ca làm hiện tại</span><strong id="wkShift">--</strong></div>
                    <div class="work-box"><span>Trạng thái tài khoản</span><strong id="wkStatus" style="color:#059669;">--</strong></div>
                    <div class="work-box"><span>Ngày tạo tài khoản</span><strong id="wkCreatedAt">--</strong></div>
                </div>
                <h4 style="font-size:14px; font-weight:800; color:#063b2c; margin-bottom:10px;">Quyền hạn nghiệp vụ được cấp</h4>
                <div class="perm-tags-wrap" id="wkPermissionsList"></div>
                <div class="admin-support-card">
                    <strong>Liên hệ Quản trị viên (Admin) khi cần hỗ trợ:</strong><br>
                    Nếu phát hiện sai thông tin Họ tên, Mã nhân viên, Kho làm việc, Ca làm hoặc cần mở khóa/cấp bổ sung quyền truy cập, người dùng không tự chỉnh sửa trực tiếp mà vui lòng liên hệ Bộ phận Quản trị hệ thống SANOVA (Email: <strong>admin@sanova.vn</strong> · Hotline nội bộ: <strong>1900 6868 - Nhánh 101</strong>).
                </div>
            </div>

            <div class="tab-pane" id="tabSecurity">
                <div class="pane-header">
                    <h3 class="pane-title">Bảo mật tài khoản &amp; Đổi mật khẩu</h3>
                    <span style="font-size:12.5px; color:#64748b;" id="secLastLoginLabel">Đăng nhập gần nhất: --</span>
                </div>
                <div class="security-subcard">
                    <h4>Đổi mật khẩu đăng nhập</h4>
                    <div class="field-group">
                        <label>Mật khẩu hiện tại *</label>
                        <input type="password" class="profile-input" style="background:#fff;" id="pwdCurrent" placeholder="Nhập mật khẩu hiện tại...">
                    </div>
                    <div class="field-group">
                        <label>Mật khẩu mới *</label>
                        <input type="password" class="profile-input" style="background:#fff;" id="pwdNew" placeholder="Nhập mật khẩu mới theo chính sách hệ thống...">
                    </div>
                    <div class="field-group">
                        <label>Xác nhận mật khẩu mới *</label>
                        <input type="password" class="profile-input" style="background:#fff;" id="pwdConfirm" placeholder="Nhập lại mật khẩu mới...">
                    </div>
                    <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px;">
                        <span id="pwdPolicyHint" style="font-size:12px; color:#64748b;">Chính sách: Tối thiểu 8 ký tự.</span>
                        <button type="button" class="btn-primary" onclick="SanovaProfile.changePassword()">Cập nhật mật khẩu</button>
                    </div>
                </div>
                <div class="security-subcard" style="margin-bottom:0;">
                    <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px; margin-bottom:10px;">
                        <h4 style="margin-bottom:0;">Phiên đăng nhập &amp; Thiết bị</h4>
                        <div style="display:flex; gap:8px; flex-wrap:wrap;">
                            <button type="button" class="btn-edit-pill" onclick="SanovaProfile.revokeOthers()">Đăng xuất thiết bị khác</button>
                            <a href="/logout" class="btn-danger-sm" style="text-decoration:none;">Đăng xuất phiên hiện tại</a>
                        </div>
                    </div>
                    <div id="sessionsListContainer"></div>
                </div>
            </div>
        </section>`;
    }

    global.SanovaProfile = {
        switchTab: switchProfileTab,
        toggleEdit: toggleEditProfileMode,
        cancelEdit: cancelEditProfile,
        save: saveProfileChanges,
        selectLang: selectLanguageOption,
        changePassword: submitChangePassword,
        revokeSession: revokeSession,
        revokeOthers: revokeOtherSessions,
        reload: loadProfile,
    };

    document.addEventListener("DOMContentLoaded", function () {
        const mountEl = document.getElementById("sanovaProfileMount");
        if (mountEl) {
            mountUnifiedProfileMarkup(mountEl, {
                isAdmin: mountEl.dataset.role === "admin",
                bellHref: mountEl.dataset.bellHref || "/notifications",
            });
        }
        loadProfile();
    });
})(window);
