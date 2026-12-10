(function () {
    // Đã chuyển sang chuông thông báo hợp nhất trong /js/role_common.js (không gắn badge đỏ lên sidebar).
    window.syncManagerSidebar = function () {
        if (typeof window.refreshManagerNotifications === 'function') {
            return window.refreshManagerNotifications();
        }
    };
})();
