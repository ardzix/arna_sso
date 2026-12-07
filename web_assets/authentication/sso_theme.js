(() => {
    "use strict";
    const key = "arna.sso.theme";
    const preference = (value) => value === "light" || value === "dark" ? value : "system";
    let theme = "system";
    try {
        theme = preference(window.localStorage.getItem(key));
    } catch (_) {
        // The system theme and selector still work when browser storage is blocked.
    }
    // Apply before the page paints; CSS handles live system-theme changes.
    document.documentElement.dataset.theme = theme;

    document.addEventListener("DOMContentLoaded", () => {
        const picker = document.getElementById("themePreference");
        if (!picker) return;
        picker.value = theme;
        picker.disabled = false;
        picker.addEventListener("change", () => {
            theme = preference(picker.value);
            document.documentElement.dataset.theme = theme;
            try {
                if (theme === "system") window.localStorage.removeItem(key);
                else window.localStorage.setItem(key, theme);
            } catch (_) {
                // Keep the choice for this page even if it cannot be persisted.
            }
        });
        window.addEventListener("storage", (event) => {
            if (event.key !== key && event.key !== null) return;
            theme = preference(event.newValue);
            document.documentElement.dataset.theme = theme;
            picker.value = theme;
        });
    });
})();
