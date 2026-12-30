(() => {
    "use strict";

    const el = (id) => document.getElementById(id);
    const registerForm = el("registerForm");
    const activationForm = el("activationForm");
    const registrationDestination = JSON.parse(el("registration-destination").textContent);
    const status = el("registrationStatus");
    let busy = false;

    function showStatus(message, error = false) {
        status.textContent = message;
        status.classList.toggle("error", error);
    }

    async function post(path, data, fallback) {
        const abort = new AbortController();
        const timeout = setTimeout(() => abort.abort(), 15000);
        try {
            const response = await fetch(path, {
                method: "POST",
                redirect: "error",
                cache: "no-store",
                headers: {
                    "Accept": "application/json",
                    "Content-Type": "application/json",
                    "X-CSRFToken": document.querySelector("[name=csrfmiddlewaretoken]").value,
                },
                body: JSON.stringify(data),
                signal: abort.signal,
            });
            if (!response.ok) {
                if (response.status === 429) throw new Error("Terlalu banyak percobaan. Coba lagi nanti.");
                throw new Error(fallback);
            }
        } finally {
            clearTimeout(timeout);
        }
    }

    async function run(work) {
        if (busy) return;
        busy = true;
        const buttons = [...document.querySelectorAll("form button:not(:disabled)")];
        buttons.forEach((button) => { button.disabled = true; });
        showStatus("");
        try {
            await work();
        } catch (error) {
            showStatus(error.name === "AbortError" ? "Koneksi terlalu lama. Coba lagi." : error.message, true);
        } finally {
            buttons.forEach((button) => { button.disabled = false; });
            busy = false;
        }
    }

    function showVerification(email) {
        registerForm.hidden = true;
        activationForm.hidden = false;
        el("activationEmail").value = email;
        el("activationCode").value = "";
        (email ? el("activationCode") : el("activationEmail")).focus();
    }

    registerForm.onsubmit = (event) => {
        event.preventDefault();
        run(async () => {
            const email = el("registerEmail").value.trim();
            const password = el("registerPassword").value;
            if (password !== el("registerConfirm").value) throw new Error("Konfirmasi password tidak cocok.");
            await post("/api/auth/register/", {email, password},
                "Pendaftaran belum berhasil. Jika email sudah terdaftar, masuk atau verifikasi email Anda.");
            el("registerPassword").value = "";
            el("registerConfirm").value = "";
            showVerification(email);
            showStatus("Periksa email Anda dan masukkan kode verifikasi.");
        });
    };

    activationForm.onsubmit = (event) => {
        event.preventDefault();
        run(async () => {
            await post("/api/auth/verify-email/", {
                email: el("activationEmail").value.trim(),
                otp: el("activationCode").value.trim(),
            }, "Kode verifikasi salah atau kedaluwarsa. Periksa kode atau minta kode baru.");
            window.location.assign(registrationDestination);
        });
    };

    el("resendEmail").onclick = () => {
        if (!el("activationEmail").reportValidity()) return;
        run(async () => {
            await post("/api/auth/resend-email-otp/", {email: el("activationEmail").value.trim()},
                "Kode belum bisa dikirim ulang. Coba lagi beberapa menit lagi.");
            showStatus("Periksa email Anda untuk kode verifikasi.");
        });
    };

    el("openVerification").onclick = () => {
        showStatus("");
        el("registerPassword").value = "";
        el("registerConfirm").value = "";
        showVerification(el("registerEmail").value.trim());
    };

    el("backToRegister").onclick = () => {
        showStatus("");
        activationForm.hidden = true;
        el("activationCode").value = "";
        registerForm.hidden = false;
        el("registerEmail").value = el("activationEmail").value;
        el("registerEmail").focus();
    };
})();
