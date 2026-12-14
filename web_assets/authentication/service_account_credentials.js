(() => {
  const clientId = document.getElementById("service-client-id");
  const serviceId = document.getElementById("service-account-id");
  const clientSecret = document.getElementById("service-client-secret");
  const copy = document.getElementById("copy-credentials");
  const download = document.getElementById("download-credentials");
  const status = document.getElementById("credential-export-status");

  function credentialsJson() {
    return JSON.stringify({
      client_id: clientId.value,
      service_id: serviceId.value,
      client_secret: clientSecret.value,
    }, null, 2) + "\n";
  }

  copy.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(credentialsJson());
      status.textContent = "Credentials copied as JSON.";
    } catch {
      status.textContent = "Clipboard access is unavailable. Download the JSON or copy the fields manually.";
    }
  });

  download.addEventListener("click", () => {
    const blob = new Blob([credentialsJson()], {type: "application/json"});
    const objectUrl = URL.createObjectURL(blob);
    const link = document.createElement("a");
    const filename = clientId.value.replace(/[^A-Za-z0-9_-]/g, "-").slice(0, 100);
    link.href = objectUrl;
    link.download = (filename || "service-account") + "-credentials.json";
    document.body.appendChild(link);
    try {
      link.click();
      status.textContent = "Credentials JSON download started.";
    } finally {
      link.remove();
      window.setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
    }
  });

  copy.disabled = false;
  download.disabled = false;
})();
