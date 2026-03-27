/**
 * SecureTransfer – Frontend Logic
 * Handles file upload with Security Process Logs and file drop zone.
 */

// ── File Drop Zone ─────────────────────────────────────────────────────────
const dropZone = document.getElementById("dropZone");
const fileInput = document.getElementById("fileInput");
const fileNameDisplay = document.getElementById("fileNameDisplay");

if (dropZone && fileInput) {
  dropZone.addEventListener("click", (e) => {
    if (!e.target.classList.contains("file-label")) fileInput.click();
  });

  fileInput.addEventListener("change", () => {
    fileNameDisplay.textContent = fileInput.files[0]?.name ?? "No file chosen";
  });

  dropZone.addEventListener("dragover", (e) => {
    e.preventDefault();
    dropZone.classList.add("drag-over");
  });

  dropZone.addEventListener("dragleave", () => {
    dropZone.classList.remove("drag-over");
  });

  dropZone.addEventListener("drop", (e) => {
    e.preventDefault();
    dropZone.classList.remove("drag-over");
    const file = e.dataTransfer?.files[0];
    if (file) {
      const dt = new DataTransfer();
      dt.items.add(file);
      fileInput.files = dt.files;
      fileNameDisplay.textContent = file.name;
    }
  });
}

// ── Upload Form ────────────────────────────────────────────────────────────
const uploadForm = document.getElementById("uploadForm");
const uploadLog = document.getElementById("uploadLog");
const uploadLogEntries = document.getElementById("uploadLogEntries");

if (uploadForm) {
  uploadForm.addEventListener("submit", async (e) => {
    e.preventDefault();

    const submitBtn = uploadForm.querySelector('[type="submit"]');
    submitBtn.disabled = true;
    submitBtn.innerHTML = `<span class="spinner"></span> Encrypting...`;

    uploadLog.style.display = "block";
    uploadLogEntries.innerHTML = "";

    const formData = new FormData(uploadForm);

    try {
      const res = await fetch("/upload", { method: "POST", body: formData });
      const data = await res.json();

      if (data.error) {
        appendLog(uploadLogEntries, { step: "Error", msg: data.error, ok: false });
      } else {
        for (const log of data.logs) {
          await animatedLog(uploadLogEntries, log);
        }
        setTimeout(() => location.reload(), 2000);
      }
    } catch (err) {
      appendLog(uploadLogEntries, { step: "Error", msg: String(err), ok: false });
    } finally {
      submitBtn.disabled = false;
      submitBtn.innerHTML = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg> Encrypt & Send`;
    }
  });
}

// ── Verify Buttons ─────────────────────────────────────────────────────────
document.querySelectorAll(".verify-btn").forEach((btn) => {
  btn.addEventListener("click", async () => {
    const fileId = btn.dataset.fileId;
    const logRow = document.getElementById(`log-row-${fileId}`);
    const logEntries = document.getElementById(`log-entries-${fileId}`);

    const isOpen = logRow.style.display !== "none";
    if (isOpen) {
      logRow.style.display = "none";
      return;
    }

    logRow.style.display = "table-row";
    logEntries.innerHTML = "";
    btn.disabled = true;
    btn.innerHTML = `<span class="spinner"></span> Verifying...`;

    try {
      const res = await fetch(`/download_info/${fileId}`);
      const data = await res.json();

      if (data.error) {
        appendLog(logEntries, { step: "Error", msg: data.error, ok: false });
      } else {
        for (const log of data.logs) {
          await animatedLog(logEntries, log);
        }
      }
    } catch (err) {
      appendLog(logEntries, { step: "Error", msg: String(err), ok: false });
    } finally {
      btn.disabled = false;
      btn.innerHTML = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z"/></svg> Verify & Info`;
    }
  });
});

// ── Log Helpers ────────────────────────────────────────────────────────────
function appendLog(container, log) {
  const entry = document.createElement("div");
  entry.className = "log-entry";

  const tag = document.createElement("span");
  tag.className = `log-tag ${log.ok === undefined ? "log-tag-working" : log.ok ? "log-tag-ok" : "log-tag-fail"}`;
  tag.textContent = log.ok === undefined ? "..." : log.ok ? "OK" : "FAIL";

  const stepName = document.createElement("span");
  stepName.className = "log-step-name";
  stepName.textContent = `[${log.step}]`;

  const msg = document.createElement("span");
  msg.className = "log-msg";
  msg.textContent = log.msg;

  entry.appendChild(tag);
  entry.appendChild(stepName);
  entry.appendChild(msg);
  container.appendChild(entry);
  container.scrollTop = container.scrollHeight;
  return entry;
}

function animatedLog(container, log, delayMs = 350) {
  return new Promise((resolve) => {
    setTimeout(() => {
      appendLog(container, log);
      resolve();
    }, delayMs);
  });
}

// ── Auto-dismiss flashes ───────────────────────────────────────────────────
setTimeout(() => {
  document.querySelectorAll(".alert").forEach((a) => {
    a.style.transition = "opacity 0.5s";
    a.style.opacity = "0";
    setTimeout(() => a.remove(), 500);
  });
}, 5000);
