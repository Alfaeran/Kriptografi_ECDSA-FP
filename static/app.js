const $ = (selector) => document.querySelector(selector);

async function request(path, body) {
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const result = await response.json();
  if (!response.ok) throw new Error(result.error || "Request gagal.");
  return result;
}

function setBusy(button, busy, label) {
  button.disabled = busy;
  if (busy) {
    button.dataset.originalLabel = button.querySelector("span").textContent;
    button.querySelector("span").textContent = label;
  } else {
    button.querySelector("span").textContent = button.dataset.originalLabel;
  }
}

function showError(error) {
  window.alert(error.message);
}

function renderTicket(ticket) {
  const payload = ticket.payload;
  $("#preview-ticket-id").textContent = `ID: ${payload.id}`;
  $("#preview-name").textContent = payload.name;
  $("#preview-role").textContent = payload.role.toUpperCase();
  $("#preview-issued-date").textContent = payload.issued_at;
  $("#preview-signature-r").textContent = ticket.signature.r;
  $("#preview-signature-s").textContent = ticket.signature.s;
  $("#preview-json").textContent = JSON.stringify(ticket, null, 2);
  $("#encoded-ticket").value = encodeTicket(ticket);
  $("#copy-ticket").disabled = false;
  $("#preview-ticket").scrollIntoView({ behavior: "smooth", block: "nearest" });
}

function encodeTicket(ticket) {
  const bytes = new TextEncoder().encode(JSON.stringify(ticket));
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function displayAccess(access) {
  const isAdmin = access.page === "admin";
  $("#home-screen").classList.add("hidden");
  $("#ticket-entry-screen").classList.add("hidden");
  $("#access-screen").classList.remove("hidden");
  const card = $("#access-screen .access-card");
  card.classList.toggle("admin", isAdmin);
  $("#access-icon").textContent = isAdmin ? "⌘" : "○";
  $("#access-kicker").textContent = isAdmin ? "PASSAGE / CONTROL ROOM" : "PASSAGE / GENERAL";
  $("#access-title").textContent = isAdmin ? "Access granted." : "Welcome in.";
  $("#access-copy").textContent = isAdmin
    ? "Tiket admin valid. Control room terbuka."
    : "Tiket guest valid. Area umum terbuka.";
  $("#access-name").textContent = access.name;
  $("#access-id").textContent = `#${access.ticket_id}`;
  $("#admin-content").classList.toggle("hidden", !isAdmin);
  $("#guest-content").classList.toggle("hidden", isAdmin);
  window.scrollTo({ top: 0, behavior: "smooth" });
}

$("#holder-name").addEventListener("input", (event) => {
  $("#preview-name").textContent = event.target.value.trim() || "YOUR NAME HERE";
  if ($("#encoded-ticket").value) {
    $("#preview-ticket-id").textContent = "ID: --------";
    $("#preview-issued-date").textContent = "--";
    $("#preview-signature-r").textContent = "------------------------------------------------";
    $("#preview-signature-s").textContent = "------------------------------------------------";
    $("#preview-json").textContent = "Generate tiket untuk melihat JSON.";
    $("#encoded-ticket").value = "";
    $("#copy-ticket").disabled = true;
  }
});

$("#ticket-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = event.currentTarget.querySelector('button[type="submit"]');
  setBusy(button, true, "Signing ticket…");
  try {
    const form = new FormData(event.currentTarget);
    const { ticket } = await request("/api/tickets", {
      name: form.get("name"),
    });
    renderTicket(ticket);
  } catch (error) {
    showError(error);
  } finally {
    setBusy(button, false);
  }
});

$("#copy-ticket").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText($("#encoded-ticket").value);
  } catch (error) {
    showError(error);
  }
});

$("#open-access").addEventListener("click", () => {
  $("#home-screen").classList.add("hidden");
  $("#ticket-entry-screen").classList.remove("hidden");
  window.scrollTo({ top: 0, behavior: "smooth" });
});

$("#access-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = event.currentTarget.querySelector('button[type="submit"]');
  setBusy(button, true, "Verifying ticket…");
  try {
    const encodedTicket = $("#access-ticket-value").value.trim();
    const access = await request("/api/access", { ticket: encodedTicket });
    displayAccess(access);
  } catch (error) {
    showError(error);
  } finally {
    setBusy(button, false);
  }
});

$("#back-to-studio").addEventListener("click", () => {
  $("#ticket-entry-screen").classList.add("hidden");
  $("#home-screen").classList.remove("hidden");
  window.scrollTo({ top: 0, behavior: "smooth" });
});

$("#back-home").addEventListener("click", () => {
  $("#access-screen").classList.add("hidden");
  $("#home-screen").classList.remove("hidden");
  window.scrollTo({ top: 0, behavior: "smooth" });
});

async function loadPublicParameters() {
  const response = await fetch("/api/public-key");
  if (!response.ok) throw new Error("Public key tidak bisa dimuat.");
  const params = await response.json();
  const entries = [
    ["FIELD PRIME · p", params.p],
    ["CURVE COEFFICIENT · a", params.a],
    ["CURVE COEFFICIENT · b", params.b],
    ["BASE POINT · G", `x: ${params.G.x}\ny: ${params.G.y}`],
    ["SUBGROUP ORDER · n", params.n],
    ["PUBLIC KEY · Q = dG", `x: ${params.Q.x}\ny: ${params.Q.y}`],
  ];
  $("#public-parameters").innerHTML = entries.map(([label, value]) => `
    <div class="parameter-item">
      <div class="parameter-label">${label}</div>
      <code class="parameter-value">${value.split("\n").map((line) => `<span class="coordinate">${line}</span>`).join("")}</code>
    </div>`).join("");
}

loadPublicParameters().catch(showError);
