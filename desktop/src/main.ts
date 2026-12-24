import { invoke } from "@tauri-apps/api/core";

interface AppStatus {
  platform_fs: string;
  credential_backend: string;
  active_account: { display_name?: string; username?: string } | null;
  default_channel: { title: string; telegram_channel_id: number } | null;
  file_count: number;
  folder_count: number;
  total_plain_bytes: number;
  encryption_configured: boolean;
  encryption_unlocked: boolean;
  cache: { entries: number; total_bytes: number; max_bytes: number; hits: number; misses: number };
}

interface DirEntry {
  name: string;
  virtual_path: string;
  kind: "file" | "directory";
  size: number;
  is_encrypted: boolean;
}

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  const units = ["KiB", "MiB", "GiB", "TiB"];
  let v = n;
  let i = -1;
  do { v /= 1024; i++; } while (v >= 1024 && i < units.length - 1);
  return `${v.toFixed(1)} ${units[i]}`;
}

async function refreshStatus() {
  const st = await invoke<AppStatus>("get_status");
  const pill = document.getElementById("conn-pill")!;
  if (st.active_account) {
    pill.textContent = st.active_account.display_name || "Connected";
    pill.classList.add("ok");
  } else {
    pill.textContent = "Not signed in";
    pill.classList.remove("ok");
  }

  document.getElementById("overview-cards")!.innerHTML = `
    <div class="card"><div class="label">Channel</div><div class="value">${st.default_channel?.title ?? "None"}</div></div>
    <div class="card"><div class="label">Files / Folders</div><div class="value">${st.file_count} / ${st.folder_count}</div></div>
    <div class="card"><div class="label">Stored Size</div><div class="value">${formatBytes(st.total_plain_bytes)}</div></div>
    <div class="card"><div class="label">Filesystem Adapter</div><div class="value">${st.platform_fs}</div></div>
  `;
  document.getElementById("security-info")!.innerHTML = `
    <div class="cards">
      <div class="card"><div class="label">Credential Store</div><div class="value">${st.credential_backend}</div></div>
      <div class="card"><div class="label">Encryption</div><div class="value">${st.encryption_configured ? (st.encryption_unlocked ? "Unlocked" : "Locked") : "Off"}</div></div>
    </div>
  `;
  document.getElementById("cache-info")!.innerHTML = `
    <div class="cards">
      <div class="card"><div class="label">Cached Chunks</div><div class="value">${st.cache.entries}</div></div>
      <div class="card"><div class="label">Cache Usage</div><div class="value">${formatBytes(st.cache.total_bytes)} / ${formatBytes(st.cache.max_bytes)}</div></div>
      <div class="card"><div class="label">Hits / Misses</div><div class="value">${st.cache.hits} / ${st.cache.misses}</div></div>
    </div>
  `;
}

async function listPath(path: string) {
  const entries = await invoke<DirEntry[]>("list_directory", { path });
  const tbody = document.getElementById("file-rows")!;
  tbody.innerHTML = entries
    .map(
      (e) =>
        `<tr><td>${e.name}</td><td>${e.kind}</td><td>${e.kind === "file" ? formatBytes(e.size) : "-"}</td><td>${e.is_encrypted ? "Yes" : "No"}</td></tr>`
    )
    .join("");
}

document.querySelectorAll<HTMLButtonElement>("nav button").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll("nav button").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById(`tab-${btn.dataset.tab}`)?.classList.add("active");
    if (btn.dataset.tab === "files") {
      void listPath((document.getElementById("path-input") as HTMLInputElement).value);
    } else if (btn.dataset.tab === "transfers") {
      void invoke("list_transfers").then((t) => {
        document.getElementById("transfers-out")!.textContent = JSON.stringify(t, null, 2);
      });
    }
  });
});

document.getElementById("btn-refresh")?.addEventListener("click", () => void refreshStatus());
document.getElementById("btn-ls")?.addEventListener("click", () => {
  void listPath((document.getElementById("path-input") as HTMLInputElement).value);
});
document.getElementById("btn-clear-cache")?.addEventListener("click", async () => {
  await invoke("clear_cache");
  await refreshStatus();
});
document.getElementById("btn-sync-push")?.addEventListener("click", async () => {
  await invoke("sync_push");
  await refreshStatus();
});
document.getElementById("btn-sync-pull")?.addEventListener("click", async () => {
  await invoke("sync_pull");
  await refreshStatus();
});
document.getElementById("btn-mkdir")?.addEventListener("click", async () => {
  const base = (document.getElementById("path-input") as HTMLInputElement).value.replace(/\/$/, "");
  const name = prompt("New folder name:");
  if (!name) return;
  await invoke("create_folder", { path: `${base}/${name}` });
  await listPath(base || "/");
});

void refreshStatus();
