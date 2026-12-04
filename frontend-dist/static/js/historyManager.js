/**
 * Current Browser Session Scans Panel.
 * Tracks genuine session results returned by POST /api/analyze (or optional ?demo=1 results)
 * without emitting failing /api/history requests when PHISHORA_PUBLIC=1 disables that API.
 * Direct navigation link to server-rendered /history remains intact.
 */
export function createSessionHistoryManager(refs, onSelectEntry) {
  const { emptyEl, tableWrapEl, tbodyEl, clearBtn } = refs;
  const entries = [];

  function render() {
    if (!tbodyEl || !emptyEl || !tableWrapEl) return;
    tbodyEl.innerHTML = "";

    if (entries.length === 0) {
      emptyEl.classList.remove("hidden");
      tableWrapEl.classList.add("hidden");
      clearBtn?.classList.add("hidden");
      return;
    }

    emptyEl.classList.add("hidden");
    tableWrapEl.classList.remove("hidden");
    clearBtn?.classList.remove("hidden");

    entries.forEach((entry, idx) => {
      const tr = document.createElement("tr");

      const tdTime = document.createElement("td");
      tdTime.textContent = entry.timeLabel;

      const tdUrl = document.createElement("td");
      tdUrl.className = "mono";
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "chip-btn";
      btn.textContent = entry.outcome.url.length > 64 ? `${entry.outcome.url.slice(0, 64)}…` : entry.outcome.url;
      btn.title = entry.outcome.url;
      btn.addEventListener("click", () => onSelectEntry(entries[idx].outcome));
      tdUrl.appendChild(btn);

      const tdVerdict = document.createElement("td");
      const pill = document.createElement("span");
      pill.className = `pill ${entry.outcome.verdict}`;
      pill.textContent = entry.outcome.verdict;
      tdVerdict.appendChild(pill);

      const tdScore = document.createElement("td");
      const scoreNum = Number(entry.outcome.score);
      tdScore.textContent = `${Number.isInteger(scoreNum) ? scoreNum : scoreNum.toFixed(1)} / 100`;

      const tdStage2 = document.createElement("td");
      tdStage2.textContent = entry.outcome.isDemo
        ? `${entry.outcome.stage2.statusLabel} (Demo)`
        : entry.outcome.stage2.statusLabel;

      tr.append(tdTime, tdUrl, tdVerdict, tdScore, tdStage2);
      tbodyEl.appendChild(tr);
    });
  }

  function record(outcome) {
    if (!outcome || !outcome.ok) return;
    const now = new Date();
    const hh = String(now.getHours()).padStart(2, "0");
    const mm = String(now.getMinutes()).padStart(2, "0");
    const ss = String(now.getSeconds()).padStart(2, "0");
    entries.unshift({ timeLabel: `${hh}:${mm}:${ss}`, outcome });
    if (entries.length > 10) entries.pop();
    render();
  }

  function clear() {
    entries.length = 0;
    render();
  }

  clearBtn?.addEventListener("click", clear);
  render();
  return { record, clear };
}
