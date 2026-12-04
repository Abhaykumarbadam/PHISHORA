/**
 * Signature Initial-Load Choreography for Phishora AI Homepage:
 *   1. PHISHORA AI letter-by-letter left-to-right reveal (~0 ms -> 900 ms)
 *      ("PHISHORA" in #11111B, "AI" in #C700C7; zero layout shift).
 *   2. Shield/lock emblem scale/fade pop-up with subtle purple activation highlight (~920 ms -> 1420 ms).
 *   3. Tagline + URL Scanner smooth fade/slide up (~1420 ms -> 2150 ms).
 *
 * Honors prefers-reduced-motion and plays only once per page load (never replays when switching back to Home).
 */
export function initHeroChoreography({ heroStage, titleEl, emblemEl }) {
  if (!heroStage || !titleEl) return { finishNow: () => {} };

  const rawText = (titleEl.dataset.titleText || titleEl.textContent || "PHISHORA AI").trim();
  const splitIdx = rawText.lastIndexOf(" ");
  const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const shouldAnimate = heroStage.classList.contains("intro-pending") && !reduceMotion;

  titleEl.setAttribute("aria-label", rawText);
  titleEl.textContent = "";

  Array.from(rawText).forEach((ch, idx) => {
    const span = document.createElement("span");
    span.className = "char";
    if (splitIdx !== -1 && idx > splitIdx) {
      span.classList.add("char-ai");
    }
    if (ch === " ") {
      span.classList.add("char-space");
      span.textContent = "\u00A0";
    } else {
      span.textContent = ch;
    }
    span.setAttribute("aria-hidden", "true");
    span.style.setProperty("--i", String(idx));
    titleEl.appendChild(span);
  });

  let completed = false;
  const timers = [];

  function finishNow() {
    if (completed) return;
    completed = true;
    timers.forEach((t) => window.clearTimeout(t));
    timers.length = 0;
    heroStage.classList.remove("intro-pending", "seq-title", "seq-emblem", "seq-scanner");
    heroStage.classList.add("intro-complete");
    emblemEl?.classList.remove("is-activating");
    titleEl.classList.remove("is-animating");
    titleEl.classList.add("is-revealed");
  }

  if (!shouldAnimate) {
    finishNow();
    return { finishNow };
  }

  // Defer one animation frame so initial paint establishes layout boxes without shifting
  window.requestAnimationFrame(() => {
    if (completed) return;
    heroStage.classList.add("seq-title");
    titleEl.classList.add("is-animating");

    timers.push(
      window.setTimeout(() => {
        heroStage.classList.add("seq-emblem");
        emblemEl?.classList.add("is-activating");
      }, 920)
    );

    timers.push(
      window.setTimeout(() => {
        heroStage.classList.add("seq-scanner");
      }, 1420)
    );

    timers.push(
      window.setTimeout(() => {
        finishNow();
      }, 2250)
    );
  });

  return { finishNow };
}
