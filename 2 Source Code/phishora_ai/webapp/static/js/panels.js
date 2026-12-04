/**
 * Horizontal Sliding Panel Controller (No Vertical Page Scroll).
 * Supports top navigation links, bottom dot switcher, ArrowLeft/ArrowRight keys,
 * and mobile horizontal touch swipe gestures.
 */
const SLUG_TO_INDEX = {
  home: 0,
  "how-it-works": 1,
  about: 2,
  history: 3,
};

export function initPanelController({ trackEl, onBeforeLeaveHome } = {}) {
  if (!trackEl) {
    return {
      goToPanel: () => {},
      getCurrentIndex: () => 0,
    };
  }

  const slides = Array.from(trackEl.querySelectorAll(".panel-slide"));
  const navLinks = Array.from(document.querySelectorAll("[data-panel-nav]"));
  const dots = Array.from(document.querySelectorAll(".panel-dot"));
  const prevBtn = document.getElementById("panel-prev-btn");
  const nextBtn = document.getElementById("panel-next-btn");

  let activeIndex = 0;

  function syncUiState(index) {
    trackEl.dataset.activePanel = String(index);
    trackEl.style.transform = `translate3d(-${index * 100}%, 0, 0)`;

    slides.forEach((slide, i) => {
      slide.setAttribute("aria-hidden", i === index ? "false" : "true");
    });

    navLinks.forEach((el) => {
      const target = Number(el.getAttribute("data-panel-nav"));
      if (el.tagName === "A" && el.closest(".site-nav")) {
        if (target === index) {
          el.setAttribute("aria-current", "page");
        } else {
          el.removeAttribute("aria-current");
        }
      }
    });

    dots.forEach((dot) => {
      const target = Number(dot.getAttribute("data-panel-nav"));
      dot.classList.toggle("is-active", target === index);
      dot.setAttribute("aria-pressed", target === index ? "true" : "false");
    });

    if (prevBtn) prevBtn.disabled = index <= 0;
    if (nextBtn) nextBtn.disabled = index >= slides.length - 1;
  }

  function goToPanel(rawIndex, { updateHash = true } = {}) {
    const clamped = Math.max(0, Math.min(slides.length - 1, Number(rawIndex) || 0));
    if (clamped !== 0 && typeof onBeforeLeaveHome === "function") {
      onBeforeLeaveHome();
    }
    activeIndex = clamped;
    syncUiState(clamped);

    if (updateHash) {
      const slug = slides[clamped]?.dataset.panelSlug || "home";
      const nextHash = slug === "home" ? "" : `#${slug}`;
      if (nextHash) {
        window.history.replaceState(null, "", nextHash);
      } else if (window.location.hash) {
        window.history.replaceState(null, "", window.location.pathname + window.location.search);
      }
    }
  }

  // Intercept in-page navigation links/buttons targeting horizontal panels
  navLinks.forEach((el) => {
    el.addEventListener("click", (event) => {
      const targetIdx = Number(el.getAttribute("data-panel-nav"));
      if (Number.isInteger(targetIdx)) {
        event.preventDefault();
        goToPanel(targetIdx);
        // Close mobile drawer if open
        const nav = document.getElementById("primary-nav");
        const toggleBtn = document.getElementById("nav-toggle");
        if (nav?.classList.contains("is-open")) {
          nav.classList.remove("is-open");
          toggleBtn?.setAttribute("aria-expanded", "false");
        }
      }
    });
  });

  prevBtn?.addEventListener("click", () => goToPanel(activeIndex - 1));
  nextBtn?.addEventListener("click", () => goToPanel(activeIndex + 1));

  // Keyboard navigation when not typing in inputs or interacting with radios
  document.addEventListener("keydown", (event) => {
    if (event.altKey || event.ctrlKey || event.metaKey) return;
    const tag = (event.target?.tagName || "").toLowerCase();
    if (tag === "input" || tag === "textarea" || tag === "select" || event.target?.isContentEditable) {
      return;
    }
    if (event.key === "ArrowRight") {
      event.preventDefault();
      goToPanel(activeIndex + 1);
    } else if (event.key === "ArrowLeft") {
      event.preventDefault();
      goToPanel(activeIndex - 1);
    }
  });

  // Mobile horizontal touch swipe without breaking inner vertical table scroll
  let touchStartX = null;
  let touchStartY = null;
  let ignoreSwipe = false;

  trackEl.addEventListener(
    "touchstart",
    (event) => {
      if (event.touches.length !== 1) return;
      const inHScroll = event.target?.closest?.(".table-scroll");
      ignoreSwipe = Boolean(inHScroll);
      touchStartX = event.touches[0].clientX;
      touchStartY = event.touches[0].clientY;
    },
    { passive: true }
  );

  trackEl.addEventListener(
    "touchend",
    (event) => {
      if (ignoreSwipe || touchStartX === null || touchStartY === null || event.changedTouches.length !== 1) {
        touchStartX = null;
        touchStartY = null;
        return;
      }
      const dx = event.changedTouches[0].clientX - touchStartX;
      const dy = event.changedTouches[0].clientY - touchStartY;
      touchStartX = null;
      touchStartY = null;

      if (Math.abs(dx) > 54 && Math.abs(dx) > Math.abs(dy) * 1.35) {
        if (dx < 0) goToPanel(activeIndex + 1);
        else goToPanel(activeIndex - 1);
      }
    },
    { passive: true }
  );

  // Initial deep-link resolution (#how-it-works, #about, #history)
  const initialSlug = (window.location.hash || "").replace(/^#/, "").toLowerCase();
  const initialIndex = Object.prototype.hasOwnProperty.call(SLUG_TO_INDEX, initialSlug)
    ? SLUG_TO_INDEX[initialSlug]
    : 0;
  goToPanel(initialIndex, { updateHash: false });

  window.addEventListener("hashchange", () => {
    const slug = (window.location.hash || "").replace(/^#/, "").toLowerCase();
    if (Object.prototype.hasOwnProperty.call(SLUG_TO_INDEX, slug)) {
      goToPanel(SLUG_TO_INDEX[slug], { updateHash: false });
    } else if (!slug) {
      goToPanel(0, { updateHash: false });
    }
  });

  return {
    goToPanel,
    getCurrentIndex: () => activeIndex,
  };
}
