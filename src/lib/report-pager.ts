// Match both the portal's paged query and its client-side search results.
export const REPORT_PAGE_SIZE = 15;
export const PAGER_SELECTOR = "[data-msrc-helper-pager]";
const NATIVE_PAGER = "data-msrc-helper-native-pager";

export function restorePager(): void {
  document.querySelector(PAGER_SELECTOR)?.remove();
  for (const native of document.querySelectorAll<HTMLElement>(`[${NATIVE_PAGER}]`)) {
    native.style.display = native.getAttribute(NATIVE_PAGER) || "";
    native.removeAttribute(NATIVE_PAGER);
  }
}

// The portal's sticky footer is outside the grid. Don't click or edit its
// controls: they change the underlying All/Reviewing/etc. query and page.
function hideNativePager(): HTMLElement | undefined {
  let anchor: HTMLElement | undefined;
  for (const previous of document.querySelectorAll('button[title="Previous"]')) {
    const root = previous.parentElement;
    if (!root?.querySelector('button[title="Next"]') ||
        !root.querySelector('[title^="You are currently on page:"]')) continue;
    if (!root.hasAttribute(NATIVE_PAGER)) root.setAttribute(NATIVE_PAGER, root.style.display);
    root.style.display = "none";
    anchor ??= root;
  }
  return anchor;
}

export function renderPager(
  grid: HTMLElement,
  view: string,
  page: number,
  pages: number,
  select: (page: number) => void
): void {
  const anchor = hideNativePager() ?? grid;
  let nav = document.querySelector<HTMLElement>(PAGER_SELECTOR);
  if (pages < 2) {
    nav?.remove();
    return;
  }
  if (!nav) {
    nav = document.createElement("nav");
    nav.style.cssText = "display:flex;align-items:center;gap:4px;padding:1px 5px;";
  }
  if (anchor.nextElementSibling !== nav) anchor.after(nav);
  const key = `${view}:${page}:${pages}`;
  if (nav.dataset.msrcHelperPager === key) return;
  nav.dataset.msrcHelperPager = key;
  nav.setAttribute("aria-label", `${view} pages`);
  fillPageButtons(nav, page, pages, select);
}

export function fillPageButtons(
  nav: HTMLElement,
  page: number,
  pages: number,
  select: (page: number) => void
): void {
  nav.replaceChildren();

  const button = (target: number, label: string) => {
    const b = document.createElement("button");
    b.type = "button";
    b.textContent = label;
    b.disabled = target === page || target < 0 || target >= pages;
    b.style.cssText = "background:transparent;color:inherit;border:0;font:inherit;min-width:32px;height:32px;";
    if (target === page) {
      b.setAttribute("aria-current", "page");
      b.style.fontWeight = "600";
      b.style.borderBottom = "2px solid currentColor";
    } else if (b.disabled) {
      b.style.opacity = "0.5";
    } else {
      b.style.cursor = "pointer";
      b.addEventListener("click", () => select(target));
    }
    return b;
  };
  nav.append(button(page - 1, "Previous"));
  let last = -1;
  for (const n of [0, page - 1, page, page + 1, pages - 1]) {
    if (n <= last || n >= pages) continue;
    if (n > last + 1) nav.append("…");
    nav.append(button(n, String(n + 1)));
    last = n;
  }
  nav.append(button(page + 1, "Next"));
}
