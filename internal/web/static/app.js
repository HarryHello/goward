(() => {
  "use strict";

  // Resolve the theme before the stylesheet requests the landscape.
  const system = window.matchMedia("(prefers-color-scheme: dark)");
  let preference;
  try {
    preference = localStorage.getItem("goward-theme");
  } catch {
    // Storage may be disabled. The switch still works on this page.
  }

  function applyTheme() {
    const theme = preference || (system.matches ? "dark" : "light");
    document.documentElement.dataset.theme = theme;
    const toggle = document.querySelector(".theme");
    if (toggle) {
      toggle.title = theme === "dark" ? "切换到浅色模式" : "切换到深色模式";
      toggle.setAttribute("aria-label", toggle.title);
    }
  }
  applyTheme();
  system.addEventListener("change", applyTheme);

  function toast(text) {
    const box = document.querySelector(".toast");
    box.textContent = text;
    clearTimeout(toast.timer);
    toast.timer = setTimeout(() => { box.textContent = ""; }, 1800);
  }

  async function copy(button) {
    try {
      await navigator.clipboard.writeText(button.dataset.copy);
      toast("入口地址已复制");
    } catch {
      const range = document.createRange();
      range.selectNodeContents(button.previousElementSibling);
      const selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
      let copied = false;
      try {
        copied = document.execCommand("copy");
      } catch {
        // Leave the address selected for manual copying.
      }
      if (copied) {
        selection.removeAllRanges();
        toast("入口地址已复制");
      } else {
        toast("地址已选中，请手动复制");
      }
    }
  }

  function enableSearch(input) {
    const empty = document.createElement("p");
    empty.className = "empty";
    empty.textContent = "没有匹配的记录，请尝试其他关键词。";
    const label = input.closest("label");

    function filter() {
      const table = document.querySelector("table");
      label.hidden = !table;
      if (!table) return;
      const rows = Array.from(table.tBodies[0].rows);
      const query = input.value.trim().toLowerCase();
      for (const row of rows) {
        row.hidden = !row.textContent.toLowerCase().includes(query);
      }
      if (empty.previousElementSibling !== table) table.after(empty);
      empty.hidden = rows.some(row => !row.hidden);
    }
    input.addEventListener("input", filter);
    return filter;
  }

  function enhanceSelect(select) {
    const control = select.parentElement;
    const label = select.labels[0];
    const trigger = document.createElement("button");
    const value = document.createElement("span");
    const list = document.createElement("div");
    const options = Array.from(select.options).filter(option => !option.disabled && (!select.required || option.value !== ""));
    if (!label || options.length === 0) return;

    trigger.type = "button";
    trigger.className = "select-trigger";
    trigger.id = `${select.id}-trigger`;
    trigger.setAttribute("role", "combobox");
    trigger.setAttribute("aria-labelledby", label.id);
    trigger.setAttribute("aria-expanded", "false");
    if (select.required) trigger.setAttribute("aria-required", "true");
    if (select.hasAttribute("aria-describedby")) {
      trigger.setAttribute("aria-describedby", select.getAttribute("aria-describedby"));
    }
    trigger.append(value);

    list.id = `${select.id}-options`;
    list.className = "select-options";
    list.setAttribute("role", "listbox");
    list.setAttribute("aria-labelledby", label.id);
    list.hidden = true;
    trigger.setAttribute("aria-controls", list.id);

    const items = options.map((option, index) => {
      const item = document.createElement("div");
      item.id = `${list.id}-${index}`;
      item.className = "select-option";
      item.setAttribute("role", "option");
      item.textContent = option.label;
      item.addEventListener("click", () => choose(index));
      list.append(item);
      return item;
    });
    label.htmlFor = trigger.id;
    select.before(trigger);
    select.after(list);
    select.hidden = true;

    let active = -1;
    let search = "";
    let lastKeyTime = 0;
    function sync() {
      value.textContent = select.selectedOptions[0]?.label ?? "";
      trigger.toggleAttribute("data-placeholder", select.value === "");
      if (select.validity.valid) trigger.removeAttribute("aria-invalid");
      items.forEach((item, index) => item.setAttribute("aria-selected", String(options[index].selected)));
    }

    function highlight(index) {
      items[active]?.classList.remove("active");
      active = Math.max(0, Math.min(index, items.length - 1));
      const item = items[active];
      item.classList.add("active");
      trigger.setAttribute("aria-activedescendant", item.id);
      item.scrollIntoView({ block: "nearest" });
    }

    function open(fallback = 0) {
      list.hidden = false;
      trigger.setAttribute("aria-expanded", "true");
      const selected = options.findIndex(option => option.selected);
      highlight(selected < 0 ? fallback : selected);
    }

    function close() {
      list.hidden = true;
      trigger.setAttribute("aria-expanded", "false");
      trigger.removeAttribute("aria-activedescendant");
      search = "";
    }

    function choose(index) {
      select.selectedIndex = options[index].index;
      select.dispatchEvent(new Event("change", { bubbles: true }));
      close();
    }

    select.addEventListener("change", sync);
    select.addEventListener("invalid", event => {
      event.preventDefault();
      trigger.setAttribute("aria-invalid", "true");
      trigger.focus();
      open();
    });
    trigger.addEventListener("click", () => {
      trigger.focus({ preventScroll: true });
      if (list.hidden) open();
      else close();
    });
    trigger.addEventListener("blur", close);
    list.addEventListener("mousedown", event => {
      if (event.target.closest('[role="option"]')) event.preventDefault();
    });
    trigger.addEventListener("keydown", event => {
      const key = event.key;
      if (key === "Escape" && !list.hidden) {
        event.preventDefault();
        event.stopPropagation();
        close();
      } else if (key === "Enter" || key === " ") {
        event.preventDefault();
        if (list.hidden) open();
        else choose(active);
      } else if (key === "Tab" && !list.hidden) {
        choose(active);
      } else if (["ArrowDown", "ArrowUp", "Home", "End"].includes(key)) {
        event.preventDefault();
        const wasClosed = list.hidden;
        if (wasClosed) open(key === "ArrowUp" ? items.length - 1 : 0);
        if (key === "Home") highlight(0);
        else if (key === "End") highlight(items.length - 1);
        else if (!wasClosed) highlight(active + (key === "ArrowDown" ? 1 : -1));
      } else if (key.length === 1 && !event.ctrlKey && !event.metaKey && !event.altKey) {
        event.preventDefault();
        if (list.hidden) open();
        search = (event.timeStamp - lastKeyTime < 650 ? search : "") + key.toLocaleLowerCase();
        lastKeyTime = event.timeStamp;
        const match = options.findIndex(option => option.label.toLocaleLowerCase().startsWith(search));
        if (match >= 0) highlight(match);
      }
    });
    document.addEventListener("pointerdown", event => {
      if (!list.hidden && !control.contains(event.target)) close();
    });
    sync();
  }

  function watchRules(main, afterUpdate) {
    const fragments = Array.from(main.querySelectorAll("[data-rule-fragment]"), node => ({
      node, html: node.innerHTML,
    }));
    const dialogOpen = () => main.querySelector("dialog[open], dialog:target");
    let timer;
    let fetching = false;

    function schedule(delay) {
      clearTimeout(timer);
      if (document.hidden || fetching || !main.querySelector("[data-awaiting-rule]")) return;
      const transitioning = main.querySelector(".pending[data-awaiting-rule]");
      timer = setTimeout(update, delay ?? (transitioning ? 1000 : 5000));
    }

    async function update() {
      if (document.hidden || dialogOpen()) {
        schedule();
        return;
      }
      let retryDelay;
      fetching = true;
      try {
        const response = await fetch(main.dataset.ruleRefresh, {
          cache: "no-store", signal: AbortSignal.timeout?.(6000),
        });
        if (response.redirected) {
          window.location.replace(response.url);
          return;
        }
        const fallback = main.querySelector("[data-rule-fallback]");
        if (response.status === 404 && fallback) {
          window.location.replace(fallback.href);
          return;
        }
        if (!response.ok) {
          retryDelay = 5000;
          return;
        }

        const page = new DOMParser().parseFromString(await response.text(), "text/html");
        if (document.hidden || dialogOpen()) return;
        let changed = false;
        for (const fragment of fragments) {
          const next = page.getElementById(fragment.node.id);
          if (!next?.hasAttribute("data-rule-fragment") || next.innerHTML === fragment.html) continue;
          fragment.html = next.innerHTML;
          fragment.node.replaceChildren(...next.childNodes);
          changed = true;
        }
        if (changed) afterUpdate();
      } catch {
        retryDelay = 5000;
      } finally {
        fetching = false;
        schedule(retryDelay);
      }
    }

    document.addEventListener("visibilitychange", () => schedule(0));
    schedule();
  }

  document.addEventListener("DOMContentLoaded", () => {
    const toggle = document.querySelector(".theme");
    applyTheme();
    toggle.hidden = false;
    toggle.addEventListener("click", () => {
      preference = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
      applyTheme();
      try {
        localStorage.setItem("goward-theme", preference);
      } catch {
        // Keep the session usable even without persistent storage.
      }
    });

    document.querySelectorAll(".reveal").forEach(button => {
      button.hidden = false;
      button.addEventListener("click", () => {
        const input = button.previousElementSibling;
        const reveal = input.type === "password";
        input.type = reveal ? "text" : "password";
        button.setAttribute("aria-label", reveal ? "隐藏密码" : "显示密码");
      });
    });
    document.querySelectorAll(".select-control > select").forEach(enhanceSelect);

    const search = document.querySelector('input[type="search"]');
    const filter = search ? enableSearch(search) : undefined;
    function refreshControls() {
      document.querySelectorAll("[data-copy][hidden]").forEach(button => { button.hidden = false; });
      filter?.();
    }
    const main = document.querySelector("[data-rule-refresh]");
    if (main) watchRules(main, refreshControls);
    refreshControls();

    const profile = document.querySelector(".profile");
    if (profile) {
      document.addEventListener("click", event => {
        if (!profile.contains(event.target)) profile.open = false;
      });
      document.addEventListener("keydown", event => {
        if (event.key === "Escape" && profile.open) {
          profile.open = false;
          profile.querySelector("summary").focus();
        }
      });
    }
  });

  // Fragment links also open the forms via :target without scripting.
  document.addEventListener("click", event => {
    const copyButton = event.target.closest("[data-copy]");
    if (copyButton) {
      copy(copyButton);
      return;
    }

    const trigger = event.target.closest('a[aria-haspopup="dialog"]');
    if (trigger) {
      const dialog = document.getElementById(trigger.hash.slice(1));
      if (!dialog?.showModal) return;
      event.preventDefault();
      dialog.showModal();
      dialog.querySelector("input:not([type=hidden]), select")?.focus();
    }

    const dialog = event.target.closest("dialog[open]");
    if (!dialog) return;
    if (event.target.closest(".close")) {
      event.preventDefault();
      dialog.close();
    } else if (dialog === event.target) {
      const rect = dialog.getBoundingClientRect();
      if (event.clientX < rect.left || event.clientX > rect.right ||
          event.clientY < rect.top || event.clientY > rect.bottom) dialog.close();
    }
  });

  document.addEventListener("submit", event => {
    const message = event.submitter?.dataset.confirm || event.target.dataset.confirm;
    if (message && !window.confirm(message)) event.preventDefault();
  });
})();
