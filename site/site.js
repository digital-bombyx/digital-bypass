// digital-bypass — сайт. Всё здесь — украшения: без JS страница полностью читается.
document.documentElement.classList.add("js");

// 1. Лесенка задержек для браузеров без sibling-index().
if (!CSS.supports("animation-delay: calc(sibling-index() * 0.1s)")) {
  document.querySelectorAll(".term-lines").forEach((list) =>
    [...list.children].forEach((el, i) => el.style.setProperty("--sibling-index", i + 1)),
  );
}

// 2. Терминал начинает «печатать», когда попадает на экран.
const term = document.querySelector(".term");
if (term && "IntersectionObserver" in window) {
  const io = new IntersectionObserver(
    (entries) => {
      if (entries.some((e) => e.isIntersecting)) {
        term.classList.add("play");
        io.disconnect();
      }
    },
    { threshold: 0.35 },
  );
  io.observe(term);
} else if (term) {
  term.classList.add("play");
}

// 3. Снимки открываются в <dialog>; без JS ссылка просто откроет картинку.
const box = document.getElementById("lightbox");
if (box && typeof box.showModal === "function") {
  const img = box.querySelector("img");
  const cap = box.querySelector(".lb-cap");
  document.querySelectorAll(".shot").forEach((a) => {
    a.addEventListener("click", (e) => {
      e.preventDefault();
      img.src = a.href;
      img.alt = a.querySelector("img").alt;
      cap.textContent = a.dataset.caption;
      box.showModal();
    });
  });
  // Закрытие по клику мимо снимка там, где closedby ещё не поддерживается.
  if (!("closedBy" in HTMLDialogElement.prototype)) {
    box.addEventListener("click", (e) => {
      if (e.target === box) box.close();
    });
  }
}
