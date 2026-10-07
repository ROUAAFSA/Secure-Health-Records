document.querySelectorAll("[data-password-toggle]").forEach((toggle) => {
    toggle.addEventListener("click", () => {
        const input = document.getElementById(toggle.dataset.target);
        const isVisible = input.type === "text";

        input.type = isVisible ? "password" : "text";
        toggle.classList.toggle("is-visible", !isVisible);
        toggle.setAttribute("aria-label", isVisible ? "Show password" : "Hide password");
        toggle.setAttribute("title", isVisible ? "Show password" : "Hide password");
    });
});
