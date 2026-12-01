

const body = document.body;
const form_tag = document.querySelector("form");
const main_box = document.querySelector(".main-box");
const footer = document.querySelector("footer");
const title_text = document.querySelector(".title-text");

const theme_change_btn = document.querySelector("#theme_change_btn");
const icon = theme_change_btn ? theme_change_btn.firstElementChild : null;

const main_input = document.querySelector("#main_input");
const text_char = document.querySelector("#text-char");
const fa_xmark = document.querySelector(".fa-xmark");
const sumbit_btn = document.querySelector("#sumbit_btn");

const result_box = document.querySelector("#result_box");
const result_status_icon = document.querySelector(".result-status-icon");
const result_title = document.querySelector(".link-Isvalid_text");
const result_title_icon = document.querySelector(".result-title i");
const result_description = document.querySelector(".result-description");

const result_risk = document.querySelector(".result-item:nth-child(1) .result-value");
const result_date = document.querySelector(".result-item:nth-child(2) .result-value");
const result_type = document.querySelector(".result-item:nth-child(3) .result-value");

const new_test_btn = document.querySelector("#new_test_btn");

if (localStorage.getItem("theme") === "light") {
    body.classList.add("light");
    if (icon) icon.classList.replace("fa-moon", "fa-sun");
}

if (theme_change_btn) {
    theme_change_btn.addEventListener("click", () => {
        body.classList.toggle("light");
        const theme = body.classList.contains("light") ? "light" : "dark";
        localStorage.setItem("theme", theme);
        if (icon) {
            icon.classList.toggle("fa-sun", theme === "light");
            icon.classList.toggle("fa-moon", theme === "dark");
        }
    });
}

if (main_input && text_char) {
    main_input.addEventListener("input", () => {
        const count = main_input.value.replace(/\s/g, "").length;
        text_char.textContent = count === 0 ? "Empty" : count;
    });
}

if (fa_xmark && main_input && text_char) {
    fa_xmark.addEventListener("click", () => {
        main_input.value = "";
        text_char.textContent = "Empty";
        main_input.focus();
    });
}

function showAnalysisResult(result) {
    if (!result_box) return;

    result_box.classList.remove("safe", "warning", "danger");

    if (result_risk) result_risk.textContent = `${result.score} از ۱۰۰`;
    if (result_date) result_date.textContent = new Date().toLocaleDateString("fa-IR");
    if (result_type) result_type.textContent = result.protocol || "نامعتبر";
    if (result_title) result_title.textContent = result.status;

    if (result.riskLevel === "low") {
        result_box.classList.add("safe");
        if (result_title_icon) result_title_icon.className = "fa-solid fa-circle-check";
        if (result_status_icon) result_status_icon.innerHTML = '<i class="fa-solid fa-check"></i>';
    } else if (result.riskLevel === "medium") {
        result_box.classList.add("warning");
        if (result_title_icon) result_title_icon.className = "fa-solid fa-triangle-exclamation";
        if (result_status_icon) result_status_icon.innerHTML = '<i class="fa-solid fa-exclamation"></i>';
    } else {
        result_box.classList.add("danger");
        if (result_title_icon) result_title_icon.className = "fa-solid fa-circle-xmark";
        if (result_status_icon) result_status_icon.innerHTML = '<i class="fa-solid fa-xmark"></i>';
    }

    if (result_description) {
        const messages = [...result.reasons, ...result.warnings];
        result_description.textContent = [...new Set(messages)].join(" ");
    }

    if (form_tag) form_tag.style.display = "none";
    if (footer) footer.style.display = "none";
    if (title_text) title_text.style.display = "none";
    result_box.hidden = false;
}

if (form_tag) {
    form_tag.addEventListener("submit", event => {
        event.preventDefault();

        if (!main_input) return;

        const entered_url = main_input.value.trim();
        if (!entered_url) {
            main_input.focus();
            return;
        }

        if (!window.URLAnalyzer || typeof window.URLAnalyzer.analyze !== "function") {

            return;
        }

        const result = window.URLAnalyzer.analyze(entered_url);
        showAnalysisResult(result);

    });
}

if (new_test_btn) {
    new_test_btn.addEventListener("click", () => {
        if (result_box) {
            result_box.hidden = true;
            result_box.classList.remove("safe", "warning", "danger");
        }
        if (form_tag) form_tag.style.display = "block";
        if (footer) footer.style.display = "flex";
        if (title_text) title_text.style.display = "block";
        if (main_input) {
            main_input.value = "";
            main_input.focus();
        }
        if (text_char) text_char.textContent = "Empty";
    });
}
