const form = document.querySelector("form");
const upload = form.closest("section");
const file = form.elements.file;
const results = document.querySelector("#results");

function add(parent, tag, text, className = "") {
    const node = document.createElement(tag);
    node.className = className;
    node.textContent = text;
    parent.append(node);
    return node;
}

function show(state, title) {
    upload.hidden = true;
    results.hidden = false;
    results.dataset.state = state;
    results.replaceChildren();
    const heading = add(results, "h1", title);
    heading.tabIndex = -1;
    heading.focus({ preventScroll: true });
    window.scrollTo(0, 0);
}

function reset() {
    form.reset();
    results.hidden = true;
    results.replaceChildren();
    upload.hidden = false;
    file.focus({ preventScroll: true });
    window.scrollTo(0, 0);
}

function display(report) {
    const count = report.findings.length;
    const limited = report.limitedStatements || 0;
    if (count) {
        show("risk", count === 1 ? "1 finding" : count + " findings");
    } else if (limited) {
        show("error", "No findings · Limited coverage");
    } else {
        show("clear", "No findings");
    }
    add(results, "p", report.filename + " · Statements reviewed: " + report.statements, "summary");
    if (count) {
        const totals = add(results, "div", "", "totals");
        for (const level of ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]) {
            const n = report.findings.filter(item => item.severity === level).length;
            if (n) add(totals, "span", n + " " + level, "badge " + level);
        }
    }
    if (limited) {
        add(results, "p", "Limited coverage · " + limited + " of " + report.statements +
            " statements received token checks only. Verify their syntax separately.", "notice");
    }
    if (!count) {
        add(results, "article", "The configured rules found no issues. Review the script before running it.");
    }
    const labels = {
        SECURITY_WEAKNESS: "Security weaknesses",
        SECURITY_MISCONFIGURATION: "Security misconfigurations",
        SECURITY_INDICATOR: "Security indicators",
        DATA_INTEGRITY: "Data integrity risks",
        OPERATIONAL_RISK: "Operational risks"
    };
    if (count) {
        add(results, "p", "Confidence describes the rule match. Review the context before treating it as a vulnerability.", "summary");
    }
    const groups = new Map();
    for (const item of report.findings) {
        if (!groups.has(item.category)) groups.set(item.category, []);
        groups.get(item.category).push(item);
    }
    const order = Object.keys(labels);
    for (const [category, items] of [...groups].sort(([a], [b]) => order.indexOf(a) - order.indexOf(b))) {
        add(results, "h2", (labels[category] || category) + " · " + items.length, "group");
        for (const item of items) {
            const card = add(results, "article", "", "risk " + item.severity);
            add(card, "b", item.severity, "badge " + item.severity);
            add(card, "span", "Line " + item.line);
            const details = [item.ruleId, "Confidence " + item.confidence, item.cwe].filter(Boolean);
            add(card, "small", details.join(" · "), "rule-meta");
            add(card, "h3", item.title);
            add(card, "p", item.advice);
        }
    }
}

form.addEventListener("submit", async event => {
    event.preventDefault();
    if (upload.hidden) return;
    const data = new FormData(form);
    show("loading", "Scanning SQL file…");
    try {
        const response = await fetch(form.action, { method: "POST", body: data });
        if (!response.ok) {
            const error = await response.json().catch(() => ({}));
            show("error", response.status === 422 ? "Scan incomplete" : "Scan failed");
            const message = response.status === 413 ? "Choose a file up to 2 MB."
                : error.message || "Check the file and try again.";
            add(results, "p", message.replace(/^Scan incomplete\. /, ""));
        } else {
            display(await response.json());
        }
    } catch {
        show("error", "Scan failed");
        add(results, "p", "Could not read the server response. Check the connection and try again.");
    }
    add(results, "button", "Scan another file").addEventListener("click", reset);
});
