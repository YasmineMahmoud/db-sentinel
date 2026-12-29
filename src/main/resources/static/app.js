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

function display(batch) {
    const count = batch.findings;
    const limited = batch.limitedStatements;
    const findings = batch.files.flatMap(file => file.result?.findings || []);
    if (batch.failed) {
        show("error", batch.scanned ? "Partial scan" : "Scan incomplete");
    } else if (count) {
        show("risk", count === 1 ? "1 finding" : count + " findings");
    } else {
        show(limited ? "error" : "clear", limited ? "No findings · Limited coverage" : "No findings");
    }
    add(results, "p", batch.scanned + " of " + batch.files.length + " files scanned · " +
        batch.statements + " statements · " + count + " findings", "summary");
    if (batch.failed) {
        add(results, "p", batch.failed + " file(s) could not be scanned. Totals exclude those files.", "notice");
    }
    if (count) {
        const totals = add(results, "div", "", "totals");
        for (const level of ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]) {
            const n = findings.filter(item => item.severity === level).length;
            if (n) add(totals, "span", n + " " + level, "badge " + level);
        }
    }
    if (limited) {
        add(results, "p", "Limited coverage · " + limited + " of " + batch.statements +
            " statements received token checks only. Verify their syntax separately.", "notice");
    }
    batch.files.forEach((file, index) => {
        const panel = add(results, "details", "", "file-report");
        panel.open = batch.files.length === 1 || !file.result;
        const summary = add(panel, "summary", (index + 1) + ". " + file.filename);
        const n = file.result?.findings.length;
        const status = !file.result ? "Failed" : n ? n + (n === 1 ? " finding" : " findings") : "No findings";
        add(summary, "span", status, !file.result ? "failed" : n ? "flagged" : "clear");
        if (!file.result) {
            add(panel, "p", file.error, "notice");
            return;
        }
        if (file.result.limitedStatements) add(panel, "p", "Limited coverage for this file.", "hint");
        if (!n) add(panel, "p", "No matches for the configured rules.");
        else renderFindings(panel, file.result);
    });
}

function renderFindings(panel, report) {
    const labels = {
        SECURITY_WEAKNESS: "Security weaknesses",
        SECURITY_MISCONFIGURATION: "Security misconfigurations",
        SECURITY_INDICATOR: "Security indicators",
        DATA_INTEGRITY: "Data integrity risks",
        OPERATIONAL_RISK: "Operational risks"
    };
    if (report.findings.length) {
        add(panel, "p", "Confidence describes the rule match. Review the context before treating it as a vulnerability.", "summary");
    }
    const groups = new Map();
    for (const item of report.findings) {
        if (!groups.has(item.category)) groups.set(item.category, []);
        groups.get(item.category).push(item);
    }
    const order = Object.keys(labels);
    for (const [category, items] of [...groups].sort(([a], [b]) => order.indexOf(a) - order.indexOf(b))) {
        add(panel, "h2", (labels[category] || category) + " · " + items.length, "group");
        for (const item of items) {
            const card = add(panel, "article", "", "risk " + item.severity);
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
    if (file.files.length > 10 || [...file.files].some(f => f.size > 2097152)) {
        show("error", "Check file limits");
        add(results, "p", "Choose up to 10 files, each 2 MB or smaller.");
        add(results, "button", "Choose files again").addEventListener("click", reset);
        return;
    }
    const data = new FormData(form);
    show("loading", "Scanning SQL files…");
    try {
        const response = await fetch(form.action, { method: "POST", body: data });
        if (!response.ok) {
            const error = await response.json().catch(() => ({}));
            show("error", response.status === 422 ? "Scan incomplete" : "Scan failed");
            const message = response.status === 413 ? "Choose up to 10 files, each 2 MB or smaller."
                : error.message || "Check the file and try again.";
            add(results, "p", message.replace(/^Scan incomplete\. /, ""));
        } else {
            display(await response.json());
        }
    } catch {
        show("error", "Scan failed");
        add(results, "p", "Could not read the server response. Check the connection and try again.");
    }
    add(results, "button", "Start another scan").addEventListener("click", reset);
});
