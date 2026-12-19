"use strict";
const find = selector => document.querySelector(selector);
const files = [...document.querySelectorAll("input")];
const names = ["Escalate orders above $10,000", "Route missing cost center",
  "Check vendor status", "Reject duplicate request", "Require a buyer ID"];
const uuid = n => "00000000-0000-4000-8000-" + String(n).padStart(12, "0");

function sample(run, failure) {
  return JSON.stringify({
    id: uuid(run), environmentId: "demo", cdsBotId: uuid(10), testSetId: uuid(11),
    state: "Completed", totalTestCases: names.length,
    testCasesResults: names.map((_, i) => ({
      testCaseId: uuid(20 + i), state: "Completed",
      metricsResults: [{type: "ExactMatch", result: {status: i === failure ? "Fail" : "Pass"}}]
    }))
  });
}

function render(data, demo) {
  find("#source").textContent = demo ? "Synthetic demo  /  Purchasing agent" :
    "Imported runs  /  " + data.baseline_run + " → " + data.candidate_run;
  find("#headline").textContent = demo ? "Same pass rate. A new failure on high-value orders." :
    data.regressions + " metric regressions";
  find("#summary").textContent = "Cases passed  ·  Baseline " + data.baseline_passed + "/" +
    data.total + "  →  Candidate " + data.candidate_passed + "/" + data.total +
    (demo ? "   ·   Check the escalation rule before proceeding." : "");
  const body = find("tbody");
  body.replaceChildren();
  for (const row of data.rows) {
    const tr = body.insertRow();
    tr.dataset.change = row.change;
    if (demo) row.label = names[Number(row.case.slice(-12)) - 20];
    for (const text of [row.label || row.case, row.metric, row.baseline, row.candidate, row.change]) {
      tr.insertCell().textContent = text;
    }
  }
  find("#export").onclick = () => {
    const link = document.createElement("a");
    link.href = URL.createObjectURL(new Blob([JSON.stringify({...data, demo}, null, 2)],
      {type: "application/json"}));
    link.download = demo ? "purchasing-demo.json" : "copilot-comparison.json";
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  };
  find("#report").hidden = false;
}

async function compare(demo) {
  find("#report").hidden = true;
  find("#error").textContent = "";
  const controls = document.querySelectorAll("form input, form button");
  controls.forEach(el => el.disabled = true);
  try {
    if (!demo && files.some(el => el.files[0].size > 4 * 1024 * 1024)) {
      throw Error("Each input must be at most 4 MiB.");
    }
    const [baseline, candidate] = demo ? [sample(1, 1), sample(2, 0)] :
      await Promise.all(files.map(el => el.files[0].text()));
    const response = await fetch("/v1/copilot/compare", {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({baseline, candidate})
    });
    const data = await response.json();
    if (!response.ok) throw Error(data.detail);
    render(data, demo);
  } catch (error) {
    find("#error").textContent = "Comparison unavailable. " + error.message;
  } finally {
    controls.forEach(el => el.disabled = false);
  }
}

find("form").onchange = () => { find("#report").hidden = true; find("#error").textContent = ""; };
find("form").onsubmit = event => { event.preventDefault(); compare(false); };
find("#demo").onclick = () => { find("form").reset(); compare(true); };
compare(true);
