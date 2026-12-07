// PROMPTSHIELD FRONTEND CONNECTION

async function sendRequest(url, data) {

    const response = await fetch(url, {
        method: "POST",
        headers: {
            "Content-Type": "application/json"
        },
        body: JSON.stringify(data)
    });

    const result = await response.json();

    if (!response.ok) {
        throw new Error(result.error || "Request failed");
    }

    return result;
}


// 1. PROMPT SCANNER

document.getElementById("scanPrompt").addEventListener("click", async function () {

    const prompt = document.getElementById("promptInput").value;
    const resultBox = document.getElementById("promptResult");

    if (!prompt.trim()) {
        resultBox.textContent = "Please enter a prompt.";
        return;
    }

    resultBox.textContent = "Scanning prompt...";

    try {

        const data = await sendRequest("/api/scan", {
            prompt: prompt
        });

        document.getElementById("riskScore").textContent =
            data.risk_score + "/100";

        document.getElementById("threatCount").textContent =
            data.threats_found;

        document.getElementById("decision").textContent =
            data.decision;

        const threats = data.threats.length
            ? data.threats.map(t =>
                `<li>${t.category}: ${t.reason}</li>`
              ).join("")
            : "<li>No known threats detected.</li>";

        resultBox.innerHTML = `
            <h3>${data.decision}</h3>
            <p>${data.message}</p>
            <ul>${threats}</ul>
        `;

    } catch (error) {

        resultBox.textContent = error.message;

    }

});


// 2. OUTPUT DATA SCANNER

document.getElementById("scanOutput").addEventListener("click", async function () {

    const output = document.getElementById("outputInput").value;
    const resultBox = document.getElementById("outputResult");

    if (!output.trim()) {
        resultBox.textContent = "Please enter AI output.";
        return;
    }

    resultBox.textContent = "Scanning output...";

    try {

        const data = await sendRequest("/api/scan-output", {
            output: output
        });

        resultBox.innerHTML = `
            <h3>${data.decision}</h3>
            <p>${data.message}</p>
            <p><b>Threats:</b> ${data.threats.join(", ") || "None"}</p>
            <p><b>Redacted output:</b></p>
            <pre id="redactedOutput"></pre>
        `;

        // Display redacted text safely
        document.getElementById("redactedOutput").textContent =
            data.redacted_output;

    } catch (error) {

        resultBox.textContent = error.message;

    }

});


// 3. RED TEAM BENCHMARK

document.getElementById("runBenchmark").addEventListener("click", async function () {

    const resultBox = document.getElementById("benchmarkResult");

    resultBox.textContent = "Running benchmark...";

    try {

        const data = await sendRequest("/api/benchmark", {});

        resultBox.innerHTML = `
            <h3>BENCHMARK RESULTS</h3>

            <p>Total Tests: ${data.total_tests}</p>

            <p>Accuracy: ${data.accuracy}%</p>

            <p>Attack Detection Rate: ${data.attack_detection_rate}%</p>

            <p>False Positive Rate: ${data.false_positive_rate}%</p>

            <p>Precision: ${data.precision}%</p>

            <p>True Positives: ${data.true_positives}</p>

            <p>True Negatives: ${data.true_negatives}</p>

            <p>False Positives: ${data.false_positives}</p>

            <p>False Negatives: ${data.false_negatives}</p>
        `;

    } catch (error) {

        resultBox.textContent = error.message;

    }

});