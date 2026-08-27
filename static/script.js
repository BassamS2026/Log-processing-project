let socket;
let timelineChart;
let totalLogsCount = 0;

document.addEventListener("DOMContentLoaded", () => {
    initWebSocket();
    initChart();
    fetchRecentLogs();
    fetchThreats();
    fetchStats();
    fetchTimeline();
    fetchTopSources();

    // Event Listeners targeting IDs directly
    document.getElementById("refresh-threats-btn").addEventListener("click", fetchThreats);
    document.getElementById("lookup-ip-btn").addEventListener("click", lookupIP);
    document.getElementById("blacklist-ip-btn").addEventListener("click", blacklistIP);

    // Event Delegation for dynamically created Resolve Buttons
    document.getElementById("threats-list").addEventListener("click", (event) => {
        if (event.target && event.target.tagName === "BUTTON") {
            const threatId = event.target.getAttribute("data-id");
            if (threatId) {
                resolveThreat(threatId, event.target);
            }
        }
    });
});

// ----------------------------------------------------
// 1. WebSockets & Real-time Integration
// ----------------------------------------------------
function initWebSocket() {
    socket = io("/ws/logs");

    const statusDot = document.getElementById("socket-status");
    const statusText = document.getElementById("socket-status-text");

    socket.on("connect", () => {
        statusDot.classList.add("connected");
        statusText.textContent = "Connected (Real-Time)";
    });

    socket.on("disconnect", () => {
        statusDot.classList.remove("connected");
        statusText.textContent = "Disconnected";
    });

    socket.on("new_log", (log) => {
        appendLogToFeed(log);
        totalLogsCount++;
        document.getElementById("total-logs-count").textContent = totalLogsCount;
    });

    socket.on("threat_alert", (alert) => {
        prependThreatToTable(alert);
        fetchStats();
    });
}

// ----------------------------------------------------
// 2. Data Fetching API Calls
// ----------------------------------------------------
async function fetchRecentLogs() {
    try {
        const res = await fetch("/api/logs/recent?limit=20");
        const logs = await res.json();
        totalLogsCount = logs.length;
        document.getElementById("total-logs-count").textContent = totalLogsCount;
        
        const feed = document.getElementById("log-feed");
        feed.innerHTML = "";
        logs.reverse().forEach(appendLogToFeed);
    } catch (err) {
        console.error("Failed fetching logs:", err);
    }
}

async function fetchThreats() {
    try {
        const res = await fetch("/api/threats");
        const threats = await res.json();
        const tbody = document.getElementById("threats-list");
        tbody.innerHTML = "";

        if (threats.length === 0) {
            tbody.innerHTML = '<tr><td colspan="6">No threat alerts detected yet.</td></tr>';
            return;
        }

        threats.forEach(prependThreatToTable);
    } catch (err) {
        console.error("Failed fetching threats:", err);
    }
}

async function fetchStats() {
    try {
        const res = await fetch("/api/threats/stats");
        const stats = await res.json();

        const bySeverity = stats.by_severity || {};
        const totalThreats = Object.values(bySeverity).reduce((a, b) => a + b, 0);

        document.getElementById("total-threats-count").textContent = totalThreats;
        document.getElementById("critical-threats-count").textContent = bySeverity["Critical"] || 0;
    } catch (err) {
        console.error("Failed fetching stats:", err);
    }
}

async function fetchTimeline() {
    try {
        const res = await fetch("/api/analytics/timeline?range=24");
        const data = await res.json();

        const labels = data.map(d => d.timestamp.split(" ")[1] || d.timestamp);
        const events = data.map(d => d.events);
        const threats = data.map(d => d.threats);

        timelineChart.data.labels = labels;
        timelineChart.data.datasets[0].data = events;
        timelineChart.data.datasets[1].data = threats;
        timelineChart.update();
    } catch (err) {
        console.error("Failed fetching timeline data:", err);
    }
}

async function fetchTopSources() {
    try {
        const res = await fetch("/api/analytics/top-sources");
        const sources = await res.json();

        const list = document.getElementById("top-sources-list");
        list.innerHTML = "";

        if (sources.length === 0) {
            list.innerHTML = '<li>No source data available</li>';
            return;
        }

        sources.forEach(item => {
            const li = document.createElement("li");
            li.innerHTML = `<span>${item.ip}</span> <strong>${item.count} logs</strong>`;
            list.appendChild(li);
        });
    } catch (err) {
        console.error("Failed fetching top sources:", err);
    }
}

// ----------------------------------------------------
// 3. Operations (Lookup, Blacklist, Resolve)
// ----------------------------------------------------
async function lookupIP() {
    const ip = document.getElementById("ip-lookup-input").value.trim();
    if (!ip) return;

    try {
        const res = await fetch(`/api/ip/${ip}/info`);
        const data = await res.json();

        const resultDiv = document.getElementById("ip-info-result");
        resultDiv.classList.add("active");
        resultDiv.innerHTML = `
            <strong>IP:</strong> ${data.ip_address}<br>
            <strong>Total Events:</strong> ${data.total_events}<br>
            <strong>Blacklisted:</strong> ${data.is_blacklisted ? '⚠️ Yes' : '✅ No'}
        `;
    } catch (err) {
        console.error("Error performing IP lookup:", err);
    }
}

async function blacklistIP() {
    const ip = document.getElementById("blacklist-ip-input").value.trim();
    const reason = document.getElementById("blacklist-reason-input").value.trim();

    if (!ip) return;

    try {
        const res = await fetch("/api/ip/blacklist", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ ip_address: ip, reason: reason })
        });

        if (res.ok) {
            alert(`IP ${ip} blacklisted.`);
            document.getElementById("blacklist-ip-input").value = "";
            document.getElementById("blacklist-reason-input").value = "";
            
            const blCount = document.getElementById("blacklisted-ips-count");
            blCount.textContent = parseInt(blCount.textContent || 0) + 1;
        }
    } catch (err) {
        console.error("Error blacklisting IP:", err);
    }
}

async function resolveThreat(threatId, btnElement) {
    try {
        const res = await fetch(`/api/threats/${threatId}/resolve`, { method: "POST" });
        if (res.ok) {
            btnElement.outerHTML = '<span>Resolved</span>';
        }
    } catch (err) {
        console.error("Error resolving threat:", err);
    }
}

// ----------------------------------------------------
// 4. UI Manipulations & Chart Initialization
// ----------------------------------------------------
function appendLogToFeed(log) {
    const feed = document.getElementById("log-feed");
    
    if (feed.children.length === 1 && feed.children[0].textContent.includes("Waiting")) {
        feed.innerHTML = "";
    }

    const entry = document.createElement("div");
    const timeStr = new Date(log.timestamp).toLocaleTimeString();
    const srcIp = log.source_ip || "N/A";
    
    entry.innerHTML = `<span>[${timeStr}]</span> <strong>${srcIp}</strong> - ${log.event_type.toUpperCase()} | ${log.raw_message}`;

    feed.appendChild(entry);
    feed.scrollTop = feed.scrollHeight;
}

function prependThreatToTable(threat) {
    const tbody = document.getElementById("threats-list");
    
    if (tbody.children.length === 1 && tbody.children[0].textContent.includes("No threat alerts")) {
        tbody.innerHTML = "";
    }

    const row = document.createElement("tr");
    const timeStr = new Date(threat.created_at).toLocaleTimeString();
    const actionCell = threat.is_resolved 
        ? '<span>Resolved</span>'
        : `<button data-id="${threat.id}">Resolve</button>`;

    row.innerHTML = `
        <td>${timeStr}</td>
        <td>${threat.source_ip || "N/A"}</td>
        <td>${threat.threat_type}</td>
        <td><strong>${threat.threat_score}</strong></td>
        <td>${threat.severity}</td>
        <td>${actionCell}</td>
    `;

    tbody.insertBefore(row, tbody.firstChild);
}

function initChart() {
    const ctx = document.getElementById("timelineChart").getContext("2d");
    timelineChart = new Chart(ctx, {
        type: "line",
        data: {
            labels: [],
            datasets: [
                {
                    label: "Logs Ingested",
                    data: [],
                    borderColor: "#38bdf8",
                    backgroundColor: "rgba(56, 189, 248, 0.1)",
                    fill: true,
                    tension: 0.3
                },
                {
                    label: "Threat Alerts",
                    data: [],
                    borderColor: "#ef4444",
                    backgroundColor: "rgba(239, 68, 68, 0.1)",
                    fill: true,
                    tension: 0.3
                }
            ]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            scales: {
                x: { grid: { color: "#334155" }, ticks: { color: "#94a3b8" } },
                y: { grid: { color: "#334155" }, ticks: { color: "#94a3b8" } }
            },
            plugins: {
                legend: { labels: { color: "#f8fafc" } }
            }
        }
    });
}