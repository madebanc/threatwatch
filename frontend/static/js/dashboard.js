// Initialize Socket.IO
const socket = io('http://localhost:5000');

// Global variables
let timelineChart, severityChart;
let isPaused = false;
let threatQueue = [];

// Initialize dashboard
document.addEventListener('DOMContentLoaded', function() {
    initializeCharts();
    loadDashboardData();
    setupWebSocket();
    setInterval(updateDashboard, 5000); // Update every 5 seconds
});

// Initialize Charts
function initializeCharts() {
    // Timeline Chart
    const timelineCtx = document.getElementById('timelineChart').getContext('2d');
    timelineChart = new Chart(timelineCtx, {
        type: 'line',
        data: {
            labels: [],
            datasets: [{
                label: 'Threats',
                data: [],
                borderColor: '#3498db',
                backgroundColor: 'rgba(52, 152, 219, 0.1)',
                tension: 0.4,
                fill: true
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    labels: { color: '#ecf0f1' }
                }
            },
            scales: {
                y: {
                    beginAtZero: true,
                    ticks: { color: '#95a5a6' },
                    grid: { color: '#404040' }
                },
                x: {
                    ticks: { color: '#95a5a6' },
                    grid: { color: '#404040' }
                }
            }
        }
    });

    // Severity Chart
    const severityCtx = document.getElementById('severityChart').getContext('2d');
    severityChart = new Chart(severityCtx, {
        type: 'doughnut',
        data: {
            labels: ['Critical', 'High', 'Medium', 'Low'],
            datasets: [{
                data: [0, 0, 0, 0],
                backgroundColor: ['#e74c3c', '#f39c12', '#3498db', '#27ae60']
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    position: 'bottom',
                    labels: { color: '#ecf0f1' }
                }
            }
        }
    });
}

// Load Dashboard Data
async function loadDashboardData() {
    try {
        // Load overview stats
        const overview = await fetch('http://localhost:5000/api/dashboard/overview').then(r => r.json());
        updateKPIs(overview);

        // Load severity distribution
        const severity = await fetch('http://localhost:5000/api/dashboard/severity-distribution').then(r => r.json());
        updateSeverityChart(severity.distribution);

        // Load timeline
        const timeline = await fetch('http://localhost:5000/api/dashboard/timeline').then(r => r.json());
        updateTimelineChart(timeline.timeline);

        // Load geo data
        const geo = await fetch('http://localhost:5000/api/dashboard/geo-map').then(r => r.json());
        updateGeoMap(geo.countries);

        // Load recent threats
        const recent = await fetch('http://localhost:5000/api/events/recent?limit=20').then(r => r.json());
        updateThreatFeed(recent.events);

    } catch (error) {
        console.error('Error loading dashboard data:', error);
    }
}

// Update KPIs
function updateKPIs(data) {
    document.getElementById('total-events').textContent = data.total_events || 0;
    document.getElementById('critical-threats').textContent = data.critical_threats || 0;
    document.getElementById('blocked-threats').textContent = data.blocked_threats || 0;
    document.getElementById('events-24h').textContent = data.events_last_24h || 0;
    document.getElementById('block-rate').textContent = `${data.block_rate || 0}% blocked`;
}

// Update Charts
function updateSeverityChart(distribution) {
    severityChart.data.datasets[0].data = [
        distribution.Critical || 0,
        distribution.High || 0,
        distribution.Medium || 0,
        distribution.Low || 0
    ];
    severityChart.update();
}

function updateTimelineChart(timeline) {
    const labels = Object.keys(timeline).slice(-12);
    const data = labels.map(label => timeline[label].count);
    
    timelineChart.data.labels = labels.map(l => l.split(' ')[1]);
    timelineChart.data.datasets[0].data = data;
    timelineChart.update();
}

// Update Geo Map
function updateGeoMap(countries) {
    const geoMap = document.getElementById('geoMap');
    geoMap.innerHTML = '';
    
    const sortedCountries = Object.entries(countries)
        .sort((a, b) => b[1] - a[1])
        .slice(0, 10);
    
    sortedCountries.forEach(([country, count]) => {
        const div = document.createElement('div');
        div.className = 'country-stat';
        div.innerHTML = `
            <span>🌍 ${country}</span>
            <span class="threat-count">${count} threats</span>
        `;
        geoMap.appendChild(div);
    });
}

// Update Threat Feed
function updateThreatFeed(threats) {
    const feed = document.getElementById('threatFeed');
    feed.innerHTML = '';
    
    threats.forEach(threat => {
        addThreatToFeed(threat);
    });
}

function addThreatToFeed(threat) {
    if (isPaused) return;
    
    const feed = document.getElementById('threatFeed');
    const item = document.createElement('div');
    item.className = `threat-item ${threat.severity.toLowerCase()}`;
    
    const time = new Date(threat.timestamp).toLocaleTimeString();
    
    item.innerHTML = `
        <div class="threat-header">
            <span class="threat-type">${threat.threat_type}</span>
            <span class="threat-severity ${threat.severity.toLowerCase()}">${threat.severity}</span>
        </div>
        <div class="threat-details">
            <p><strong>Source:</strong> ${threat.source_ip} → ${threat.destination_ip || 'N/A'}</p>
            <p><strong>Time:</strong> ${time}</p>
            <p>${threat.description || 'No description'}</p>
        </div>
    `;
    
    feed.insertBefore(item, feed.firstChild);
    
    // Keep only last 20 items
    while (feed.children.length > 20) {
        feed.removeChild(feed.lastChild);
    }
}

// WebSocket Setup
function setupWebSocket() {
    socket.on('connect', () => {
        console.log('Connected to WebSocket');
    });

    socket.on('new_threat', (threat) => {
        addThreatToFeed(threat);
        loadDashboardData(); // Refresh stats
    });

    socket.on('stats_update', (stats) => {
        updateKPIs(stats);
    });
}

// Control Functions
async function generateBatchData() {
    const count = prompt('How many threat events to generate?', '100');
    if (!count) return;
    
    try {
        const response = await fetch('http://localhost:5000/api/generate/batch', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ count: parseInt(count) })
        });
        
        const data = await response.json();
        alert(`Generated ${data.generated} threat events!`);
        loadDashboardData();
    } catch (error) {
        alert('Error generating data: ' + error.message);
    }
}

async function startContinuous() {
    const duration = prompt('Duration in seconds?', '60');
    if (!duration) return;
    
    try {
        const response = await fetch('http://localhost:5000/api/generate/continuous', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ 
                interval: 2,
                duration: parseInt(duration)
            })
        });
        
        const data = await response.json();
        alert(data.message);
    } catch (error) {
        alert('Error starting continuous generation: ' + error.message);
    }
}

async function trainMLModel() {
    if (!confirm('Train ML model on current threat data?')) return;
    
    try {
        const response = await fetch('http://localhost:5000/api/events/train-ml', {
            method: 'POST'
        });
        
        const data = await response.json();
        if (data.success) {
            alert(`Model trained successfully!\nAccuracy: ${(data.model_accuracy * 100).toFixed(2)}%\nSamples: ${data.training_samples}`);
        } else {
            alert(data.message);
        }
    } catch (error) {
        alert('Error training model: ' + error.message);
    }
}

function exportData() {
    window.location.href = 'http://localhost:5000/api/events/recent?limit=1000';
}

// Pause/Resume Feed
document.getElementById('pauseFeed')?.addEventListener('click', function() {
    isPaused = !isPaused;
    this.textContent = isPaused ? '▶️ Resume' : '⏸️ Pause';
});

// Auto-update dashboard
function updateDashboard() {
    if (!isPaused) {
        loadDashboardData();
    }
}
