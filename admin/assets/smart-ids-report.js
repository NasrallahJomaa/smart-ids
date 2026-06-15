/**
 * Smart-IDS PFE Defense Report — chart rendering + one-shot data load.
 * Reads window.SIDS_REPORT_REST, SIDS_REPORT_NONCE, SIDS_REPORT_DAYS.
 */
(function () {
    'use strict';

    var REST  = window.SIDS_REPORT_REST  || '';
    var NONCE = window.SIDS_REPORT_NONCE || '';
    var DAYS  = window.SIDS_REPORT_DAYS  || 30;
    if (!REST) { return; }

    function escapeHtml(s) {
        return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
            return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
        });
    }

    function fmtUptime(sec) {
        if (sec <= 0) { return '—'; }
        var d = Math.floor(sec / 86400);
        var h = Math.floor((sec % 86400) / 3600);
        var m = Math.floor((sec % 3600) / 60);
        var parts = [];
        if (d) { parts.push(d + 'd'); }
        if (h) { parts.push(h + 'h'); }
        if (m && !d) { parts.push(m + 'm'); }
        return parts.join(' ') || '<1m';
    }

    function setText(sel, value) {
        document.querySelectorAll(sel).forEach(function (el) { el.textContent = value; });
    }

    fetch(REST + '?days=' + DAYS, {
        credentials: 'same-origin',
        headers: { 'X-WP-Nonce': NONCE }
    })
    .then(function (r) {
        if (!r.ok) { throw new Error('HTTP ' + r.status); }
        return r.json();
    })
    .then(function (data) {
        renderCover(data);
        renderTotals(data.totals || {});
        renderTimeline(data.timeline || []);
        renderAttacksByType(data.attacks_by_type || []);
        renderDetectionBreakdown(data.detection_breakdown || {});
        renderLayer0Buckets(data.layer0_buckets || {});
        renderLlmVerdicts(data.llm_verdicts || {});
        renderTopIps(data.top_ips || []);
        renderModelMetrics(data.model_metrics || {});
        renderSystem(data.system || {});

        // After charts mount, auto-open the print dialog so the admin only needs to Save.
        setTimeout(function () {
            try { window.print(); } catch (e) {}
        }, 1200);
    })
    .catch(function (err) {
        var title = document.querySelector('[data-sids-report-title]');
        if (title) { title.textContent = 'Failed to load report: ' + err.message; }
    });

    function renderCover(d) {
        var site = (d.site && d.site.name) ? d.site.name : '—';
        var url  = (d.site && d.site.url)  ? d.site.url  : '';
        document.querySelector('[data-sids-report-title]').textContent = site + ' — Defense Report';
        document.querySelector('[data-sids-report-site]').textContent = site + (url ? ' (' + url + ')' : '');
        document.querySelector('[data-sids-report-window]').textContent = (d.window && d.window.days ? d.window.days : DAYS) + ' days';
        document.querySelector('[data-sids-report-generated]').textContent = d.generated_at || '—';
        var ver = d.site && d.site.plugin_version ? d.site.plugin_version : '—';
        document.querySelector('[data-sids-report-version]').textContent = 'v' + ver;
        document.querySelector('[data-sids-report-version-footer]').textContent = 'v' + ver;
    }

    function renderTotals(t) {
        Object.keys(t).forEach(function (k) {
            var el = document.querySelector('[data-totals="' + k + '"]');
            if (el) { el.textContent = (t[k] || 0).toLocaleString(); }
        });
    }

    var PRINT_COLORS = {
        cyan:   '#06b6d4',
        red:    '#ef4444',
        orange: '#f59e0b',
        green:  '#10b981',
        blue:   '#3b82f6',
        violet: '#8b5cf6',
        slate:  '#64748b'
    };

    function commonChartOpts(extra) {
        var base = {
            responsive: true,
            maintainAspectRatio: false,
            animation: { duration: 400 },
            plugins: {
                legend: { display: true, position: 'bottom', labels: { color: '#0f172a', font: { size: 11 } } }
            },
            scales: {
                x: { ticks: { color: '#475569' }, grid: { color: '#f1f5f9' } },
                y: { beginAtZero: true, ticks: { color: '#475569', precision: 0 }, grid: { color: '#f1f5f9' } }
            }
        };
        return Object.assign(base, extra || {});
    }

    function renderTimeline(rows) {
        var canvas = document.querySelector('[data-sids-report-chart="timeline"]');
        if (!canvas || typeof Chart === 'undefined') { return; }
        new Chart(canvas.getContext('2d'), {
            type: 'line',
            data: {
                labels: rows.map(function (r) { return r.date; }),
                datasets: [{
                    label: 'Attacks per day',
                    data: rows.map(function (r) { return r.count; }),
                    borderColor: PRINT_COLORS.cyan,
                    backgroundColor: 'rgba(6,182,212,0.15)',
                    tension: 0.25,
                    pointRadius: 2,
                    fill: true
                }]
            },
            options: commonChartOpts()
        });
    }

    function renderAttacksByType(rows) {
        var canvas = document.querySelector('[data-sids-report-chart="attacks-by-type"]');
        if (!canvas || typeof Chart === 'undefined') { return; }
        if (!rows.length) {
            canvas.parentNode.innerHTML = '<p style="color:#64748b;font-size:12px;text-align:center;padding:60px 0"><em>No attacks recorded in this window.</em></p>';
            return;
        }
        new Chart(canvas.getContext('2d'), {
            type: 'bar',
            data: {
                labels: rows.map(function (r) { return r.label; }),
                datasets: [{
                    label: 'Events',
                    data: rows.map(function (r) { return r.count; }),
                    backgroundColor: rows.map(function (r) {
                        if (r.label.indexOf('WAF') === 0)      { return PRINT_COLORS.red; }
                        if (r.label.indexOf('BRUTE') === 0)    { return PRINT_COLORS.orange; }
                        if (r.label.indexOf('HONEY') === 0)    { return PRINT_COLORS.violet; }
                        if (r.label.indexOf('LAYER0') === 0)   { return PRINT_COLORS.cyan; }
                        return PRINT_COLORS.slate;
                    })
                }]
            },
            options: commonChartOpts({
                indexAxis: 'y',
                plugins: { legend: { display: false } }
            })
        });
    }

    function renderDetectionBreakdown(d) {
        var canvas = document.querySelector('[data-sids-report-chart="detection-breakdown"]');
        if (!canvas || typeof Chart === 'undefined') { return; }
        var labels = ['Chain', 'Strong agree', 'Close confidence', 'Gray zone / LLM', 'FIM', 'Layer 0', 'Scheduled', 'Other'];
        var keys   = ['chain', 'strong', 'close', 'gray_llm', 'fim', 'layer0', 'scheduled', 'other'];
        var values = keys.map(function (k) { return d[k] || 0; });
        if (values.every(function (v) { return v === 0; })) {
            canvas.parentNode.innerHTML = '<p style="color:#64748b;font-size:12px;text-align:center;padding:60px 0"><em>No quarantine/block decisions in this window.</em></p>';
            return;
        }
        new Chart(canvas.getContext('2d'), {
            type: 'doughnut',
            data: {
                labels: labels,
                datasets: [{
                    data: values,
                    backgroundColor: [
                        PRINT_COLORS.red,
                        '#dc2626',
                        '#f97316',
                        PRINT_COLORS.violet,
                        PRINT_COLORS.cyan,
                        PRINT_COLORS.blue,
                        PRINT_COLORS.green,
                        PRINT_COLORS.slate
                    ]
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: { position: 'right', labels: { color: '#0f172a', font: { size: 11 } } }
                }
            }
        });
    }

    function renderLayer0Buckets(b) {
        var canvas = document.querySelector('[data-sids-report-chart="layer0-buckets"]');
        if (!canvas || typeof Chart === 'undefined') { return; }
        var data = [
            { label: 'Score 0 (silent)',         v: b.silent || 0, color: PRINT_COLORS.green },
            { label: 'Score 1–29 (log only)',    v: b.log    || 0, color: PRINT_COLORS.cyan },
            { label: 'Score 30–49 (async)',      v: b.async  || 0, color: PRINT_COLORS.orange },
            { label: 'Score ≥ 50 (HOLD)',        v: b.hold   || 0, color: PRINT_COLORS.red }
        ];
        new Chart(canvas.getContext('2d'), {
            type: 'bar',
            data: {
                labels: data.map(function (d) { return d.label; }),
                datasets: [{
                    label: 'Requests',
                    data: data.map(function (d) { return d.v; }),
                    backgroundColor: data.map(function (d) { return d.color; })
                }]
            },
            options: commonChartOpts({ plugins: { legend: { display: false } } })
        });
    }

    function renderLlmVerdicts(v) {
        var canvas = document.querySelector('[data-sids-report-chart="llm-verdicts"]');
        if (!canvas || typeof Chart === 'undefined') { return; }
        if ((v.benign || 0) + (v.malicious || 0) + (v.suspicious || 0) === 0) {
            canvas.parentNode.innerHTML = '<p style="color:#64748b;font-size:12px;text-align:center;padding:60px 0"><em>No LLM consultations in this window.</em></p>';
            return;
        }
        new Chart(canvas.getContext('2d'), {
            type: 'pie',
            data: {
                labels: ['Benign (released)', 'Malicious (blocked)', 'Suspicious (held)'],
                datasets: [{
                    data: [v.benign || 0, v.malicious || 0, v.suspicious || 0],
                    backgroundColor: [PRINT_COLORS.green, PRINT_COLORS.red, PRINT_COLORS.orange]
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { position: 'right', labels: { color: '#0f172a', font: { size: 11 } } } }
            }
        });
    }

    function renderTopIps(rows) {
        var tbody = document.querySelector('[data-sids-report-top-ips]');
        if (!tbody) { return; }
        if (!rows.length) {
            tbody.innerHTML = '<tr><td colspan="3"><em>None.</em></td></tr>';
            return;
        }
        tbody.innerHTML = rows.map(function (r, i) {
            return '<tr><td>#' + (i + 1) + '</td><td><code>' + escapeHtml(r.ip) + '</code></td><td>' + r.c + '</td></tr>';
        }).join('');
    }

    function renderModelMetrics(m) {
        var tbody = document.querySelector('[data-sids-report-model]');
        if (!tbody) { return; }
        var rows = [];
        if (m.random_forest) {
            rows.push({ model: 'Random Forest', metric: (m.random_forest.accuracy_training * 100).toFixed(2) + '% (training-set)', note: m.random_forest.note + ' ' + m.random_forest.features + ' features · ' + m.random_forest.estimators + ' estimators.' });
        }
        if (m.ngram) {
            rows.push({ model: 'N-gram', metric: (m.ngram.accuracy_training * 100).toFixed(2) + '% (training-set)', note: m.ngram.note + ' ' + m.ngram.algorithm + '.' });
        }
        if (m.ensemble) {
            rows.push({ model: 'Ensemble', metric: 'Weighted ' + m.ensemble.rf_weight + ' / ' + m.ensemble.ng_weight, note: m.ensemble.note });
        }
        tbody.innerHTML = rows.map(function (r) {
            return '<tr><td><strong>' + escapeHtml(r.model) + '</strong></td><td>' + escapeHtml(r.metric) + '</td><td>' + escapeHtml(r.note) + '</td></tr>';
        }).join('');
    }

    function renderSystem(s) {
        var tbody = document.querySelector('[data-sids-report-system]');
        if (!tbody) { return; }
        var rows = [
            { k: 'Activation time',  v: s.activation_time || '—' },
            { k: 'Uptime',            v: fmtUptime(s.uptime_seconds || 0) },
            { k: 'Files monitored (FIM baseline)', v: (s.fim_files || 0).toLocaleString() },
            { k: 'Last FIM scan',     v: s.last_fim_scan || '—' },
            { k: 'ML engine',          v: s.ml_health ? 'Reachable' : 'Unreachable' }
        ];
        tbody.innerHTML = rows.map(function (r) {
            return '<tr><th style="width:220px">' + escapeHtml(r.k) + '</th><td><code>' + escapeHtml(r.v) + '</code></td></tr>';
        }).join('');
    }
})();
