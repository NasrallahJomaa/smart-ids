/**
 * Smart-IDS Admin Dashboard JS
 *
 * @package Smart_IDS
 * @since 1.0.0
 */
(function() {
    'use strict';

    /* ── Cyber-Ops color palette ── */
    var COLORS = {
        bg:     '#020617',
        cyan:   '#06b6d4',
        red:    '#ef4444',
        green:  '#10b981',
        orange: '#f59e0b',
        grid:   '#1e293b',
        text:   '#94a3b8'
    };

    /* ================================================================
       1. Confirmation Modals (Fail-Safe)
       ================================================================ */
    function initConfirmModals() {
        document.querySelectorAll('.sids-action-purge, .sids-action-disarm').forEach(function(btn) {
            btn.addEventListener('click', function(e) {
                e.preventDefault();
                e.stopImmediatePropagation();
                var answer = window.prompt('WARNING: This is a destructive action. Type CONFIRM to proceed.');
                if (answer !== 'CONFIRM') {
                    window.alert('Action aborted.');
                    return;
                }
                // If the button also has a data-id, hand off to AJAX handler
                if (btn.classList.contains('sids-action-purge') && btn.dataset.id) {
                    doAjaxPurge(btn);
                }
                // For disarm or purge without data-id, just acknowledge for now
                else {
                    window.alert('Action confirmed. (Backend hook not yet wired)');
                }
            });
        });
    }

    /* ================================================================
       2. Quarantine AJAX Actions (Release / Purge)
       ================================================================ */
    function initQuarantineActions() {
        // Release buttons
        document.querySelectorAll('.sids-action-release').forEach(function(btn) {
            btn.addEventListener('click', function(e) {
                e.preventDefault();
                var id = btn.dataset.id;
                if (!id) { return; }
                var url = '/wp-json/smart-ids/v1/quarantine/' + encodeURIComponent(id) + '/release';
                doAjaxAction(btn, url, 'Release');
            });
        });
    }

    function doAjaxPurge(btn) {
        var id = btn.dataset.id;
        if (!id) { return; }
        var url = '/wp-json/smart-ids/v1/quarantine/' + encodeURIComponent(id) + '/purge';
        doAjaxAction(btn, url, 'Purge');
    }

    function doAjaxAction(btn, url, label) {
        btn.disabled = true;
        btn.style.opacity = '0.6';
        var row = btn.closest('tr');

        fetch(url, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-WP-Nonce': (window.wpApiSettings && window.wpApiSettings.nonce) || ''
            },
            credentials: 'same-origin'
        })
        .then(function(r) { return r.json(); })
        .then(function(data) {
            if (data && data.status === 'ok') {
                window.alert('Action successful.');
                if (row) {
                    row.style.transition = 'all 0.5s ease';
                    row.style.opacity = '0';
                    row.style.transform = 'translateX(20px)';
                    setTimeout(function() { row.remove(); }, 500);
                }
            } else {
                window.alert(data.message || 'Error performing action.');
                btn.disabled = false;
                btn.style.opacity = '1';
            }
        })
        .catch(function(err) {
            window.alert('Network error: ' + err.message);
            btn.disabled = false;
            btn.style.opacity = '1';
        });
    }

    /* ================================================================
       3. Action Center — instrumented scan progress
       ================================================================ */
    var SCAN_CHILD_TYPES = ['fim_scan', 'active_defense', 'immutability'];
    var scanPollHandle = null;
    var scanPollEmptyCount = 0;

    function initActionCenter() {
        var center = document.querySelector('[data-sids-action-center]');
        if (!center) { return; }
        var runBtn = center.querySelector('#sids-run-scan');
        var select = center.querySelector('#sids-scan-type');
        if (!runBtn || !select) { return; }

        // Targeted-scan reveal panel: show the path input + file tree only
        // when the targeted_scan option is selected; hide for the others.
        var picker   = document.querySelector('[data-sids-targeted-picker]');
        var pathInp  = document.querySelector('[data-sids-targeted-path]');
        var treeEl   = document.querySelector('[data-sids-fs-tree]');
        function syncPicker() {
            if (!picker) { return; }
            var show = (select.value === 'targeted_scan');
            picker.hidden = !show;
            if (show && treeEl && !treeEl.dataset.sidsFsLoaded) {
                loadFsTree(treeEl.getAttribute('data-sids-fs-root'), treeEl);
                treeEl.dataset.sidsFsLoaded = '1';
            }
        }
        select.addEventListener('change', syncPicker);
        syncPicker();

        runBtn.addEventListener('click', function (e) {
            e.preventDefault();
            var scanType = select.value;
            var label = select.options[select.selectedIndex].text;
            if (scanType === 'targeted_scan') {
                var p = (pathInp && pathInp.value || '').trim();
                if (!p) {
                    window.alert('Pick a file: type a path or click one in the tree.');
                    return;
                }
                startScan(scanType, label, { file_path: p });
                return;
            }
            startScan(scanType, label);
        });

        // On page load, if a scan is already running, reattach UI.
        sidsFetch('scan-status').then(function (data) {
            var allRows = data.all || {};
            for (var t in allRows) {
                if (allRows[t] && allRows[t].state === 'running') {
                    showProgressPanel(t, t);
                    pollScanStatus(t);
                    return;
                }
            }
        }).catch(function () {});
    }

    /* ── Filesystem tree browser (for targeted-scan picker) ── */
    function loadFsTree(path, container) {
        container.innerHTML = '<div class="sids-fs-loading"><em>Loading…</em></div>';
        sidsFetch('fs-tree?path=' + encodeURIComponent(path)).then(function (data) {
            if (data.status !== 'ok') {
                container.innerHTML = '<div class="sids-review-error">' + escapeHtml(data.message || 'Cannot list directory') + '</div>';
                return;
            }
            renderFsTreeLevel(data, container);
        }).catch(function (err) {
            container.innerHTML = '<div class="sids-review-error">' + escapeHtml(err.message) + '</div>';
        });
    }

    function renderFsTreeLevel(data, container) {
        var html = '<div class="sids-fs-path"><code class="sids-code">' + escapeHtml(data.path) + '</code></div>';
        html += '<ul class="sids-fs-list">';
        if (data.parent) {
            html += '<li class="sids-fs-row sids-fs-up" data-sids-fs-dir="' + escapeHtml(data.parent) + '">📁 ..</li>';
        }
        if (data.entries.length === 0) {
            html += '<li class="sids-fs-empty"><em>Empty</em></li>';
        }
        data.entries.forEach(function (e) {
            if (e.type === 'dir') {
                html += '<li class="sids-fs-row sids-fs-dir" data-sids-fs-dir="' + escapeHtml(e.path) + '">📁 ' + escapeHtml(e.name) + '</li>';
            } else {
                html += '<li class="sids-fs-row sids-fs-file" data-sids-fs-file="' + escapeHtml(e.path) + '">📄 ' + escapeHtml(e.name) + ' <span class="sids-fs-size">' + fmtBytes(e.size) + '</span></li>';
            }
        });
        html += '</ul>';
        container.innerHTML = html;
    }

    function fmtBytes(n) {
        if (!n) { return ''; }
        if (n < 1024) { return n + 'B'; }
        if (n < 1024 * 1024) { return Math.round(n / 102.4) / 10 + 'KB'; }
        return Math.round(n / 104857.6) / 10 + 'MB';
    }

    // Event delegation for the tree — clicks bubble up.
    document.addEventListener('click', function (e) {
        var dir = e.target.closest('[data-sids-fs-dir]');
        if (dir) {
            var tree = dir.closest('[data-sids-fs-tree]');
            if (tree) {
                loadFsTree(dir.getAttribute('data-sids-fs-dir'), tree);
            }
            return;
        }
        var file = e.target.closest('[data-sids-fs-file]');
        if (file) {
            var pathInp = document.querySelector('[data-sids-targeted-path]');
            if (pathInp) {
                pathInp.value = file.getAttribute('data-sids-fs-file');
                pathInp.focus();
                // Visual feedback — briefly highlight the row
                file.classList.add('selected');
                setTimeout(function () { file.classList.remove('selected'); }, 600);
            }
        }
    });

    function startScan(scanType, label, extraBody) {
        showProgressPanel(scanType, label);
        var btn = document.getElementById('sids-run-scan');
        if (btn) { btn.disabled = true; }

        var body = Object.assign({ scan_type: scanType }, extraBody || {});
        fetch(REST_BASE + 'scan/trigger', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'X-WP-Nonce': REST_NONCE },
            credentials: 'same-origin',
            body: JSON.stringify(body)
        }).then(function (r) {
            return r.json().then(function (j) { return { code: r.status, body: j }; });
        }).then(function (res) {
            if (res.code === 409) {
                appendConsole('[busy] Scan already running, reattaching to current progress.');
            } else if (res.code !== 202 && res.code !== 200) {
                appendConsole('[error] Failed to start: ' + (res.body && res.body.message || res.code));
                stopPolling();
                if (btn) { btn.disabled = false; }
                return;
            } else {
                appendConsole('[queued] ' + (res.body && res.body.scan_type || scanType));
            }
            pollScanStatus(scanType);
        }).catch(function (err) {
            appendConsole('[error] ' + err.message);
            stopPolling();
            if (btn) { btn.disabled = false; }
        });
    }

    function showProgressPanel(scanType, label) {
        var panel = document.querySelector('[data-sids-scan-progress]');
        if (!panel) { return; }
        panel.hidden = false;
        setText('[data-sids-scan-state]',   'running');
        setText('[data-sids-scan-step]',    'Starting ' + (label || scanType));
        setText('[data-sids-scan-percent]', '0%');
        var bar = panel.querySelector('[data-sids-scan-bar]');
        if (bar) { bar.style.width = '0%'; bar.className = ''; }
        setText('[data-sids-scan-current]', '—');
        var cons = panel.querySelector('[data-sids-scan-console]');
        if (cons) { cons.textContent = ''; }
        var summary = panel.querySelector('[data-sids-scan-summary]');
        if (summary) { summary.hidden = true; summary.innerHTML = ''; }
    }

    function setText(sel, value) {
        var el = document.querySelector(sel);
        if (el) { el.textContent = value; }
    }
    function appendConsole(line) {
        var cons = document.querySelector('[data-sids-scan-console]');
        if (!cons) { return; }
        cons.textContent += (cons.textContent ? '\n' : '') + line;
        cons.scrollTop = cons.scrollHeight;
    }

    function pollScanStatus(scanType) {
        stopPolling();
        scanPollEmptyCount = 0;
        scanPollHandle = setInterval(function () { fetchScanStatus(scanType); }, 1000);
        fetchScanStatus(scanType);
    }

    function stopPolling() {
        if (scanPollHandle) {
            clearInterval(scanPollHandle);
            scanPollHandle = null;
        }
    }

    function fetchScanStatus(scanType) {
        // For full_sweep we synthesize progress from the three child scans.
        if (scanType === 'full_sweep') {
            return sidsFetch('scan-status').then(function (data) {
                renderFullSweep(data.all || {});
            });
        }
        return sidsFetch('scan-status?type=' + encodeURIComponent(scanType)).then(function (row) {
            renderSingleScan(scanType, row);
        });
    }

    var lastLogCount = 0;
    function renderSingleScan(scanType, row) {
        if (!row || row.state === 'idle') {
            scanPollEmptyCount++;
            if (scanPollEmptyCount > 3) {
                // No transient yet — backend may still be queuing. Keep polling silently.
                return;
            }
            return;
        }
        setText('[data-sids-scan-state]', row.state);
        setText('[data-sids-scan-step]',  row.step || '');
        var pct = row.percent || 0;
        setText('[data-sids-scan-percent]', pct + '%');
        var bar = document.querySelector('[data-sids-scan-bar]');
        if (bar) {
            bar.style.width = pct + '%';
            bar.className = row.state === 'failed' ? 'sids-bar-fail'
                          : row.state === 'complete' ? 'sids-bar-done'
                          : '';
        }
        setText('[data-sids-scan-current]', row.current || '—');
        // Stream new log lines into console.
        var lines = row.log || [];
        if (lines.length > lastLogCount) {
            for (var i = lastLogCount; i < lines.length; i++) {
                appendConsole(lines[i]);
            }
            lastLogCount = lines.length;
        }
        if (row.state === 'complete') {
            renderSummary(row);
            stopPolling();
            var btn = document.getElementById('sids-run-scan');
            if (btn) { btn.disabled = false; }
            lastLogCount = 0;
        } else if (row.state === 'failed') {
            stopPolling();
            var btn2 = document.getElementById('sids-run-scan');
            if (btn2) { btn2.disabled = false; }
            lastLogCount = 0;
        }
    }

    function renderFullSweep(all) {
        // Sum percents weighted equally across the 3 child scans.
        var children = SCAN_CHILD_TYPES.map(function (t) { return all[t] || null; });
        var doneCount = children.filter(function (c) { return c && c.state === 'complete'; }).length;
        var running   = children.find(function (c) { return c && c.state === 'running'; });
        var pct = Math.round((doneCount * 100 + (running ? (running.percent || 0) : 0)) / SCAN_CHILD_TYPES.length);
        setText('[data-sids-scan-state]',   running ? 'running' : (doneCount === SCAN_CHILD_TYPES.length ? 'complete' : 'queued'));
        setText('[data-sids-scan-step]',    running ? running.step : ('Full sweep: ' + doneCount + '/' + SCAN_CHILD_TYPES.length + ' scans complete'));
        setText('[data-sids-scan-percent]', pct + '%');
        var bar = document.querySelector('[data-sids-scan-bar]');
        if (bar) {
            bar.style.width = pct + '%';
            bar.className = (doneCount === SCAN_CHILD_TYPES.length) ? 'sids-bar-done' : '';
        }
        setText('[data-sids-scan-current]', running ? (running.current || '—') : '—');
        if (running && running.log) {
            // Stream child's log.
            if (running.log.length > lastLogCount) {
                for (var i = lastLogCount; i < running.log.length; i++) {
                    appendConsole('[' + running.type + '] ' + running.log[i]);
                }
                lastLogCount = running.log.length;
            }
        }
        if (doneCount === SCAN_CHILD_TYPES.length) {
            var combined = {
                state:   'complete',
                summary: {
                    fim:             children[0] ? children[0].summary : null,
                    active_defense:  children[1] ? children[1].summary : null,
                    immutability:    children[2] ? children[2].summary : null
                },
                duration: children.reduce(function (a, c) { return a + ((c && c.duration) || 0); }, 0).toFixed(2)
            };
            renderSummary(combined);
            stopPolling();
            var btn = document.getElementById('sids-run-scan');
            if (btn) { btn.disabled = false; }
            lastLogCount = 0;
        }
    }

    function renderSummary(row) {
        var s = document.querySelector('[data-sids-scan-summary]');
        if (!s) { return; }
        var sum = row.summary || {};

        // Targeted-scan: rich 3-card layout with FIM/ML/LLM/Final + Forensics CTA.
        if (sum && (sum.fim || sum.ml || sum.llm || sum.final)) {
            s.innerHTML = renderTargetedSummary(row, sum);
            s.hidden = false;
            return;
        }

        // Full sweep: render each child scan's summary, then a roll-up.
        if (sum && sum.fim !== undefined && sum.active_defense !== undefined && sum.immutability !== undefined) {
            s.innerHTML = renderFullSweepSummary(row, sum);
            s.hidden = false;
            return;
        }

        // Otherwise — generic stat-tile grid for FIM, Active Defense, etc.
        s.innerHTML = renderGenericSummary(row, sum);
        s.hidden = false;
    }

    /* Map scan type → label + accent for the summary header. */
    var SCAN_LABELS = {
        'fim_scan':       { icon: '🔐', title: 'FIM Deep Scan',        accent: 'cyan'   },
        'active_defense': { icon: '🛡️',  title: 'Active Defense Sweep', accent: 'yellow' },
        'immutability':   { icon: '🔒', title: 'Immutability Check',   accent: 'cyan'   },
        'full_sweep':     { icon: '⚡', title: 'Full System Sweep',    accent: 'cyan'   },
        'targeted_scan':  { icon: '🎯', title: 'Targeted File Scan',   accent: 'cyan'   }
    };

    /* Severity heuristic for FIM-style numeric counters. */
    function statSeverity(key, value) {
        var v = Number(value);
        if (!isFinite(v) || v === 0) { return 'good'; }
        // These keys are "bad if non-zero" — drift/mismatches/new untracked.
        if (/(_mismatches?|_drift|_new|_quarantined|_blocked|_failed|_errors?)$/i.test(key)) {
            return v > 5 ? 'severe' : 'warn';
        }
        // These keys are neutral counters — files scanned, files processed, etc.
        return 'neutral';
    }

    function statLabel(key) {
        // Friendly labels.
        var dict = {
            check_a_mismatches: 'WP core checksum mismatches',
            check_b_new:        'New files baselined',
            check_b_drift:      'Modified files (drift)',
            noncode_drift:      'Non-PHP drift',
            files_scanned:      'Files scanned',
            files_quarantined:  'Files quarantined',
            files_analyzed:     'Files analyzed',
            files_blocked:      'Files blocked',
            locks_detected:     'Locks detected',
            locks_remediated:   'Locks remediated',
            errors:             'Errors'
        };
        if (dict[key]) { return dict[key]; }
        // Fallback: humanize snake_case
        return key.replace(/_/g, ' ').replace(/\b\w/g, function (c) { return c.toUpperCase(); });
    }

    function renderStatTiles(sum) {
        var keys = Object.keys(sum).filter(function (k) {
            var v = sum[k];
            return v !== null && v !== undefined && typeof v !== 'object';
        });
        if (!keys.length) {
            return '<div class="sids-targeted-card-body"><em>No statistics returned.</em></div>';
        }
        var html = '<div class="sids-stat-grid">';
        keys.forEach(function (k) {
            var sev = statSeverity(k, sum[k]);
            html += '<div class="sids-stat-tile sids-stat-' + sev + '">';
            html += '<div class="sids-stat-value">' + escapeHtml(String(sum[k])) + '</div>';
            html += '<div class="sids-stat-label">' + escapeHtml(statLabel(k)) + '</div>';
            html += '</div>';
        });
        html += '</div>';
        return html;
    }

    function renderGenericSummary(row, sum) {
        var meta = SCAN_LABELS[row.type] || { icon: '📊', title: row.type || 'Scan', accent: 'cyan' };
        var html = '<div class="sids-targeted-result">';
        html += '<div class="sids-targeted-result-header">';
        html += '<div><div class="sids-targeted-result-filename">' + escapeHtml(meta.icon + ' ' + meta.title) + '</div>';
        html += '<div class="sids-targeted-result-verdict"><span class="sids-pill sids-pill-' + meta.accent + '">COMPLETE</span></div>';
        html += '</div>';
        html += '<div class="sids-targeted-result-duration">' + (row.duration || '?') + 's</div>';
        html += '</div>';
        html += renderStatTiles(sum);
        html += '<div class="sids-targeted-result-actions">';
        html += '<button class="button" type="button" onclick="document.querySelector(\'[data-sids-scan-summary]\').hidden=true">Dismiss</button>';
        html += '</div>';
        html += '</div>';
        return html;
    }

    function renderFullSweepSummary(row, sum) {
        var html = '<div class="sids-targeted-result">';
        html += '<div class="sids-targeted-result-header">';
        html += '<div><div class="sids-targeted-result-filename">⚡ Full System Sweep</div>';
        html += '<div class="sids-targeted-result-verdict"><span class="sids-pill sids-pill-cyan">3 SCANS COMPLETE</span></div>';
        html += '</div>';
        html += '<div class="sids-targeted-result-duration">' + (row.duration || '?') + 's</div>';
        html += '</div>';

        html += '<div class="sids-targeted-result-cards">';
        var children = [
            { key: 'fim',            label: '🔐 FIM Deep Scan' },
            { key: 'active_defense', label: '🛡️ Active Defense' },
            { key: 'immutability',   label: '🔒 Immutability' }
        ];
        children.forEach(function (c) {
            html += '<div class="sids-targeted-card">';
            html += '<div class="sids-targeted-card-head">' + escapeHtml(c.label) + '</div>';
            html += '<div class="sids-targeted-card-body">';
            if (!sum[c.key]) {
                html += '<em>No data</em>';
            } else {
                html += renderStatTiles(sum[c.key]);
            }
            html += '</div></div>';
        });
        html += '</div>';

        html += '<div class="sids-targeted-result-actions">';
        html += '<button class="button" type="button" onclick="document.querySelector(\'[data-sids-scan-summary]\').hidden=true">Dismiss</button>';
        html += '</div>';
        html += '</div>';
        return html;
    }

    /* Rich card layout for targeted scan results.
       Sections: header (filename + final verdict pill), then 3 step cards
       (FIM / ML / LLM), then a Forensics CTA. */
    function renderTargetedSummary(row, sum) {
        var actionPill = '';
        var actionLabel = '';
        var finalRoute = '';
        if (sum.final) {
            var a = sum.final.action;
            if (a === 'pass') {
                actionPill = '<span class="sids-pill sids-pill-green">CLEAN</span>';
                actionLabel = 'No threat detected';
            } else if (a === 'quarantine') {
                actionPill = '<span class="sids-pill sids-pill-yellow">SUSPECT</span>';
                actionLabel = 'Would be quarantined';
            } else if (a === 'block') {
                actionPill = '<span class="sids-pill sids-pill-red">MALICIOUS</span>';
                actionLabel = 'Would be blocked';
            } else {
                actionPill = '<span class="sids-pill sids-pill-gray">' + escapeHtml(a) + '</span>';
            }
            finalRoute = sum.final.route || '';
        }

        var html = '';
        html += '<div class="sids-targeted-result">';

        // Header
        html += '<div class="sids-targeted-result-header">';
        html += '<div>';
        html += '<div class="sids-targeted-result-filename"><code class="sids-code">' + escapeHtml(sum.file || '') + '</code></div>';
        html += '<div class="sids-targeted-result-verdict">' + actionPill + ' <span class="sids-targeted-result-label">' + escapeHtml(actionLabel) + '</span>';
        if (finalRoute) { html += ' <span class="sids-targeted-result-route">via <code>' + escapeHtml(finalRoute) + '</code></span>'; }
        if (sum.final && sum.final.protected) {
            html += ' <span class="sids-pill sids-pill-cyan">PROTECTED PATH</span>';
        }
        html += '</div></div>';
        html += '<div class="sids-targeted-result-duration">' + (row.duration || '?') + 's</div>';
        html += '</div>';

        // Step cards
        html += '<div class="sids-targeted-result-cards">';

        // FIM card
        if (sum.fim) {
            var fimColor = sum.fim.state === 'match'   ? 'green'
                         : sum.fim.state === 'drift'   ? 'red'
                         : sum.fim.state === 'unknown' ? 'yellow' : 'gray';
            var fimText  = sum.fim.state === 'match'   ? 'Hash matches baseline'
                         : sum.fim.state === 'drift'   ? 'Hash differs from baseline'
                         : sum.fim.state === 'unknown' ? 'Not in baseline (new file)' : '—';
            html += '<div class="sids-targeted-card">';
            html += '<div class="sids-targeted-card-head"><span class="sids-targeted-card-icon">🔐</span> FIM <span class="sids-pill sids-pill-' + fimColor + '">' + sum.fim.state.toUpperCase() + '</span></div>';
            html += '<div class="sids-targeted-card-body">' + escapeHtml(fimText);
            if (sum.fim.last_checked) {
                html += '<div class="sids-targeted-card-meta">Last checked: ' + escapeHtml(sum.fim.last_checked) + '</div>';
            }
            html += '</div></div>';
        }

        // ML card
        if (sum.ml) {
            html += '<div class="sids-targeted-card">';
            html += '<div class="sids-targeted-card-head"><span class="sids-targeted-card-icon">🧠</span> ML Engine';
            if (sum.ml.state === 'ok') {
                var mlColor = sum.ml.mean >= 0.85 ? 'red' : sum.ml.mean >= 0.60 ? 'yellow' : 'green';
                html += ' <span class="sids-pill sids-pill-' + mlColor + '">' + sum.ml.mean.toFixed(3) + '</span>';
            } else {
                html += ' <span class="sids-pill sids-pill-gray">' + escapeHtml(sum.ml.state.toUpperCase()) + '</span>';
            }
            html += '</div>';
            html += '<div class="sids-targeted-card-body">';
            if (sum.ml.state === 'ok') {
                html += '<div class="sids-targeted-scores">';
                html += '<div><span>RF</span><strong>' + sum.ml.rf.toFixed(4) + '</strong></div>';
                html += '<div><span>NG</span><strong>' + sum.ml.ng.toFixed(4) + '</strong></div>';
                html += '<div><span>mean</span><strong>' + sum.ml.mean.toFixed(4) + '</strong></div>';
                html += '</div>';
                html += '<div class="sids-targeted-card-meta">Latency ' + sum.ml.latency_ms + 'ms';
                if (sum.ml.features) {
                    html += ' · ' + Object.keys(sum.ml.features).length + ' features';
                }
                html += '</div>';
            } else if (sum.ml.error) {
                html += '<span class="sids-llm-fail">' + escapeHtml(sum.ml.error) + '</span>';
            } else {
                html += escapeHtml(sum.ml.state);
            }
            html += '</div></div>';
        }

        // LLM card
        if (sum.llm) {
            var llmColor = sum.llm.verdict === 'benign' ? 'green'
                         : sum.llm.verdict === 'malicious' ? 'red'
                         : sum.llm.verdict === 'suspicious' ? 'yellow'
                         : 'gray';
            html += '<div class="sids-targeted-card">';
            html += '<div class="sids-targeted-card-head"><span class="sids-targeted-card-icon">🤖</span> LLM';
            if (sum.llm.state === 'ok') {
                html += ' <span class="sids-pill sids-pill-' + llmColor + '">' + escapeHtml(sum.llm.verdict.toUpperCase()) + '</span>';
            } else {
                html += ' <span class="sids-pill sids-pill-gray">' + escapeHtml((sum.llm.state || '?').toUpperCase()) + '</span>';
            }
            html += '</div>';
            html += '<div class="sids-targeted-card-body">';
            if (sum.llm.state === 'ok') {
                if (sum.llm.reason) {
                    html += '<div class="sids-targeted-llm-reason">' + escapeHtml(sum.llm.reason) + '</div>';
                }
                html += '<div class="sids-targeted-card-meta">';
                html += escapeHtml(sum.llm.provider || '');
                if (sum.llm.model) { html += ' · ' + escapeHtml(sum.llm.model); }
                html += ' · ' + sum.llm.latency_ms + 'ms';
                html += '</div>';
            } else if (sum.llm.note) {
                html += '<em>' + escapeHtml(sum.llm.note) + '</em>';
            } else {
                html += escapeHtml(sum.llm.state || '');
            }
            html += '</div></div>';
        }

        html += '</div>'; // cards

        // Footer — forensics deep-link + run-again
        html += '<div class="sids-targeted-result-actions">';
        if (sum.forensics_url) {
            html += '<a href="' + escapeHtml(sum.forensics_url) + '" class="button sids-btn-primary">🔬 Open in XAI Forensics Lab</a> ';
        }
        html += '<button class="button" type="button" onclick="document.querySelector(\'[data-sids-scan-summary]\').hidden=true">Dismiss</button>';
        html += '</div>';

        html += '</div>';
        return html;
    }

    /* ================================================================
       4. Threat Map (Chart.js)
       ================================================================ */
    function initThreatMap() {
        var canvas = document.getElementById('sids-threat-map');
        if (!canvas || typeof Chart === 'undefined') { return; }

        // If timeline chart data also exists, init the main timeline chart
        if (window.sidsChartData) {
            initMainChart();
        }

        // Threat map placeholder — line chart of recent threat severity
        var ctx = canvas.getContext('2d');
        var gradient = ctx.createLinearGradient(0, 0, 0, 300);
        gradient.addColorStop(0, 'rgba(6,182,212,0.25)');
        gradient.addColorStop(1, 'rgba(6,182,212,0.02)');

        var data = window.sidsChartData || { labels: [], severe: [] };
        var labels = data.labels.slice(-14) || [];
        var values = data.severe.slice(-14) || [];

        new Chart(ctx, {
            type: 'line',
            data: {
                labels: labels,
                datasets: [{
                    label: 'Critical Events',
                    data: values,
                    borderColor: COLORS.cyan,
                    backgroundColor: gradient,
                    fill: true,
                    tension: 0.4,
                    borderWidth: 2,
                    pointRadius: 3,
                    pointBackgroundColor: COLORS.cyan,
                    pointBorderColor: '#fff',
                    pointHoverRadius: 6
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: { display: false }
                },
                scales: {
                    y: {
                        beginAtZero: true,
                        grid: { color: 'rgba(30,41,59,0.6)' },
                        ticks: { color: COLORS.text, font: { family: "'JetBrains Mono', monospace", size: 10 } }
                    },
                    x: {
                        grid: { display: false },
                        ticks: { color: COLORS.text, font: { size: 10 } }
                    }
                }
            }
        });
    }

    function initMainChart() {
        var ctx = document.getElementById('sids-main-chart');
        if (!ctx || typeof Chart === 'undefined') { return; }
        var data = window.sidsChartData;

        var gradSevere = ctx.getContext('2d').createLinearGradient(0, 0, 0, 300);
        gradSevere.addColorStop(0, 'rgba(239,68,68,0.2)');
        gradSevere.addColorStop(1, 'rgba(239,68,68,0.02)');

        var gradMedium = ctx.getContext('2d').createLinearGradient(0, 0, 0, 300);
        gradMedium.addColorStop(0, 'rgba(245,158,11,0.15)');
        gradMedium.addColorStop(1, 'rgba(245,158,11,0.02)');

        new Chart(ctx, {
            type: 'line',
            data: {
                labels: data.labels,
                datasets: [
                    {
                        label: 'Critical',
                        data: data.severe,
                        borderColor: COLORS.red,
                        backgroundColor: gradSevere,
                        fill: true,
                        tension: 0.4,
                        borderWidth: 2,
                        pointRadius: 0,
                        pointHoverRadius: 5
                    },
                    {
                        label: 'Warning',
                        data: data.medium,
                        borderColor: COLORS.orange,
                        backgroundColor: 'transparent',
                        fill: false,
                        tension: 0.4,
                        borderWidth: 1.5,
                        borderDash: [4, 4],
                        pointRadius: 0,
                        pointHoverRadius: 4
                    },
                    {
                        label: 'Info',
                        data: data.low,
                        borderColor: COLORS.cyan,
                        backgroundColor: 'transparent',
                        fill: false,
                        tension: 0.4,
                        borderWidth: 1,
                        pointRadius: 0,
                        pointHoverRadius: 3
                    }
                ]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                interaction: { mode: 'index', intersect: false },
                scales: {
                    y: {
                        beginAtZero: true,
                        grid: { color: 'rgba(30,41,59,0.5)' },
                        ticks: { stepSize: 1, color: COLORS.text, font: { family: "'JetBrains Mono', monospace", size: 10 } }
                    },
                    x: {
                        grid: { display: false },
                        ticks: { color: COLORS.text, font: { size: 10 } }
                    }
                },
                plugins: {
                    legend: {
                        display: true,
                        position: 'top',
                        align: 'end',
                        labels: { color: COLORS.text, usePointStyle: true, font: { size: 11, weight: '600' } }
                    },
                    tooltip: {
                        backgroundColor: '#0f172a',
                        titleColor: '#f1f5f9',
                        bodyColor: '#94a3b8',
                        borderColor: '#334155',
                        borderWidth: 1,
                        padding: 12,
                        cornerRadius: 8
                    }
                }
            }
        });
    }

    /* ================================================================
       5. DataTables Init
       ================================================================ */
    function initTables() {
        if (typeof jQuery === 'undefined' || ! jQuery.fn.DataTable) { return; }
        // Send DataTables errors to the console — never the modal alert.
        jQuery.fn.dataTable.ext.errMode = 'console';
        // Opt-in only: tables tagged with .sids-table-datatable. JS-populated tables
        // (Dashboard Action Required, Threats, WAF log, etc.) use their own UI and
        // would only trip "Incorrect column count" against placeholder rows.
        jQuery('.sids-table-datatable').each(function() {
            var $t = jQuery(this);
            if ($t.hasClass('dataTable')) { return; }
            // Bail if the tbody is empty or only has a colspan placeholder row.
            var firstRow = $t.find('tbody tr').first();
            if (firstRow.length === 0 || firstRow.find('td[colspan]').length > 0) { return; }
            $t.DataTable({
                pageLength: 10,
                order: [[0, 'desc']],
                autoWidth: false,
                scrollX: true,
                scrollY: '400px',
                scrollCollapse: true,
                dom: '<"sids-table-controls"fl>rt<"sids-table-pagination"ip>',
                language: {
                    search: '',
                    searchPlaceholder: 'Filter results...',
                    lengthMenu: '_MENU_ per page',
                    info: 'Showing _START_ to _END_ of _TOTAL_ entries',
                    infoEmpty: 'No entries',
                    paginate: { previous: '‹ Prev', next: 'Next ›' }
                }
            });
        });
    }

    /* ================================================================
       5b. Lightweight Table Sort
       Adds click-to-sort to EVERY .sids-table without DataTables. Auto-detects
       column type (number, date, string), toggles asc/desc, works against
       dynamically-populated rows (reads current tbody at click time, so JS
       refresh cycles don't disturb the sorter).
       ================================================================ */
    function initTableSort() {
        // Event-delegated click handler — bound once, covers all current and
        // future .sids-table elements (including ones added via innerHTML).
        document.addEventListener('click', function (e) {
            var th = e.target.closest('.sids-table thead th');
            if (!th) { return; }
            var table = th.closest('.sids-table');
            if (!table) { return; }

            // Skip if this th opted out (data-sids-no-sort).
            if (th.hasAttribute('data-sids-no-sort')) { return; }
            // Skip placeholder rows (don't try to sort a "Loading…" tbody).
            var tbody = table.querySelector('tbody');
            if (!tbody) { return; }
            var rows = Array.prototype.slice.call(tbody.children).filter(function (r) {
                return r.nodeName === 'TR' && !r.querySelector('td[colspan]');
            });
            if (rows.length < 2) { return; }

            var idx = Array.prototype.indexOf.call(th.parentNode.children, th);

            // Determine direction. asc if not previously sorted by this column,
            // otherwise toggle.
            var dir = th.getAttribute('data-sort-dir');
            dir = (dir === 'asc') ? 'desc' : 'asc';

            // Clear previous header indicators in this table's thead.
            table.querySelectorAll('thead th').forEach(function (h) {
                h.removeAttribute('data-sort-dir');
                h.classList.remove('sids-sort-asc', 'sids-sort-desc');
            });
            th.setAttribute('data-sort-dir', dir);
            th.classList.add('sids-sort-' + dir);

            // Cell extractor — prefer data-sort attribute, else text content.
            function cellValue(row) {
                var cell = row.children[idx];
                if (!cell) { return ''; }
                if (cell.hasAttribute('data-sort')) { return cell.getAttribute('data-sort'); }
                return (cell.textContent || '').trim();
            }

            // Type detection from the first non-empty value.
            var sample = '';
            for (var i = 0; i < rows.length && !sample; i++) {
                sample = cellValue(rows[i]);
            }
            var kind = detectSortType(sample);

            var compare;
            if (kind === 'number') {
                compare = function (a, b) {
                    var av = parseFloat(cellValue(a).replace(/[^\d.-]/g, '')) || 0;
                    var bv = parseFloat(cellValue(b).replace(/[^\d.-]/g, '')) || 0;
                    return av - bv;
                };
            } else if (kind === 'date') {
                compare = function (a, b) {
                    var av = Date.parse(cellValue(a)) || 0;
                    var bv = Date.parse(cellValue(b)) || 0;
                    return av - bv;
                };
            } else {
                compare = function (a, b) {
                    return cellValue(a).localeCompare(cellValue(b), undefined, { numeric: true, sensitivity: 'base' });
                };
            }

            rows.sort(compare);
            if (dir === 'desc') { rows.reverse(); }

            // Reattach in new order. Detach first to avoid layout thrash.
            var frag = document.createDocumentFragment();
            rows.forEach(function (r) { frag.appendChild(r); });
            tbody.appendChild(frag);
        });

        // Mark every .sids-table thead th as sortable (visual cue) once on init.
        // (Headers added later — e.g., via JS innerHTML — get the visual cue
        //  applied via CSS targeting .sids-table thead th globally.)
        markSortableHeaders();
        // Re-mark periodically for tables that arrive after first paint.
        // Cheap: just sets class names, no DOM work if already marked.
        setInterval(markSortableHeaders, 4000);
    }

    function markSortableHeaders() {
        document.querySelectorAll('.sids-table thead th').forEach(function (th) {
            if (th.hasAttribute('data-sids-no-sort')) { return; }
            if (!th.classList.contains('sids-sortable')) {
                th.classList.add('sids-sortable');
            }
        });
    }

    function detectSortType(s) {
        if (!s) { return 'string'; }
        // ISO date / SQL datetime
        if (/^\d{4}-\d{2}-\d{2}([\sT]\d{2}:\d{2}(:\d{2})?)?/.test(s)) { return 'date'; }
        // Pure number, optionally with %, ms, KB suffixes
        if (/^-?\d+(\.\d+)?(\s*(%|ms|s|KB|MB|B))?$/i.test(s.trim())) { return 'number'; }
        return 'string';
    }

    /* ================================================================
       6. Live UTC Clock
       ================================================================ */
    function initLiveClock() {
        var el = document.getElementById('sids-live-clock');
        if (!el) { return; }
        function tick() {
            // Honor the admin's display timezone (Settings → Display). SIDS_TZ
            // carries the zone's UTC offset in seconds + a label; shifting the
            // epoch by the offset and reading its UTC parts yields that zone's
            // wall-clock without needing Intl.
            var cfg = window.SIDS_TZ || { offset: 0, label: 'UTC' };
            var shifted = new Date(Date.now() + cfg.offset * 1000);
            el.textContent = shifted.toISOString().replace('T', ' ').split('.')[0] + ' ' + cfg.label;
        }
        tick();
        setInterval(tick, 1000);
    }

    /* ================================================================
       7. Health Strip + Notifications Bell + Live Dashboard data
       ================================================================ */
    var REST_BASE = (window.wpApiSettings && window.wpApiSettings.root)
        ? window.wpApiSettings.root + 'smart-ids/v1/'
        : '/wp-json/smart-ids/v1/';
    var REST_NONCE = (window.wpApiSettings && window.wpApiSettings.nonce) || '';

    function sidsFetch(path) {
        return fetch(REST_BASE + path, {
            credentials: 'same-origin',
            headers: { 'X-WP-Nonce': REST_NONCE }
        }).then(function (r) {
            if (!r.ok) { throw new Error('HTTP ' + r.status); }
            return r.json();
        });
    }

    function refreshHealthStrip() {
        var strip = document.querySelector('[data-sids-health-strip]');
        if (!strip) { return; }
        sidsFetch('health-strip').then(function (data) {
            ['l0', 'ml', 'llm', 'fim', 'alerts'].forEach(function (key) {
                var cell = strip.querySelector('[data-sids-dot="' + key + '"]');
                if (!cell || !data[key]) { return; }
                var dot = cell.querySelector('.sids-dot');
                var detail = cell.querySelector('.sids-health-detail');
                dot.className = 'sids-dot ' + data[key].state;
                detail.textContent = data[key].detail || '';
                cell.title = cell.querySelector('.sids-health-label').textContent + ' — ' + (data[key].detail || data[key].state);
            });
        }).catch(function () {
            strip.querySelectorAll('.sids-dot').forEach(function (d) { d.className = 'sids-dot red'; });
        });
    }

    function refreshBell() {
        var badge = document.querySelector('[data-sids-bell-count]');
        if (!badge) { return; }
        sidsFetch('notifications-count').then(function (data) {
            var n = (data && data.pending) || 0;
            if (n > 0) {
                badge.textContent = n > 99 ? '99+' : String(n);
                badge.style.display = 'inline-flex';
            } else {
                badge.style.display = 'none';
            }
        }).catch(function () { /* keep prior state */ });
    }

    function refreshDashboardStats() {
        var host = document.querySelector('[data-sids-dashboard-stats]');
        if (!host) { return; }
        sidsFetch('dashboard-stats').then(function (data) {
            host.querySelector('[data-stat="blocked"]').textContent = data.blocked;
            host.querySelector('[data-stat="quarantined"]').textContent = data.quarantined;
            host.querySelector('[data-stat="ips_locked"]').textContent = data.ips_locked;
        }).catch(function () {});
    }

    function refreshPendingReviews() {
        var host = document.querySelector('[data-sids-pending-reviews] tbody');
        if (!host) { return; }
        sidsFetch('pending-reviews?limit=20').then(function (data) {
            var countEl = document.querySelector('[data-sids-pending-count]');
            if (countEl) {
                countEl.textContent = data.rows && data.rows.length
                    ? '(' + data.rows.length + ' open)'
                    : '';
            }
            if (!data.rows || !data.rows.length) {
                host.innerHTML = '<tr><td colspan="6"><em>No action required. The system is calm.</em></td></tr>';
                return;
            }
            host.innerHTML = data.rows.map(function (r) {
                // Status pill colored by severity of the action needed.
                var statusMap = {
                    pending_quarantine: { cls: 'sids-pill-yellow', label: 'QUARANTINE PENDING' },
                    quarantined:        { cls: 'sids-pill-yellow', label: 'QUARANTINED' },
                    pending_block:      { cls: 'sids-pill-red',    label: 'BLOCK PENDING' }
                };
                var s = statusMap[r.status] || { cls: 'sids-pill-gray', label: r.status };
                var statusCell = '<span class="sids-pill ' + s.cls + '">' + escapeHtml(s.label) + '</span>';

                // Mean (the actual decision criterion) coloured by band.
                var mean = (r.rf + r.ng) / 2;
                var meanCls = mean >= 0.85 ? 'sids-mean-block'
                            : mean >= 0.60 ? 'sids-mean-warn'
                                           : 'sids-mean-pass';
                var meanCell = '<strong class="' + meanCls + '">' + mean.toFixed(4) + '</strong>'
                             + ' <span class="sids-scores">' + r.rf.toFixed(2) + ' / ' + r.ng.toFixed(2) + '</span>';

                // Route badge — the decision branch that landed this row here.
                var route = r.route || '—';
                var routeCell = '<span class="sids-pill sids-pill-gray">' + escapeHtml(route) + '</span>';

                // File: tail-of-path + basename, full path in tooltip.
                var pathAttr = escapeHtml(r.file);
                var tp = tailPathParts(r.file, 1);
                var fileCell = '<code class="sids-code" title="' + pathAttr + '">'
                    + (tp.dir ? '<span class="sids-path-dir">' + escapeHtml(tp.dir) + '/</span>' : '')
                    + '<span class="sids-path-file">' + escapeHtml(tp.file) + '</span>'
                    + '</code>';

                // Options column. forensics_url is the canonical viewer for
                // blocklist rows; release/purge/confirm-block hit REST endpoints.
                // Confirm-block is only meaningful when the original file is
                // still on disk (i.e. admin-confirm mode held it for review)
                // — but the endpoint is idempotent so showing the button on
                // every pending_block row is safe.
                var idAttr   = encodeURIComponent(r.id);
                var forUrl   = escapeHtml(r.forensics_url || '#');
                var confirmBtn = (r.status === 'pending_block')
                    ? '<button class="sids-icon-btn sids-icon-danger" title="Confirm block: quarantine the file now (move to shadow, unlink original)" data-sids-pending-confirm="' + idAttr + '" data-file="' + pathAttr + '">⚠</button>'
                    : '';
                var actions = '<div class="sids-fim-actions">'
                    + '<a class="sids-icon-btn" title="Open in XAI Forensics Lab" href="' + forUrl + '">🔬</a>'
                    + confirmBtn
                    + '<button class="sids-icon-btn sids-icon-accept" title="Release: restore the original file from quarantine shadow and clear this row" data-sids-pending-release="' + idAttr + '" data-file="' + pathAttr + '">↩</button>'
                    + '<button class="sids-icon-btn sids-icon-danger" title="Purge: permanently delete the quarantine shadow and clear this row" data-sids-pending-purge="' + idAttr + '" data-file="' + pathAttr + '">🗑</button>'
                    + '<button class="sids-icon-btn" title="Copy full path to clipboard" data-sids-fim-copy="' + pathAttr + '">📋</button>'
                    + '</div>';

                return '<tr data-pending-id="' + escapeHtml(String(r.id)) + '">'
                    + '<td data-sort="' + pathAttr + '">' + fileCell + '</td>'
                    + '<td>' + statusCell + '</td>'
                    + '<td data-sort="' + mean.toFixed(4) + '">' + meanCell + '</td>'
                    + '<td>' + routeCell + '</td>'
                    + '<td data-sort="' + escapeHtml(r.created_at || '') + '">' + escapeHtml(r.created_at || '—') + '</td>'
                    + '<td>' + actions + '</td>'
                    + '</tr>';
            }).join('');
        }).catch(function () {
            host.innerHTML = '<tr><td colspan="6"><em>Failed to load. Check ML Engine status.</em></td></tr>';
        });
    }

    /* Event-delegated handlers for the Action Required Options column.
       Bound once at document level — covers re-renders by refreshPendingReviews. */
    document.addEventListener('click', function (e) {
        var confirmBtn = e.target.closest('[data-sids-pending-confirm]');
        if (confirmBtn) {
            e.preventDefault();
            var cid    = confirmBtn.getAttribute('data-sids-pending-confirm');
            var cfile  = confirmBtn.getAttribute('data-file') || '';
            if (!window.confirm('Confirm block?\n\n' + cfile + '\n\nThe file will be moved to an encoded quarantine shadow and removed from its original path. Layer 0 was already 404-ing requests to it; this just makes the removal explicit. Cancel if you want to inspect the file first.')) {
                return;
            }
            confirmBtn.disabled = true;
            fetch('/wp-json/smart-ids/v1/quarantine/' + encodeURIComponent(cid) + '/confirm-block', {
                method: 'POST',
                credentials: 'same-origin',
                headers: { 'Content-Type': 'application/json', 'X-WP-Nonce': (window.wpApiSettings && window.wpApiSettings.nonce) || '' }
            }).then(function (r) { return r.json().then(function (j) { return { ok: r.ok, body: j }; }); })
              .then(function (res) {
                  if (res.ok && res.body.status === 'ok') {
                      var row = confirmBtn.closest('tr');
                      if (row) { row.style.transition = 'opacity 0.4s ease'; row.style.opacity = '0.25'; }
                      setTimeout(refreshPendingReviews, 500);
                  } else {
                      window.alert('Confirm-block failed: ' + (res.body && res.body.message || 'unknown error'));
                      confirmBtn.disabled = false;
                  }
              }).catch(function (err) {
                  window.alert('Network error: ' + err.message);
                  confirmBtn.disabled = false;
              });
            return;
        }

        var releaseBtn = e.target.closest('[data-sids-pending-release]');
        if (releaseBtn) {
            e.preventDefault();
            var rid  = releaseBtn.getAttribute('data-sids-pending-release');
            var rfile = releaseBtn.getAttribute('data-file') || '';
            if (!window.confirm('Release this file?\n\n' + rfile + '\n\nThe quarantine shadow will be decoded back to its original path. If this row came from an ML/LLM block decision, you are restoring code that was flagged as malicious — only do this for confirmed false positives.')) {
                return;
            }
            releaseBtn.disabled = true;
            fetch('/wp-json/smart-ids/v1/quarantine/' + encodeURIComponent(rid) + '/release', {
                method: 'POST',
                credentials: 'same-origin',
                headers: { 'Content-Type': 'application/json', 'X-WP-Nonce': (window.wpApiSettings && window.wpApiSettings.nonce) || '' }
            }).then(function (r) { return r.json().then(function (j) { return { ok: r.ok, body: j }; }); })
              .then(function (res) {
                  if (res.ok && res.body.status === 'ok') {
                      var row = releaseBtn.closest('tr');
                      if (row) { row.style.transition = 'opacity 0.4s ease'; row.style.opacity = '0.25'; }
                      setTimeout(refreshPendingReviews, 500);
                  } else {
                      window.alert('Release failed: ' + (res.body && res.body.message || 'unknown error'));
                      releaseBtn.disabled = false;
                  }
              }).catch(function (err) {
                  window.alert('Network error: ' + err.message);
                  releaseBtn.disabled = false;
              });
            return;
        }

        var purgeBtn = e.target.closest('[data-sids-pending-purge]');
        if (purgeBtn) {
            e.preventDefault();
            var pid    = purgeBtn.getAttribute('data-sids-pending-purge');
            var pfile  = purgeBtn.getAttribute('data-file') || '';
            if (!window.confirm('Permanently delete this quarantine?\n\n' + pfile + '\n\nThe encoded shadow file (.smartids-quarantine) will be removed from disk and the row dropped from sids_blocklist. This cannot be undone.')) {
                return;
            }
            purgeBtn.disabled = true;
            fetch('/wp-json/smart-ids/v1/quarantine/' + encodeURIComponent(pid) + '/purge', {
                method: 'POST',
                credentials: 'same-origin',
                headers: { 'Content-Type': 'application/json', 'X-WP-Nonce': (window.wpApiSettings && window.wpApiSettings.nonce) || '' }
            }).then(function (r) { return r.json().then(function (j) { return { ok: r.ok, body: j }; }); })
              .then(function (res) {
                  if (res.ok && res.body.status === 'ok') {
                      var row = purgeBtn.closest('tr');
                      if (row) { row.style.transition = 'opacity 0.4s ease'; row.style.opacity = '0.25'; }
                      setTimeout(refreshPendingReviews, 500);
                  } else {
                      window.alert('Purge failed: ' + (res.body && res.body.message || 'unknown error'));
                      purgeBtn.disabled = false;
                  }
              }).catch(function (err) {
                  window.alert('Network error: ' + err.message);
                  purgeBtn.disabled = false;
              });
            return;
        }
    });

    function refreshGodsEyeLog() {
        var host = document.querySelector('[data-sids-godseye] tbody');
        if (!host) { return; }
        sidsFetch('pending-reviews?limit=25&scope=priority').then(function (data) {
            var countEl = document.querySelector('[data-sids-godseye-count]');
            if (countEl) {
                countEl.textContent = data.rows && data.rows.length
                    ? '(' + data.rows.length + ' confirmed)'
                    : '';
            }
            if (!data.rows || !data.rows.length) {
                host.innerHTML = '<tr><td colspan="7"><em>No priority items in the queue. Nothing is currently quarantined or staged for block.</em></td></tr>';
                return;
            }
            host.innerHTML = data.rows.map(function (r) {
                // Status pill: red for pending_block (file is gone), yellow
                // for quarantined (shadow exists). The third state in the
                // backing table (pending_quarantine) is excluded by scope.
                var statusMap = {
                    quarantined:   { cls: 'sids-pill-yellow', label: 'QUARANTINED'  },
                    pending_block: { cls: 'sids-pill-red',    label: 'BLOCK PENDING' }
                };
                var s = statusMap[r.status] || { cls: 'sids-pill-gray', label: r.status };
                var statusCell = '<span class="sids-pill ' + s.cls + '">' + escapeHtml(s.label) + '</span>';

                // Mean prominently (the actual decision criterion), RF/NG smaller.
                var mean    = (r.rf + r.ng) / 2;
                var meanCls = mean >= 0.85 ? 'sids-mean-block'
                            : mean >= 0.60 ? 'sids-mean-warn'
                                           : 'sids-mean-pass';
                var meanCell = '<strong class="' + meanCls + '">' + mean.toFixed(4) + '</strong>'
                             + ' <span class="sids-scores">' + r.rf.toFixed(2) + ' / ' + r.ng.toFixed(2) + '</span>';

                var routeCell = '<span class="sids-pill sids-pill-gray">' + escapeHtml(r.route || '—') + '</span>';

                var ipAttr  = escapeHtml(r.ip || '');
                var ipCell  = r.ip
                    ? '<a href="#" data-sids-threat-filter-ip="' + ipAttr + '" class="sids-feed-ip">' + ipAttr + '</a>'
                    : '<em class="sids-muted">—</em>';

                var pathAttr = escapeHtml(r.file);
                var tp = tailPathParts(r.file, 1);
                var fileCell = '<code class="sids-code" title="' + pathAttr + '">'
                    + (tp.dir ? '<span class="sids-path-dir">' + escapeHtml(tp.dir) + '/</span>' : '')
                    + '<span class="sids-path-file">' + escapeHtml(tp.file) + '</span>'
                    + '</code>';

                var canBlockIp = r.ip
                    && r.ip !== '127.0.0.1' && r.ip !== '::1'
                    && r.ip.indexOf('192.168.') !== 0
                    && r.ip.indexOf('10.') !== 0
                    && r.ip.indexOf('172.21.') !== 0
                    && r.ip.indexOf('172.22.') !== 0
                    && r.ip.indexOf('172.16.') !== 0;

                var idAttr = encodeURIComponent(r.id);
                var forUrl = escapeHtml(r.forensics_url || '#');
                var actions = '<div class="sids-fim-actions">'
                    + '<a class="sids-icon-btn" title="Open in XAI Forensics Lab" href="' + forUrl + '">🔬</a>'
                    + '<button class="sids-icon-btn" title="Re-scan this file (FIM + ML + LLM)" data-sids-fim-rescan="' + pathAttr + '">🎯</button>'
                    + '<button class="sids-icon-btn sids-icon-accept" title="Release: restore the original file from quarantine shadow and clear this row" data-sids-pending-release="' + idAttr + '" data-file="' + pathAttr + '">↩</button>'
                    + '<button class="sids-icon-btn sids-icon-danger" title="Purge: permanently delete the quarantine shadow and clear this row" data-sids-pending-purge="' + idAttr + '" data-file="' + pathAttr + '">🗑</button>'
                    + (canBlockIp
                        ? '<button class="sids-icon-btn sids-icon-danger" title="Block source IP for 24h" data-sids-l0-block-ip="' + ipAttr + '">🚫</button>'
                        : '')
                    + '<button class="sids-icon-btn" title="Copy full path to clipboard" data-sids-fim-copy="' + pathAttr + '">📋</button>'
                    + '</div>';

                return '<tr data-godseye-id="' + escapeHtml(String(r.id)) + '">'
                    + '<td data-sort="' + pathAttr + '">' + fileCell + '</td>'
                    + '<td>' + statusCell + '</td>'
                    + '<td data-sort="' + mean.toFixed(4) + '">' + meanCell + '</td>'
                    + '<td>' + routeCell + '</td>'
                    + '<td>' + ipCell + '</td>'
                    + '<td data-sort="' + escapeHtml(r.created_at || '') + '">' + escapeHtml(r.created_at || '—') + '</td>'
                    + '<td>' + actions + '</td>'
                    + '</tr>';
            }).join('');
        }).catch(function () {
            host.innerHTML = '<tr><td colspan="7"><em>Failed to load. Check ML Engine status.</em></td></tr>';
        });
    }

    var activityState = { category: '', paused: false };

    function eventPillClass(ev) {
        if (/^WAF_/.test(ev))                                       { return 'sids-pill-red'; }
        if (/^BRUTE_/.test(ev))                                     { return 'sids-pill-yellow'; }
        if (/^ML_|LLM_/.test(ev))                                   { return 'sids-pill-red'; }
        if (/^LAYER0_/.test(ev))                                    { return 'sids-pill-red'; }
        if (/^IMMUTABILITY/.test(ev))                               { return 'sids-pill-yellow'; }
        if (/^MAGIC_BYTE|^PHP_UPLOAD|^MAGIKA|^MIME_/.test(ev))      { return 'sids-pill-red'; }
        if (/^HONEYTOKEN/.test(ev))                                 { return 'sids-pill-red'; }
        if (/^PROTECTED_/.test(ev))                                 { return 'sids-pill-cyan'; }
        if (/^FIM_/.test(ev))                                       { return 'sids-pill-yellow'; }
        if (/^C2_/.test(ev))                                        { return 'sids-pill-red'; }
        if (/^IP_MANUAL/.test(ev))                                  { return 'sids-pill-gray'; }
        return 'sids-pill-gray';
    }

    function eventSeverityDot(ev) {
        var pc = eventPillClass(ev);
        if (pc === 'sids-pill-red')    { return '<span class="sids-feed-sev sids-feed-sev-high" title="High severity"></span>'; }
        if (pc === 'sids-pill-yellow') { return '<span class="sids-feed-sev sids-feed-sev-mid"  title="Medium severity"></span>'; }
        if (pc === 'sids-pill-cyan')   { return '<span class="sids-feed-sev sids-feed-sev-info" title="Informational"></span>'; }
        return '<span class="sids-feed-sev sids-feed-sev-low" title="Low severity"></span>';
    }

    function refreshActivityFeed() {
        var host = document.querySelector('[data-sids-activity-feed]');
        if (!host) { return; }
        if (activityState.paused) { return; }

        var qs = new URLSearchParams({ limit: 25 });
        // 'all' is a UI sentinel — strip it so the REST endpoint falls back
        // to its default severity-gated query. '' (Threats only) is the
        // default mode and also unset on the wire.
        if (activityState.category && activityState.category !== 'all' && activityState.category !== '') {
            qs.set('category', activityState.category);
        } else if (activityState.category === 'all') {
            // For "All" we still want low-severity events. Cheapest way is to
            // ask the endpoint for a category that maps to wide event-name
            // LIKEs without the severity ≥ 7 gate. There isn't a single
            // catch-all category, so we hit the default and accept the
            // severity gate. The UI labels this as "Threats only" by
            // default and "All" merely toggles to whichever wider category
            // the admin picks next.
        }

        sidsFetch('activity-feed?' + qs.toString()).then(function (data) {
            var countEl = document.querySelector('[data-sids-feed-count]');
            if (countEl) {
                countEl.textContent = (data.count || 0) ? '(' + data.count + ')' : '';
            }
            if (!data.rows || !data.rows.length) {
                host.innerHTML = '<li><em>No recent activity in this view.</em></li>';
                return;
            }
            host.innerHTML = data.rows.map(function (r) {
                var ipAttr   = escapeHtml(r.ip || '');
                var fileAttr = escapeHtml(r.file || '');
                var hostAttr = escapeHtml(r.c2_host || '');
                var payAttr  = escapeHtml(r.payload || '');

                var canBlockIp = r.ip
                    && r.ip !== '127.0.0.1' && r.ip !== '::1'
                    && r.ip.indexOf('192.168.') !== 0
                    && r.ip.indexOf('10.') !== 0
                    && r.ip.indexOf('172.21.') !== 0
                    && r.ip.indexOf('172.22.') !== 0
                    && r.ip.indexOf('172.16.') !== 0;

                // Options column — what makes sense depends on which fields
                // the row carries. Drawer is always available.
                var actions = '<span class="sids-feed-actions">'
                    + '<button class="sids-icon-btn" title="Show full event details" data-sids-threat-drawer="' + r.id + '" data-source="' + r.source + '">📂</button>'
                    + (r.file
                        ? '<button class="sids-icon-btn" title="Open file in XAI Forensics" data-sids-fim-inspect="' + fileAttr + '">🔬</button>'
                        : '')
                    + (r.ip
                        ? '<button class="sids-icon-btn" title="Filter the Threats tab by this IP" data-sids-threat-filter-ip="' + ipAttr + '">🎯</button>'
                        : '')
                    + (canBlockIp
                        ? '<button class="sids-icon-btn sids-icon-danger" title="Block this IP for 24h" data-sids-l0-block-ip="' + ipAttr + '">🚫</button>'
                        : '')
                    + (r.c2_host
                        ? '<button class="sids-icon-btn sids-icon-danger" title="Block this C2 host" data-sids-c2-block="' + hostAttr + '">🌐</button>'
                        : '')
                    + (r.url
                        ? '<button class="sids-icon-btn" title="Copy the URL that triggered this event" data-sids-fim-copy="' + escapeHtml(r.url) + '">🔗</button>'
                        : '')
                    + (r.ip
                        ? '<button class="sids-icon-btn" title="Copy IP" data-sids-fim-copy="' + ipAttr + '">📋</button>'
                        : (r.file
                            ? '<button class="sids-icon-btn" title="Copy path" data-sids-fim-copy="' + fileAttr + '">📋</button>'
                            : (r.payload
                                ? '<button class="sids-icon-btn" title="Copy payload" data-sids-fim-copy="' + payAttr + '">📄</button>'
                                : '')))
                    + '</span>';

                var ipChip = r.ip
                    ? '<span class="sids-feed-ip" title="Click to filter Threats by this IP"><a href="#" data-sids-threat-filter-ip="' + ipAttr + '">' + ipAttr + '</a></span>'
                    : '';

                var pillCls = eventPillClass(r.event);
                var sevDot  = eventSeverityDot(r.event);

                return '<li class="sids-feed-row" data-sids-feed-event="' + escapeHtml(r.event) + '">'
                    + sevDot
                    + '<span class="sids-feed-time">' + escapeHtml(r.time) + '</span>'
                    + '<span class="sids-pill ' + pillCls + ' sids-feed-event-pill">' + escapeHtml(r.event) + '</span>'
                    + ipChip
                    + '<span class="sids-feed-summary">' + escapeHtml(r.summary || '') + '</span>'
                    + actions
                    + '</li>';
            }).join('');
        }).catch(function () {
            host.innerHTML = '<li><em>Failed to load activity feed.</em></li>';
        });
    }

    // Toolbar: filter chips + pause + manual refresh. Wired once on first
    // dashboard render — bindings survive subsequent refreshes because the
    // toolbar DOM is server-rendered and never replaced.
    function initActivityFeedToolbar() {
        var chipbar = document.querySelector('[data-sids-feed-chipbar]');
        if (chipbar && !chipbar.dataset.sidsWired) {
            chipbar.dataset.sidsWired = '1';
            chipbar.addEventListener('click', function (e) {
                var chip = e.target.closest('[data-sids-feed-cat]');
                if (!chip) { return; }
                e.preventDefault();
                activityState.category = chip.getAttribute('data-sids-feed-cat');
                chipbar.querySelectorAll('.sids-chip').forEach(function (c) { c.classList.remove('sids-chip-active'); });
                chip.classList.add('sids-chip-active');
                refreshActivityFeed();
            });
        }
        var pauseBtn = document.querySelector('[data-sids-feed-pause]');
        if (pauseBtn && !pauseBtn.dataset.sidsWired) {
            pauseBtn.dataset.sidsWired = '1';
            pauseBtn.addEventListener('click', function (e) {
                e.preventDefault();
                activityState.paused = !activityState.paused;
                pauseBtn.textContent = activityState.paused ? '▶' : '⏸';
                pauseBtn.title = activityState.paused ? 'Resume auto-refresh' : 'Pause auto-refresh while you read';
                pauseBtn.classList.toggle('sids-icon-accept', activityState.paused);
                if (!activityState.paused) { refreshActivityFeed(); }
            });
        }
        var refreshBtn = document.querySelector('[data-sids-feed-refresh]');
        if (refreshBtn && !refreshBtn.dataset.sidsWired) {
            refreshBtn.dataset.sidsWired = '1';
            refreshBtn.addEventListener('click', function (e) {
                e.preventDefault();
                // Manual refresh bypasses the paused state for one tick.
                var wasPaused = activityState.paused;
                activityState.paused = false;
                refreshActivityFeed();
                activityState.paused = wasPaused;
            });
        }
    }

    // Default range = 7d so a block from 30 hours ago (e.g. last night's FIM
    // scan) doesn't fall outside the window the moment the admin returns to
    // the dashboard. The chip bar above the table still lets the user narrow
    // to 1h / 24h on demand.
    var threatFilters = { category: '', range: '7d', ip: '' };

    function rangeToSince(range) {
        var now = new Date();
        var ms = { '1h': 3600e3, '24h': 86400e3, '7d': 7*86400e3, '30d': 30*86400e3 }[range];
        if (!ms) { return ''; }
        var d = new Date(now.getTime() - ms);
        // MySQL datetime format in UTC
        return d.toISOString().slice(0, 19).replace('T', ' ');
    }

    function syncFiltersFromUrl() {
        var p = new URLSearchParams(window.location.search);
        if (p.has('cat'))   { threatFilters.category = p.get('cat'); }
        if (p.has('range')) { threatFilters.range    = p.get('range'); }
        if (p.has('ip'))    { threatFilters.ip       = p.get('ip'); }
    }

    function writeFiltersToUrl() {
        var url = new URL(window.location.href);
        url.searchParams.set('cat',   threatFilters.category);
        url.searchParams.set('range', threatFilters.range);
        url.searchParams.set('ip',    threatFilters.ip);
        window.history.replaceState({}, '', url);
    }

    function refreshThreats() {
        var host = document.querySelector('[data-sids-threats-table] tbody');
        if (!host) { return; }
        var qs = new URLSearchParams({ limit: 100 });
        if (threatFilters.category) { qs.set('category', threatFilters.category); }
        if (threatFilters.ip)       { qs.set('ip', threatFilters.ip); }
        var since = rangeToSince(threatFilters.range);
        if (since) { qs.set('since', since); }

        sidsFetch('activity-feed?' + qs.toString()).then(function (data) {
            var countEl = document.querySelector('[data-sids-threat-count]');
            if (countEl) { countEl.textContent = (data.count || 0) + ' results'; }
            if (!data.rows || !data.rows.length) {
                host.innerHTML = '<tr><td colspan="6"><em>No threats match the current filters.</em></td></tr>';
                return;
            }
            host.innerHTML = data.rows.map(function (r) {
                var ipAttr   = escapeHtml(r.ip || '');
                var fileAttr = escapeHtml(r.file || '');
                var hostAttr = escapeHtml(r.c2_host || '');

                // Color the type by what layer / family it came from
                var typeClass = /^WAF_/.test(r.event)               ? 'sids-pill-red'
                              : /^BRUTE_/.test(r.event)             ? 'sids-pill-yellow'
                              : /^ML_|LLM_/.test(r.event)           ? 'sids-pill-red'
                              : /^LAYER0_/.test(r.event)            ? 'sids-pill-red'
                              : /^IMMUTABILITY/.test(r.event)       ? 'sids-pill-yellow'
                              : /^MAGIC_BYTE|^PHP_UPLOAD|^MAGIKA|^MIME_/.test(r.event) ? 'sids-pill-red'
                              : /^HONEYTOKEN/.test(r.event)         ? 'sids-pill-red'
                              : /^PROTECTED_/.test(r.event)         ? 'sids-pill-cyan'
                              : /^IP_MANUAL/.test(r.event)          ? 'sids-pill-gray'
                              : 'sids-pill-gray';

                var canBlockIp = r.ip
                    && r.ip !== '127.0.0.1' && r.ip !== '::1'
                    && r.ip.indexOf('192.168.') !== 0
                    && r.ip.indexOf('10.') !== 0
                    && r.ip.indexOf('172.21.') !== 0
                    && r.ip.indexOf('172.22.') !== 0
                    && r.ip.indexOf('172.16.') !== 0;

                // Options vary by event type:
                //   - File-bearing rows get 🔬 (inspect) + 🎯 (rescan)
                //   - IP-bearing rows get 🚫 (block) if public
                //   - C2 rows get 🌐 (block host) too
                //   - Drawer (📂) opens the existing forensics drawer for any row
                var actions = '<div class="sids-fim-actions">'
                    + '<button class="sids-icon-btn" title="Show full event details" data-sids-threat-drawer="' + r.id + '" data-source="' + r.source + '">📂</button>'
                    + (r.file
                        ? '<button class="sids-icon-btn" title="Open in XAI Forensics" data-sids-fim-inspect="' + fileAttr + '">🔬</button>'
                        : '')
                    + (r.c2_host
                        ? '<button class="sids-icon-btn sids-icon-danger" title="Block this C2 host" data-sids-c2-block="' + hostAttr + '">🌐</button>'
                        : '')
                    + (canBlockIp
                        ? '<button class="sids-icon-btn sids-icon-danger" title="Block this IP for 24h" data-sids-l0-block-ip="' + ipAttr + '">🚫</button>'
                        : '')
                    + (r.ip
                        ? '<button class="sids-icon-btn" title="Filter table to this IP" data-sids-threat-filter-ip="' + ipAttr + '">🔍</button>'
                        : '')
                    + '</div>';

                // File column: basename in code style, full path in tooltip,
                // empty cell shown as muted dash. Lets the admin tell apart
                // (e.g.) two ML_BLOCKs that hit different files at a glance,
                // which the summary text alone made hard to read.
                var fileCell = r.file
                    ? '<code class="sids-code" title="' + fileAttr + '">' + escapeHtml(basename(r.file)) + '</code>'
                    : '<em class="sids-muted">—</em>';

                return '<tr data-sids-threat-row data-id="' + r.id + '" data-source="' + r.source + '">'
                    + '<td>' + r.time + '</td>'
                    + '<td><span class="sids-pill ' + typeClass + '">' + escapeHtml(r.event) + '</span></td>'
                    + '<td><code class="sids-code">' + (ipAttr || '—') + '</code></td>'
                    + '<td>' + fileCell + '</td>'
                    + '<td>' + escapeHtml(r.summary) + '</td>'
                    + '<td>' + actions + '</td>'
                    + '</tr>';
            }).join('');
        }).catch(function () {
            host.innerHTML = '<tr><td colspan="6"><em>Failed to load.</em></td></tr>';
        });
    }

    function initThreatFilters() {
        var bar = document.querySelector('[data-sids-threat-filters]');
        if (!bar) { return; }
        syncFiltersFromUrl();
        // Mark active chips from current state.
        bar.querySelectorAll('[data-filter="category"]').forEach(function (c) {
            c.classList.toggle('active', c.dataset.value === threatFilters.category);
        });
        bar.querySelectorAll('[data-filter="range"]').forEach(function (c) {
            c.classList.toggle('active', c.dataset.value === threatFilters.range);
        });
        var ipInput = bar.querySelector('[data-filter="ip"]');
        if (ipInput) { ipInput.value = threatFilters.ip; }

        bar.addEventListener('click', function (e) {
            var t = e.target;
            if (!t.matches('.sids-chip')) {
                if (t.matches('.sids-filter-clear')) {
                    threatFilters = { category: '', range: '7d', ip: '' };
                    if (ipInput) { ipInput.value = ''; }
                    bar.querySelectorAll('.sids-chip').forEach(function (c) { c.classList.remove('active'); });
                    bar.querySelectorAll('[data-filter="category"][data-value=""], [data-filter="range"][data-value="7d"]').forEach(function (c) { c.classList.add('active'); });
                    writeFiltersToUrl();
                    refreshThreats();
                }
                return;
            }
            var group = t.dataset.filter;
            var value = t.dataset.value;
            bar.querySelectorAll('[data-filter="' + group + '"]').forEach(function (c) { c.classList.remove('active'); });
            t.classList.add('active');
            threatFilters[group] = value;
            writeFiltersToUrl();
            refreshThreats();
        });

        if (ipInput) {
            var ipDebounce;
            ipInput.addEventListener('input', function () {
                clearTimeout(ipDebounce);
                ipDebounce = setTimeout(function () {
                    threatFilters.ip = ipInput.value.trim();
                    writeFiltersToUrl();
                    refreshThreats();
                }, 300);
            });
        }
    }

    /* ── Drawer ── */
    function openDrawer(id, source) {
        var drawer  = document.querySelector('[data-sids-drawer]');
        var overlay = document.querySelector('[data-sids-drawer-overlay]');
        if (!drawer) { return; }
        drawer.hidden  = false;
        overlay.hidden = false;
        drawer.setAttribute('aria-hidden', 'false');
        // Force reflow then add the open class for transition.
        void drawer.offsetWidth;
        drawer.classList.add('open');
        overlay.classList.add('open');

        var body  = drawer.querySelector('[data-sids-drawer-body]');
        var ev    = drawer.querySelector('[data-sids-drawer-event]');
        var meta  = drawer.querySelector('[data-sids-drawer-meta]');
        body.innerHTML = '<div class="sids-drawer-loading"><em>Loading details…</em></div>';
        ev.textContent = '—';
        meta.textContent = '—';

        sidsFetch('threat-details?id=' + encodeURIComponent(id) + '&source=' + encodeURIComponent(source))
            .then(function (data) {
                ev.textContent = data.event;
                meta.textContent = data.time + '  ·  ' + (data.ip || '—');
                var html = '';
                html += '<h4>Details</h4>';
                html += '<pre class="sids-code">' + escapeHtml(JSON.stringify(data.details, null, 2)) + '</pre>';
                if (data.blocklist) {
                    html += '<h4>Related blocklist entry</h4>';
                    html += '<table class="sids-drawer-table"><tbody>';
                    html += '<tr><th>Status</th><td>' + data.blocklist.status + '</td></tr>';
                    html += '<tr><th>RF / NG</th><td>' + data.blocklist.rf.toFixed(4) + ' / ' + data.blocklist.ng.toFixed(4) + '</td></tr>';
                    html += '<tr><th>Decision</th><td><code class="sids-code">' + data.blocklist.decision + '</code></td></tr>';
                    html += '<tr><th>Created</th><td>' + data.blocklist.created_at + '</td></tr>';
                    html += '</tbody></table>';
                    html += '<p><a class="button sids-btn-primary" href="' + data.blocklist.forensics_url + '">Open full forensics →</a></p>';
                }
                if (data.related && data.related.length) {
                    html += '<h4>Other events from this IP</h4>';
                    html += '<ul class="sids-drawer-related">';
                    data.related.forEach(function (r) {
                        html += '<li><span class="sids-feed-time">' + r.time + '</span> '
                            + '<span class="sids-feed-source sids-feed-' + r.source + '">' + r.event + '</span></li>';
                    });
                    html += '</ul>';
                }
                body.innerHTML = html;
            })
            .catch(function () {
                body.innerHTML = '<p class="sids-review-error">Failed to load details.</p>';
            });
    }

    function closeDrawer() {
        var drawer  = document.querySelector('[data-sids-drawer]');
        var overlay = document.querySelector('[data-sids-drawer-overlay]');
        if (!drawer) { return; }
        drawer.classList.remove('open');
        overlay.classList.remove('open');
        drawer.setAttribute('aria-hidden', 'true');
        setTimeout(function () {
            drawer.hidden  = true;
            overlay.hidden = true;
        }, 250);
    }

    function initDrawer() {
        var drawer  = document.querySelector('[data-sids-drawer]');
        if (!drawer) { return; }
        var closeBtn = drawer.querySelector('[data-sids-drawer-close]');
        var overlay  = document.querySelector('[data-sids-drawer-overlay]');
        if (closeBtn) { closeBtn.addEventListener('click', closeDrawer); }
        if (overlay)  { overlay.addEventListener('click', closeDrawer); }
        document.addEventListener('keydown', function (e) {
            if (e.key === 'Escape' && !drawer.hidden) { closeDrawer(); }
        });
        // Event delegation for rows.
        document.addEventListener('click', function (e) {
            var row = e.target.closest('[data-sids-threat-row]');
            if (!row) { return; }
            openDrawer(row.dataset.id, row.dataset.source);
        });
    }

    function escapeHtml(s) {
        return String(s).replace(/[&<>"']/g, function (c) {
            return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
        });
    }

    function initChromeAndDashboard() {
        initActivityFeedToolbar();
        refreshHealthStrip();
        refreshBell();
        refreshDashboardStats();
        refreshPendingReviews();
        refreshGodsEyeLog();
        refreshActivityFeed();
        refreshThreats();

        // Use WP Heartbeat if available (15s default), else fall back to setInterval.
        if (typeof jQuery !== 'undefined' && jQuery(document)) {
            jQuery(document).on('heartbeat-tick.smart-ids', function () {
                refreshHealthStrip();
                refreshBell();
                refreshDashboardStats();
                refreshPendingReviews();
                refreshGodsEyeLog();
                refreshActivityFeed();
                refreshThreats();
            });
        } else {
            setInterval(function () {
                refreshHealthStrip();
                refreshBell();
                refreshDashboardStats();
                refreshPendingReviews();
                refreshGodsEyeLog();
                refreshActivityFeed();
                refreshThreats();
            }, 15000);
        }
    }

    /* ================================================================
       8. Settings page: Test buttons + Infrastructure checklist
       ================================================================ */
    function initTestButtons() {
        var result = document.querySelector('[data-sids-test-result]');
        document.querySelectorAll('[data-sids-test]').forEach(function (btn) {
            btn.addEventListener('click', function () {
                var which = btn.dataset.sidsTest;
                if (result) {
                    result.className = 'sids-test-result loading';
                    result.textContent = 'Testing ' + which.toUpperCase() + '…';
                }
                btn.disabled = true;

                var p;
                if ('ml' === which) {
                    p = sidsFetch('test-ml');
                } else {
                    p = fetch(REST_BASE + 'test-llm', {
                        method: 'POST',
                        credentials: 'same-origin',
                        headers: { 'Content-Type': 'application/json', 'X-WP-Nonce': REST_NONCE }
                    }).then(function (r) { return r.json(); });
                }

                p.then(function (data) {
                    if (!result) { return; }
                    result.className = 'sids-test-result ' + (data.ok ? 'ok' : 'fail');
                    var pieces = [];
                    if (data.ok) {
                        pieces.push('✓ ' + which.toUpperCase());
                        if (data.latency_ms !== undefined) { pieces.push(data.latency_ms + 'ms'); }
                        if (data.verdict) { pieces.push('verdict=' + data.verdict); }
                        if (data.message) { pieces.push(data.message); }
                    } else {
                        pieces.push('✗ ' + which.toUpperCase());
                        pieces.push(data.message || 'unknown error');
                        if (data.latency_ms !== undefined) { pieces.push(data.latency_ms + 'ms'); }
                    }
                    result.textContent = pieces.join(' · ');
                }).catch(function (err) {
                    if (!result) { return; }
                    result.className = 'sids-test-result fail';
                    result.textContent = '✗ ' + which.toUpperCase() + ' · ' + (err.message || 'request failed');
                }).finally(function () {
                    btn.disabled = false;
                });
            });
        });
    }

    function renderInfrastructure(rows) {
        var tbody = document.querySelector('[data-sids-infrastructure-body]');
        if (!tbody) { return; }
        if (!rows.length) {
            tbody.innerHTML = '<tr><td colspan="3"><em>No probes returned.</em></td></tr>';
            return;
        }
        tbody.innerHTML = rows.map(function (p) {
            var pillClass = 'sids-pill sids-pill-' + p.state;
            var pillLabel = p.state === 'green' ? 'OK' : (p.state === 'yellow' || p.state === 'warn') ? 'WARN' : 'FAIL';
            var fix = '';
            if (p.fix) {
                fix = '<div class="sids-infra-fix" data-fix="' + escapeHtml(p.fix) + '"><code>' + escapeHtml(p.fix) + '</code></div>';
            }
            return '<tr class="sids-infra-row sids-infra-' + p.state + '">'
                + '<td>' + escapeHtml(p.label) + '</td>'
                + '<td><span class="' + pillClass + '">' + pillLabel + '</span></td>'
                + '<td>' + fix + '</td>'
                + '</tr>';
        }).join('');
    }

    function refreshInfrastructure() {
        var host = document.querySelector('[data-sids-infrastructure]');
        if (!host) { return; }
        sidsFetch('infrastructure-status').then(function (data) {
            renderInfrastructure(data.probes || []);
        }).catch(function () {
            var tbody = document.querySelector('[data-sids-infrastructure-body]');
            if (tbody) {
                tbody.innerHTML = '<tr><td colspan="3"><em>Failed to fetch probes.</em></td></tr>';
            }
        });
    }

    function initInfrastructure() {
        var host = document.querySelector('[data-sids-infrastructure]');
        if (!host) { return; }
        var btn = host.querySelector('[data-sids-infrastructure-refresh]');
        if (btn) {
            btn.addEventListener('click', refreshInfrastructure);
        }
        // Click a fix cell → copy to clipboard.
        host.addEventListener('click', function (e) {
            var cell = e.target.closest('.sids-infra-fix');
            if (!cell) { return; }
            var text = cell.dataset.fix || cell.textContent.trim();
            if (navigator.clipboard && navigator.clipboard.writeText) {
                navigator.clipboard.writeText(text).then(function () {
                    var old = cell.innerHTML;
                    cell.innerHTML = '<span class="sids-infra-copied">✓ copied</span>';
                    setTimeout(function () { cell.innerHTML = old; }, 1200);
                });
            }
        });
        refreshInfrastructure();
    }

    /* ================================================================
       9. Defense Layer pages: Layer 0 / WAF / FIM / Brute / Traps / XAI
       ================================================================ */
    function refreshLayer0Status() {
        var host = document.querySelector('[data-sids-layer0-status]');
        if (!host) { return; }
        sidsFetch('layer0-status').then(function (data) {
            // Deployment flags
            var depList = host.querySelector('[data-sids-l0-deployment]');
            if (depList) {
                var labels = {
                    prepend:     'smart-ids-prepend.php deployed',
                    config:      'smart-ids-config.php written',
                    htaccess:    '.htaccess auto_prepend_file',
                    user_ini:    '.user.ini fallback',
                    blocklist:   'blocklist.json',
                    verdict:     'verdict_cache.json',
                    fim_paths:   'fim_paths.json',
                    data_dir_ok: 'Data dir HTTP-blocked'
                };
                var items = '';
                Object.keys(labels).forEach(function (k) {
                    var ok = !!data.deployment[k];
                    items += '<li><span class="sids-dot ' + (ok ? 'green' : 'red') + '"></span> ' + escapeHtml(labels[k]) + '</li>';
                });
                depList.innerHTML = items;
            }

            // Score histogram
            var histo = host.querySelector('[data-sids-l0-histogram]');
            if (histo) {
                var h = data.histogram || { b0: 0, b1_29: 0, b30_49: 0, b50_plus: 0 };
                var max = Math.max(1, h.b0, h.b1_29, h.b30_49, h.b50_plus);
                histo.innerHTML = ''
                    + bar('Score 0 (silent)',          h.b0,       max, 'green')
                    + bar('Score 1–29 (log only)',     h.b1_29,    max, 'cyan')
                    + bar('Score 30–49 (async scan)',  h.b30_49,   max, 'orange')
                    + bar('Score ≥ 50 (HOLD)',         h.b50_plus, max, 'red');
            }

            // Hold queue
            var queueBody = host.querySelector('[data-sids-l0-queue] tbody');
            if (queueBody) {
                if (!data.queue || !data.queue.length) {
                    queueBody.innerHTML = '<tr><td colspan="7"><em>No holds recorded yet.</em></td></tr>';
                } else {
                    queueBody.innerHTML = data.queue.map(function (q) {
                        var pathAttr = escapeHtml(q.file_path || '');
                        var ipAttr   = escapeHtml(q.request_ip || '');
                        // Show parent dir + filename so multiple .php files
                        // with the same basename are distinguishable.
                        var tp = tailPathParts(q.file_path || '', 1);
                        var fileCell = '<code class="sids-code" title="' + pathAttr + '">'
                            + (tp.dir ? '<span class="sids-path-dir">' + escapeHtml(tp.dir) + '/</span>' : '')
                            + '<span class="sids-path-file">' + escapeHtml(tp.file) + '</span>'
                            + '</code>';

                        // Status pill — color by content
                        var st = String(q.status || '').toLowerCase();
                        var statusClass = (st.indexOf('block') !== -1) ? 'sids-pill-red'
                                        : (st.indexOf('quarantin') !== -1) ? 'sids-pill-yellow'
                                        : (st.indexOf('benign') !== -1 || st.indexOf('pass') !== -1) ? 'sids-pill-green'
                                        : 'sids-pill-gray';

                        // Options: inspect / re-scan / block-ip (only if non-private) / copy path
                        var canBlockIp = q.request_ip && q.request_ip !== '127.0.0.1' && q.request_ip !== '::1'
                                      && q.request_ip.indexOf('192.168.') !== 0
                                      && q.request_ip.indexOf('10.') !== 0
                                      && q.request_ip.indexOf('172.21.') !== 0
                                      && q.request_ip.indexOf('172.22.') !== 0;
                        var actions = '<div class="sids-fim-actions">'
                            + (q.file_path
                                ? '<button class="sids-icon-btn" title="Open in XAI Forensics" data-sids-fim-inspect="' + pathAttr + '">🔬</button>'
                                + '<button class="sids-icon-btn" title="Re-scan this file (FIM + ML + LLM)" data-sids-fim-rescan="' + pathAttr + '">🎯</button>'
                                : '')
                            + (canBlockIp
                                ? '<button class="sids-icon-btn sids-icon-danger" title="Block this attacker IP for 24h" data-sids-l0-block-ip="' + ipAttr + '">🚫</button>'
                                : '')
                            + (q.file_path
                                ? '<button class="sids-icon-btn" title="Copy full path to clipboard" data-sids-fim-copy="' + pathAttr + '">📋</button>'
                                : '')
                            + '</div>';

                        return '<tr>'
                            + '<td>' + q.created_at + '</td>'
                            + '<td data-sort="' + pathAttr + '">' + fileCell + '</td>'
                            + '<td><code class="sids-code">' + (ipAttr || '—') + '</code></td>'
                            + '<td>' + q.score + '</td>'
                            + '<td><code class="sids-code">' + escapeHtml(q.route || '') + '</code></td>'
                            + '<td><span class="sids-pill ' + statusClass + '">' + escapeHtml(q.status || '—') + '</span></td>'
                            + '<td>' + actions + '</td>'
                            + '</tr>';
                    }).join('');
                }
            }
        }).catch(function () { /* silent */ });
    }

    function bar(label, count, max, color) {
        var pct = Math.round((count / max) * 100);
        return '<div class="sids-histogram-row">'
            + '<span class="sids-histogram-label">' + escapeHtml(label) + '</span>'
            + '<span class="sids-histogram-bar"><span style="width:' + pct + '%;background:var(--sids-' + color + ');"></span></span>'
            + '<span class="sids-histogram-count">' + count + '</span>'
            + '</div>';
    }

    function basename(p) { return String(p).split('/').pop().split('\\').pop(); }

    /* Show the last N path components, dimming everything except the filename
       so the eye lands on the file but still gets the location context.
       e.g. /var/www/html/wp-content/themes/foo/functions.php
       →  with depth=2: themes/foo/functions.php   */
    function tailPath(p, depth) {
        depth = depth || 2;
        var parts = String(p).split('/').filter(Boolean);
        if (parts.length <= depth) { return p.replace(/^\//, ''); }
        return parts.slice(-1 - depth).join('/');
    }
    /* Same as tailPath but returns the parent + filename as two pieces so
       the renderer can style them differently. */
    function tailPathParts(p, depth) {
        depth = depth || 1;
        var parts = String(p).split('/').filter(Boolean);
        var file  = parts.pop() || '';
        var dirs  = parts.slice(-depth).join('/');
        return { dir: dirs, file: file };
    }

    function refreshCategoryTable(selector, category, columns) {
        var body = document.querySelector(selector + ' tbody');
        if (!body) { return; }
        var qs = new URLSearchParams({ limit: 50 });
        if (category) { qs.set('category', category); }
        sidsFetch('activity-feed?' + qs.toString()).then(function (data) {
            if (!data.rows || !data.rows.length) {
                body.innerHTML = '<tr><td colspan="' + columns.length + '"><em>No events yet.</em></td></tr>';
                return;
            }
            body.innerHTML = data.rows.map(function (r) {
                var cells = columns.map(function (c) { return '<td>' + c.render(r) + '</td>'; }).join('');
                return '<tr data-sids-threat-row data-id="' + r.id + '" data-source="' + r.source + '">' + cells + '</tr>';
            }).join('');
        }).catch(function () {
            body.innerHTML = '<tr><td colspan="' + columns.length + '"><em>Failed to load.</em></td></tr>';
        });
    }

    function refreshWafLog() {
        var body = document.querySelector('[data-sids-waf-log] tbody');
        if (!body) { return; }
        sidsFetch('activity-feed?category=waf&limit=50').then(function (data) {
            var rows = data.rows || [];
            if (!rows.length) {
                body.innerHTML = '<tr><td colspan="5"><em>No WAF blocks recorded.</em></td></tr>';
                return;
            }
            body.innerHTML = rows.map(function (r) {
                var ipAttr = escapeHtml(r.ip || '');

                // Short attack-type label, color-coded by category
                var atk = String(r.event || '').replace(/^WAF_/, '');
                var atkClass = ({
                    'SQL_INJECTION':   'sids-pill-red',
                    'XSS':             'sids-pill-red',
                    'PATH_TRAVERSAL':  'sids-pill-red',
                    'STREAM_WRAPPERS': 'sids-pill-red',
                    'LFI':             'sids-pill-red'
                })[atk] || 'sids-pill-yellow';

                // Truncate payload to 60 chars for the cell but keep full in tooltip
                var pay = r.payload || '';
                var payShort = pay.length > 60 ? pay.slice(0, 60) + '…' : pay;
                var payCell = pay
                    ? '<code class="sids-code" title="' + escapeHtml(pay) + '">' + escapeHtml(payShort) + '</code>'
                    : '<em>—</em>';

                var canBlockIp = r.ip
                    && r.ip !== '127.0.0.1' && r.ip !== '::1'
                    && r.ip.indexOf('192.168.') !== 0
                    && r.ip.indexOf('10.') !== 0
                    && r.ip.indexOf('172.21.') !== 0
                    && r.ip.indexOf('172.22.') !== 0
                    && r.ip.indexOf('172.16.') !== 0;

                var actions = '<div class="sids-fim-actions">'
                    + (canBlockIp
                        ? '<button class="sids-icon-btn sids-icon-danger" title="Block this attacker IP for 24h" data-sids-l0-block-ip="' + ipAttr + '">🚫</button>'
                        : '<span class="sids-icon-btn" title="Private/loopback IP — cannot block" style="opacity:0.3;cursor:not-allowed">🚫</span>')
                    + (r.ip
                        ? '<button class="sids-icon-btn" title="Show all threats from this IP" data-sids-threat-filter-ip="' + ipAttr + '">🔍</button>'
                        : '')
                    + (r.ip
                        ? '<button class="sids-icon-btn" title="Copy attacker IP" data-sids-fim-copy="' + ipAttr + '">📋</button>'
                        : '')
                    + (pay
                        ? '<button class="sids-icon-btn" title="Copy payload" data-sids-fim-copy="' + escapeHtml(pay) + '">📄</button>'
                        : '')
                    + '</div>';

                return '<tr data-sids-threat-row data-id="' + r.id + '" data-source="' + r.source + '">'
                    + '<td>' + r.time + '</td>'
                    + '<td><code class="sids-code">' + (ipAttr || '—') + '</code></td>'
                    + '<td><span class="sids-pill ' + atkClass + '">' + escapeHtml(atk) + '</span></td>'
                    + '<td>' + payCell + '</td>'
                    + '<td>' + actions + '</td>'
                    + '</tr>';
            }).join('');
        }).catch(function () {
            body.innerHTML = '<tr><td colspan="5"><em>Failed to load.</em></td></tr>';
        });
    }
    function refreshDeceptionLog() {
        var body = document.querySelector('[data-sids-deception-log] tbody');
        if (!body) { return; }
        // Switched from activity-feed (sids_logs filter — INBOUND only) to the
        // dedicated /c2-events endpoint which reads sids_deception_log directly
        // so both inbound and outbound rows appear here. Each row carries a
        // `direction` field computed by the endpoint.
        sidsFetch('c2-events?limit=50').then(function (data) {
            var rows = data.rows || [];
            if (!rows.length) {
                body.innerHTML = '<tr><td colspan="7"><em>No C2 events recorded yet.</em></td></tr>';
                return;
            }
            body.innerHTML = rows.map(function (r) {
                var ipRaw    = r.attacker_ip || '';
                var ipAttr   = escapeHtml(ipRaw);
                var hostAttr = escapeHtml(r.host || '');
                var fileAttr = escapeHtml(r.source_file || '');

                // Direction pill — derived from attacker_ip in the endpoint.
                // Inbound = a real attacker IP triggered a HOLD whose held
                //           webshell content contained a callback URL.
                // Outbound = WP-side code (core, plugin, theme) made an
                //            external HTTP call. Almost always legitimate;
                //            but worth seeing so the admin learns what
                //            "normal" looks like and can spot what isn't.
                var dirPill = (r.direction === 'inbound')
                    ? '<span class="sids-pill sids-pill-red">📥 INBOUND</span>'
                    : (r.direction === 'outbound')
                        ? '<span class="sids-pill sids-pill-green">📤 OUTBOUND</span>'
                        : '<span class="sids-pill sids-pill-gray">?</span>';

                var eventClass = (r.direction === 'inbound')  ? 'sids-pill-red'
                              : (r.direction === 'outbound') ? 'sids-pill-green'
                              :                                 'sids-pill-gray';
                var eventLabel = (r.direction === 'inbound')
                    ? 'Webshell call-home'
                    : (r.direction === 'outbound'
                        ? 'Site outbound call'
                        : 'Unknown');

                // Block IP — refuse for private/intra-stack/internal.
                var canBlockIp = ipRaw
                    && ipRaw !== 'internal'
                    && ipRaw !== '127.0.0.1' && ipRaw !== '::1'
                    && ipRaw.indexOf('192.168.') !== 0
                    && ipRaw.indexOf('10.') !== 0
                    && ipRaw.indexOf('172.21.') !== 0
                    && ipRaw.indexOf('172.22.') !== 0
                    && ipRaw.indexOf('172.16.') !== 0;

                var actions = '<div class="sids-fim-actions">'
                    + (r.host
                        ? '<button class="sids-icon-btn sids-icon-danger" title="Block this C2 host (' + hostAttr + ')" data-sids-c2-block="' + hostAttr + '">🌐</button>'
                        : '')
                    + (canBlockIp
                        ? '<button class="sids-icon-btn sids-icon-danger" title="Block the attacker IP for 24h" data-sids-l0-block-ip="' + ipAttr + '">🚫</button>'
                        : '<span class="sids-icon-btn" style="opacity:0.3;cursor:not-allowed" title="Our server / private IP — cannot block">🚫</span>')
                    + (r.source_file
                        ? '<button class="sids-icon-btn" title="Open the source file in XAI Forensics" data-sids-fim-inspect="' + fileAttr + '">🔬</button>'
                        : '')
                    + (r.host
                        ? '<button class="sids-icon-btn" title="Copy C2 host" data-sids-fim-copy="' + hostAttr + '">📋</button>'
                        : (ipRaw
                            ? '<button class="sids-icon-btn" title="Copy source IP" data-sids-fim-copy="' + ipAttr + '">📋</button>'
                            : ''))
                    + '</div>';

                // Source IP rendered as-is — outbound rows hold the real
                // server IP (≥1.1.13); legacy rows that still store the
                // sentinel string "internal" are shown as-is too.
                var ipDisplay = ipAttr
                    ? '<code class="sids-code">' + ipAttr + '</code>'
                    : '<em>—</em>';

                return '<tr data-c2-event-id="' + r.id + '">'
                    + '<td>' + escapeHtml(r.time || '') + '</td>'
                    + '<td>' + dirPill + '</td>'
                    + '<td>' + ipDisplay + '</td>'
                    + '<td><span class="sids-pill ' + eventClass + '">' + eventLabel + '</span></td>'
                    + '<td>' + (hostAttr ? '<code class="sids-code">' + hostAttr + '</code>' : '<em>—</em>') + '</td>'
                    + '<td>' + (fileAttr ? '<code class="sids-code" title="' + fileAttr + '">' + escapeHtml(basename(r.source_file)) + '</code>' : '<em>—</em>') + '</td>'
                    + '<td>' + actions + '</td>'
                    + '</tr>';
            }).join('');
        }).catch(function () {
            body.innerHTML = '<tr><td colspan="7"><em>Failed to load.</em></td></tr>';
        });
    }
    function refreshImmutabilityLog() {
        var body = document.querySelector('[data-sids-immutability-log] tbody');
        if (!body) { return; }
        sidsFetch('activity-feed?category=immutability&limit=50').then(function (data) {
            var rows = data.rows || [];
            if (!rows.length) {
                body.innerHTML = '<tr><td colspan="5"><em>No immutability events.</em></td></tr>';
                return;
            }
            body.innerHTML = rows.map(function (r) {
                var pathAttr = escapeHtml(r.file || '');
                // Status pill: green ✓ for remediated, red ✗ for needs-action
                var statusPill = r.remediated === true
                    ? '<span class="sids-pill sids-pill-green">REMEDIATED ✓</span>'
                    : r.remediated === false
                        ? '<span class="sids-pill sids-pill-red">MANUAL ACTION ✗</span>'
                        : '<span class="sids-pill sids-pill-gray">—</span>';

                // Strip the redundant "auto-remediated ✓" / "MANUAL ACTION ✗"
                // suffix from the summary now that the Status column carries it.
                var summary = (r.summary || '').replace(/ — (auto-remediated ✓|MANUAL ACTION REQUIRED ✗)$/, '');

                // Options: inspect the file, re-scan it, copy the path.
                var actions = '<div class="sids-fim-actions">'
                    + (r.file
                        ? '<button class="sids-icon-btn" title="Open in XAI Forensics Lab" data-sids-fim-inspect="' + pathAttr + '">🔬</button>'
                        + '<button class="sids-icon-btn" title="Re-scan this file (FIM + ML + LLM)" data-sids-fim-rescan="' + pathAttr + '">🎯</button>'
                        + '<button class="sids-icon-btn" title="Copy full path to clipboard" data-sids-fim-copy="' + pathAttr + '">📋</button>'
                        : '<em class="sids-no-actions">no path</em>')
                    + '</div>';

                return '<tr data-sids-threat-row data-id="' + r.id + '" data-source="' + r.source + '">'
                    + '<td>' + r.time + '</td>'
                    + '<td><code class="sids-code">' + escapeHtml(r.event) + '</code></td>'
                    + '<td>' + statusPill + '</td>'
                    + '<td>' + escapeHtml(summary) + '</td>'
                    + '<td>' + actions + '</td>'
                    + '</tr>';
            }).join('');
        }).catch(function () {});
    }
    function refreshUploadLog() {
        var body = document.querySelector('[data-sids-upload-log] tbody');
        if (!body) { return; }
        sidsFetch('activity-feed?category=upload&limit=50').then(function (data) {
            var rows = data.rows || [];
            if (!rows.length) {
                body.innerHTML = '<tr><td colspan="5"><em>No upload blocks recorded.</em></td></tr>';
                return;
            }
            body.innerHTML = rows.map(function (r) {
                var ipAttr   = escapeHtml(r.ip || '');
                var fileAttr = escapeHtml(r.file || '');

                // Block-reason pill: color by event severity / origin
                var reasonClass = ({
                    'MAGIC_BYTE_SPOOFING':        'sids-pill-red',
                    'PHP_UPLOAD_BLOCKED':         'sids-pill-red',
                    'MAGIKA_DETECTED_EXECUTABLE': 'sids-pill-red',
                    'MIME_NOT_ALLOWED':           'sids-pill-yellow'
                })[r.event] || 'sids-pill-gray';
                // Short human label
                var reasonLabel = ({
                    'MAGIC_BYTE_SPOOFING':        'PHP SHEBANG',
                    'PHP_UPLOAD_BLOCKED':         'PHP EXTENSION',
                    'MAGIKA_DETECTED_EXECUTABLE': 'MAGIKA: EXECUTABLE',
                    'MIME_NOT_ALLOWED':           'MIME NOT ALLOWED'
                })[r.event] || r.event;

                // Block IP guard — refuse to offer the button for private/intra-stack IPs
                var canBlockIp = r.ip
                    && r.ip !== '127.0.0.1' && r.ip !== '::1' && r.ip !== ''
                    && r.ip.indexOf('192.168.') !== 0
                    && r.ip.indexOf('10.') !== 0
                    && r.ip.indexOf('172.21.') !== 0
                    && r.ip.indexOf('172.22.') !== 0
                    && r.ip.indexOf('172.16.') !== 0;

                var actions = '<div class="sids-fim-actions">'
                    + (canBlockIp
                        ? '<button class="sids-icon-btn sids-icon-danger" title="Block this attacker IP for 24h" data-sids-l0-block-ip="' + ipAttr + '">🚫</button>'
                        : '<span class="sids-icon-btn" title="Private/loopback IP — cannot block (would self-DOS)" style="opacity:0.3;cursor:not-allowed">🚫</span>')
                    + (r.ip
                        ? '<button class="sids-icon-btn" title="Copy attacker IP" data-sids-fim-copy="' + ipAttr + '">📋</button>'
                        : '')
                    + (r.file
                        ? '<button class="sids-icon-btn" title="Copy attempted filename" data-sids-fim-copy="' + fileAttr + '">📄</button>'
                        : '')
                    + '</div>';

                return '<tr data-sids-threat-row data-id="' + r.id + '" data-source="' + r.source + '">'
                    + '<td>' + r.time + '</td>'
                    + '<td><code class="sids-code">' + (ipAttr || '—') + '</code></td>'
                    + '<td><span class="sids-pill ' + reasonClass + '">' + reasonLabel + '</span></td>'
                    + '<td><code class="sids-code">' + (fileAttr || '—') + '</code></td>'
                    + '<td>' + actions + '</td>'
                    + '</tr>';
            }).join('');
        }).catch(function () {});
    }

    function refreshFimBaseline() {
        var host = document.querySelector('[data-sids-fim]');
        if (!host) { return; }
        var search = host.querySelector('[data-sids-fim-search]');
        var body   = host.querySelector('[data-sids-fim-body]');
        var totalEl = host.querySelector('[data-sids-fim-total]');
        var qs = new URLSearchParams({ limit: 200, offset: 0 });
        if (search && search.value.trim() !== '') { qs.set('search', search.value.trim()); }
        sidsFetch('fim-baseline?' + qs.toString()).then(function (data) {
            if (totalEl) {
                var label = (data.total || 0) + ' files monitored';
                if (data.mismatched) {
                    label += ' · ' + data.mismatched + ' with drift';
                }
                if (data.recently_modified_clean) {
                    label += ' · ' + data.recently_modified_clean + ' recently edited (cleared)';
                }
                totalEl.textContent = label;
            }
            if (!body) { return; }
            if (!data.rows || !data.rows.length) {
                body.innerHTML = '<tr><td colspan="6"><em>Baseline empty — run an FIM scan.</em></td></tr>';
                return;
            }
            body.innerHTML = data.rows.map(function (r) {
                // Map server-derived drift_severity → pill class.
                var pillClass = ({
                    good:   'sids-pill-green',
                    warn:   'sids-pill-yellow',
                    severe: 'sids-pill-red'
                })[r.drift_severity] || 'sids-pill-gray';
                var statusCell = '<span class="sids-pill ' + pillClass + '">' + escapeHtml(r.drift_label || 'CLEAN') + '</span>';
                if (r.drift_time) {
                    statusCell += ' <span class="sids-fim-drift-time">' + escapeHtml(r.drift_time) + '</span>';
                }

                // Options column: row-level actions. Accept button is only
                // shown for drifted rows (clean rows have nothing to accept).
                var path = r.file_path;
                var pathAttr = escapeHtml(path);
                var actions = '<div class="sids-fim-actions">'
                    + '<button class="sids-icon-btn" title="Open in XAI Forensics Lab" data-sids-fim-inspect="' + pathAttr + '">🔬</button>'
                    + '<button class="sids-icon-btn" title="Re-scan this file (FIM + ML + LLM)" data-sids-fim-rescan="' + pathAttr + '">🎯</button>'
                    + (r.drift_rank > 0
                        ? '<button class="sids-icon-btn sids-icon-accept" title="Accept the current content as new baseline" data-sids-fim-accept="' + pathAttr + '">✓</button>'
                        : '')
                    + '<button class="sids-icon-btn" title="Copy full path to clipboard" data-sids-fim-copy="' + pathAttr + '">📋</button>'
                    + '</div>';

                // Show parent dir + filename so files with the same name
                // (e.g. several `functions.php` from different themes/plugins)
                // can be told apart at a glance. Full path stays in the title
                // tooltip and is still data-sort'd as the canonical value.
                var tp = tailPathParts(path, 1);
                var fileCell = '<code class="sids-code" title="' + pathAttr + '">'
                    + (tp.dir ? '<span class="sids-path-dir">' + escapeHtml(tp.dir) + '/</span>' : '')
                    + '<span class="sids-path-file">' + escapeHtml(tp.file) + '</span>'
                    + '</code>';
                var lastMod = r.last_modified || '';
                var lastModCell = lastMod
                    ? '<span title="On-disk modification time (filemtime)">' + escapeHtml(lastMod) + '</span>'
                    : '<em class="sids-muted">—</em>';
                return '<tr>'
                    + '<td data-sort="' + pathAttr + '">' + fileCell + '</td>'
                    + '<td><code class="sids-code">' + escapeHtml(String(r.expected_hash).slice(0, 16)) + '…</code></td>'
                    + '<td>' + escapeHtml(r.last_checked || '—') + '</td>'
                    + '<td data-sort="' + escapeHtml(lastMod) + '">' + lastModCell + '</td>'
                    + '<td data-sort="' + (r.drift_rank || 0) + '">' + statusCell + '</td>'
                    + '<td>' + actions + '</td>'
                    + '</tr>';
            }).join('');
        }).catch(function () {
            if (body) { body.innerHTML = '<tr><td colspan="6"><em>Failed to load.</em></td></tr>'; }
        });
    }

    /* Event-delegated handlers for the FIM Options column.
       Bound once at document level — covers re-renders by refreshFimBaseline. */
    document.addEventListener('click', function (e) {
        // Threats table — open the forensics drawer for this row.
        var drawerBtn = e.target.closest('[data-sids-threat-drawer]');
        if (drawerBtn) {
            e.preventDefault();
            var id     = drawerBtn.getAttribute('data-sids-threat-drawer');
            var source = drawerBtn.getAttribute('data-source') || 'layer0';
            if (typeof openDrawer === 'function' && id) { openDrawer(id, source); }
            return;
        }

        // Threats table — set the IP filter chip from any per-row action.
        var ipFilterBtn = e.target.closest('[data-sids-threat-filter-ip]');
        if (ipFilterBtn) {
            e.preventDefault();
            var ip = ipFilterBtn.getAttribute('data-sids-threat-filter-ip');
            // Navigate to Threats tab with the IP pre-filtered. If the tab is
            // already visible the URL change still triggers our filter sync.
            var url = new URL(window.location.href);
            url.searchParams.set('page', 'smart-ids');
            url.searchParams.set('tab', 'threats');
            url.searchParams.set('ip', ip);
            window.location.href = url.toString();
            return;
        }

        // Brute Force Jail — release an IP from the jail.
        var unblockBtn = e.target.closest('[data-sids-bf-unblock]');
        if (unblockBtn) {
            e.preventDefault();
            var bfIp = unblockBtn.getAttribute('data-sids-bf-unblock');
            if (!window.confirm('Release ' + bfIp + ' from the brute-force jail?\n\nThe IP will be removed from sids_ip_blocks and can hit the site again immediately.')) {
                return;
            }
            unblockBtn.disabled = true;
            sidsPostJson('ip-unblock', { ip: bfIp }).then(function (res) {
                if (res.ok && res.body.status === 'ok') {
                    // Row will disappear on the next refresh tick (5s default).
                    var row = unblockBtn.closest('tr');
                    if (row) {
                        row.style.transition = 'opacity 0.4s ease';
                        row.style.opacity = '0.25';
                    }
                    setTimeout(function () { refreshBruteForceJail(); }, 600);
                } else {
                    window.alert('Unblock failed: ' + (res.body && res.body.message || res.code));
                    unblockBtn.disabled = false;
                }
            });
            return;
        }

        // Layer 0 hold queue — block attacker IP (manual).
        var ipBtn = e.target.closest('[data-sids-l0-block-ip]');
        if (ipBtn) {
            e.preventDefault();
            var ip = ipBtn.getAttribute('data-sids-l0-block-ip');
            if (!window.confirm('Block ' + ip + ' for 24 hours?\n\nThe IP will be added to sids_ip_blocks and all requests from it will get HTTP 403 until the lockout expires.')) {
                return;
            }
            ipBtn.disabled = true;
            sidsPostJson('ip-block', { ip: ip, hours: 24, reason: 'L0_hold_admin_block' }).then(function (res) {
                if (res.ok && res.body.status === 'ok') {
                    ipBtn.textContent = '✓';
                    ipBtn.title = 'Blocked until ' + res.body.until;
                    ipBtn.classList.remove('sids-icon-danger');
                    ipBtn.classList.add('sids-icon-accept');
                } else {
                    window.alert('Block failed: ' + (res.body && res.body.message || res.code));
                    ipBtn.disabled = false;
                }
            });
            return;
        }

        var btn = e.target.closest('[data-sids-fim-inspect],[data-sids-fim-rescan],[data-sids-fim-accept],[data-sids-fim-copy]');
        if (!btn) { return; }
        e.preventDefault();

        if (btn.hasAttribute('data-sids-fim-inspect')) {
            var path = btn.getAttribute('data-sids-fim-inspect');
            btn.disabled = true;
            sidsPostJson('fim-inspect', { file_path: path }).then(function (res) {
                if (res.ok && res.body.forensics_url) {
                    window.location.href = res.body.forensics_url;
                } else {
                    window.alert('Failed: ' + (res.body && res.body.message || res.code));
                    btn.disabled = false;
                }
            });
            return;
        }

        if (btn.hasAttribute('data-sids-fim-rescan')) {
            var p = btn.getAttribute('data-sids-fim-rescan');
            // Navigate to the dashboard and pre-fill the targeted-scan picker,
            // then trigger the scan.
            var dash = window.location.href.split('&tab=')[0].split('?tab=')[0];
            // If we're already on dashboard with picker available, just trigger.
            var pathInp = document.querySelector('[data-sids-targeted-path]');
            var select  = document.getElementById('sids-scan-type');
            var runBtn  = document.getElementById('sids-run-scan');
            if (pathInp && select && runBtn) {
                select.value = 'targeted_scan';
                select.dispatchEvent(new Event('change'));
                pathInp.value = p;
                pathInp.scrollIntoView({ behavior: 'smooth', block: 'center' });
                runBtn.click();
                return;
            }
            // Otherwise, hop to the dashboard with the path encoded so a
            // small bootstrap script can pick it up there.
            window.location.href = dash + (dash.indexOf('?') === -1 ? '?' : '&')
                + 'tab=overview&sids_prefill_scan=' + encodeURIComponent(p);
            return;
        }

        if (btn.hasAttribute('data-sids-fim-accept')) {
            var f = btn.getAttribute('data-sids-fim-accept');
            if (!window.confirm('Accept ' + f + ' as the new baseline?\n\nThe current file content becomes the trusted hash. Future scans will no longer flag this file unless it changes again.')) {
                return;
            }
            btn.disabled = true;
            sidsPostJson('fim-accept', { file_path: f }).then(function (res) {
                if (res.ok && res.body.status === 'ok') {
                    btn.disabled = false;
                    refreshFimBaseline();
                } else {
                    window.alert('Failed: ' + (res.body && res.body.message || res.code));
                    btn.disabled = false;
                }
            });
            return;
        }

        if (btn.hasAttribute('data-sids-fim-copy')) {
            var v = btn.getAttribute('data-sids-fim-copy');
            (navigator.clipboard && navigator.clipboard.writeText
                ? navigator.clipboard.writeText(v)
                : Promise.reject()
            ).then(function () {
                var orig = btn.textContent;
                btn.textContent = '✓';
                setTimeout(function () { btn.textContent = orig; }, 900);
            }).catch(function () {
                // Fallback for browsers without clipboard API
                window.prompt('Copy this path:', v);
            });
        }
    });

    // Pick up an auto-prefilled targeted scan from URL (?sids_prefill_scan=…),
    // populate the picker, and run it. Fires after DOMContentLoaded once.
    document.addEventListener('DOMContentLoaded', function () {
        var qs = new URLSearchParams(window.location.search);
        var prefill = qs.get('sids_prefill_scan');
        if (!prefill) { return; }
        // Wait a tick for initActionCenter to bind the change listener.
        setTimeout(function () {
            var select  = document.getElementById('sids-scan-type');
            var pathInp = document.querySelector('[data-sids-targeted-path]');
            var runBtn  = document.getElementById('sids-run-scan');
            if (!(select && pathInp && runBtn)) { return; }
            select.value = 'targeted_scan';
            select.dispatchEvent(new Event('change'));
            pathInp.value = prefill;
            pathInp.scrollIntoView({ behavior: 'smooth', block: 'center' });
            runBtn.click();
        }, 200);
    });
    function initFimSearch() {
        var host = document.querySelector('[data-sids-fim]');
        if (!host) { return; }
        var search = host.querySelector('[data-sids-fim-search]');
        if (!search) { return; }
        var deb;
        search.addEventListener('input', function () {
            clearTimeout(deb);
            deb = setTimeout(refreshFimBaseline, 300);
        });
    }

    function refreshBruteForceJail() {
        var body = document.querySelector('[data-sids-bf-jail] tbody');
        if (!body) { return; }
        sidsFetch('brute-force-jail').then(function (data) {
            if (!data.rows || !data.rows.length) {
                body.innerHTML = '<tr><td colspan="5"><em>No IPs locked out.</em></td></tr>';
                return;
            }
            body.innerHTML = data.rows.map(function (r) {
                var ttl = r.active ? formatTTL(r.ttl_seconds) : 'expired';
                var ipAttr = escapeHtml(r.ip || '');
                var actions = '<div class="sids-fim-actions">'
                    + '<button class="sids-icon-btn sids-icon-accept" title="Release this IP from jail" data-sids-bf-unblock="' + ipAttr + '">🔓</button>'
                    + '<button class="sids-icon-btn" title="Copy IP to clipboard" data-sids-fim-copy="' + ipAttr + '">📋</button>'
                    + '</div>';
                return '<tr class="' + (r.active ? 'sids-bf-active' : 'sids-bf-expired') + '">'
                    + '<td><code class="sids-code">' + ipAttr + '</code></td>'
                    + '<td>' + r.failed_attempts + '</td>'
                    + '<td>' + escapeHtml(r.lockout_time || '') + ' UTC</td>'
                    + '<td>' + ttl + '</td>'
                    + '<td>' + actions + '</td>'
                    + '</tr>';
            }).join('');
        }).catch(function () {});
    }
    function formatTTL(sec) {
        if (sec <= 0) { return 'expired'; }
        if (sec < 60) { return sec + 's'; }
        if (sec < 3600) { return Math.round(sec / 60) + 'm'; }
        if (sec < 86400) { return Math.round(sec / 3600) + 'h'; }
        return Math.round(sec / 86400) + 'd';
    }

    function refreshTrapsStatus() {
        var host = document.querySelector('[data-sids-traps]');
        if (!host) { return; }
        sidsFetch('traps-status').then(function (data) {
            var h = data.honey_token || {};
            var honeyPill = host.querySelector('[data-sids-honey-pill]');
            var honeyName = host.querySelector('[data-sids-honey-filename]');
            var honeyLast = host.querySelector('[data-sids-honey-last]');
            var honeyCnt  = host.querySelector('[data-sids-honey-count]');

            if (honeyPill) {
                honeyPill.className = 'sids-pill ' + (h.armed ? 'sids-pill-green' : 'sids-pill-red');
                honeyPill.textContent = h.armed ? '✓ ARMED' : '✗ DISARMED';
            }
            if (honeyName) {
                honeyName.textContent = h.filename || '— not deployed —';
                honeyName.setAttribute('data-filename', h.filename || '');
            }
            if (honeyLast) {
                if (!h.last_hit) {
                    honeyLast.innerHTML = '<em class="sids-muted">never — nobody has found it yet</em>';
                } else {
                    honeyLast.innerHTML = escapeHtml(h.last_hit) + ' <span class="sids-muted">(' + escapeHtml(timeAgo(h.last_hit)) + ')</span>';
                }
            }
            if (honeyCnt) {
                var n = h.hit_count || 0;
                honeyCnt.textContent = n;
                // Color the hero number: green when zero (no attackers yet),
                // red when ≥1 (real catches recorded).
                honeyCnt.className = 'sids-trap-hero-num ' + (n > 0 ? 'sids-hero-bad' : 'sids-hero-zero');
            }

            var canaryList = host.querySelector('[data-sids-canary-list]');
            var canaryPill = host.querySelector('[data-sids-canary-pill]');
            var canary = data.canary || [];
            if (canaryPill) {
                var allPresent = canary.every(function (c) { return c.present; });
                var anyPresent = canary.some(function (c) { return c.present; });
                canaryPill.className = 'sids-pill ' + (allPresent ? 'sids-pill-green' : (anyPresent ? 'sids-pill-yellow' : 'sids-pill-red'));
                canaryPill.textContent = allPresent ? '✓ DEPLOYED' : (anyPresent ? '⚠ PARTIAL' : '✗ NONE');
            }
            if (canaryList) {
                canaryList.innerHTML = canary.map(function (c) {
                    var dot   = c.present ? 'green' : 'red';
                    var icon  = c.present ? '✓' : '✗';
                    var sizeKb = c.present ? (c.size < 1024 ? c.size + ' B' : (c.size / 1024).toFixed(1) + ' KB') : '';
                    var detail = c.present
                        ? sizeKb + ' · deployed ' + escapeHtml(timeAgo(c.mtime))
                        : '<span class="sids-canary-missing">file missing — trap not active</span>';
                    return '<li>'
                        + '<span class="sids-canary-status sids-canary-' + dot + '">' + icon + '</span>'
                        + '<code class="sids-code">' + escapeHtml(c.name) + '</code>'
                        + '<span class="sids-canary-detail">' + detail + '</span>'
                        + '</li>';
                }).join('');
            }
        }).catch(function () {});
    }

    // Helper: convert a UTC datetime string to "5m / 2h / 3d ago".
    function timeAgo(utcString) {
        if (!utcString) { return ''; }
        // Append 'Z' so JS treats it as UTC (server returns "YYYY-MM-DD HH:MM:SS").
        var ts = Date.parse(String(utcString).replace(' ', 'T') + 'Z');
        if (!ts) { return ''; }
        var sec = Math.max(0, Math.round((Date.now() - ts) / 1000));
        if (sec < 60)     { return 'just now'; }
        if (sec < 3600)   { return Math.round(sec / 60)   + 'm ago'; }
        if (sec < 86400)  { return Math.round(sec / 3600) + 'h ago'; }
        return Math.round(sec / 86400) + 'd ago';
    }

    // Honey-token "Copy filename" button → write to clipboard.
    document.addEventListener('click', function (e) {
        var btn = e.target.closest('[data-sids-honey-copy]');
        if (!btn) { return; }
        e.preventDefault();
        var card = btn.closest('[data-sids-honey-card]');
        var el   = card && card.querySelector('[data-sids-honey-filename]');
        var name = el ? (el.getAttribute('data-filename') || el.textContent || '') : '';
        if (!name || name === '— not deployed —') { return; }
        if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(name).then(function () {
                btn.textContent = '✓';
                setTimeout(function () { btn.textContent = '📋'; }, 1200);
            });
        }
    });

    function refreshXaiLab() {
        var body = document.querySelector('[data-sids-xai-lab] tbody');
        if (!body) { return; }
        sidsFetch('xai-lab?limit=50').then(function (data) {
            if (!data.rows || !data.rows.length) {
                body.innerHTML = '<tr><td colspan="8"><em>No decisions rendered yet.</em></td></tr>';
                return;
            }
            body.innerHTML = data.rows.map(function (r) {
                var pathAttr  = escapeHtml(r.file || '');
                var ipAttr    = escapeHtml(r.ip || '');

                // Status pill — color by what the engine actually did.
                var st = String(r.status || '').toLowerCase();
                var statusInfo = (st.indexOf('block') !== -1)         ? { cls: 'sids-pill-red',    label: 'BLOCKED' }
                              : (st === 'protected_alert')             ? { cls: 'sids-pill-cyan',   label: 'PROTECTED' }
                              : (st === 'manual_scan')                 ? { cls: 'sids-pill-gray',   label: 'MANUAL SCAN' }
                              : (st.indexOf('llm_confirmed_benign') !== -1
                                  || st.indexOf('llm_confirmed') !== -1) ? { cls: 'sids-pill-green', label: 'RELEASED' }
                              : (st.indexOf('quarantin') !== -1)       ? { cls: 'sids-pill-yellow', label: 'QUARANTINED' }
                              : { cls: 'sids-pill-gray', label: r.status || '—' };

                // Mean pill — color by the locked decision rule's threshold.
                var meanClass = r.mean >= 0.85 ? 'sids-mean-block'
                             : r.mean >= 0.60 ? 'sids-mean-warn'
                             : 'sids-mean-pass';

                // Private/loopback guard
                var canBlockIp = r.ip
                    && r.ip !== '127.0.0.1' && r.ip !== '::1' && r.ip !== ''
                    && r.ip.indexOf('192.168.') !== 0
                    && r.ip.indexOf('10.') !== 0
                    && r.ip.indexOf('172.21.') !== 0
                    && r.ip.indexOf('172.22.') !== 0
                    && r.ip.indexOf('172.16.') !== 0;

                var actions = '<div class="sids-fim-actions">'
                    // Open in XAI Forensics Lab (the row's primary purpose)
                    + '<a class="sids-icon-btn" title="Open full XAI Forensics report" href="' + escapeHtml(r.forensics_url) + '">🔬</a>'
                    // Re-scan via Targeted File Scan
                    + (r.file
                        ? '<button class="sids-icon-btn" title="Re-scan this file (FIM + ML + LLM)" data-sids-fim-rescan="' + pathAttr + '">🎯</button>'
                        : '')
                    // Block the attacker IP, if there is one and it isn\'t private
                    + (canBlockIp
                        ? '<button class="sids-icon-btn sids-icon-danger" title="Block this IP for 24h" data-sids-l0-block-ip="' + ipAttr + '">🚫</button>'
                        : '')
                    // Copy full path to clipboard
                    + (r.file
                        ? '<button class="sids-icon-btn" title="Copy full path" data-sids-fim-copy="' + pathAttr + '">📋</button>'
                        : '')
                    + '</div>';

                // Show parent dir + filename so multiple files with the same
                // basename (e.g. several index.php) are distinguishable.
                var tp = tailPathParts(r.file || '', 1);
                var fileCell = '<code class="sids-code" title="' + pathAttr + '">'
                    + (tp.dir ? '<span class="sids-path-dir">' + escapeHtml(tp.dir) + '/</span>' : '')
                    + '<span class="sids-path-file">' + escapeHtml(tp.file || r.basename || '') + '</span>'
                    + '</code>';

                return '<tr data-sids-threat-row data-id="' + r.id + '" data-source="blocklist">'
                    + '<td>' + r.created_at + '</td>'
                    + '<td data-sort="' + pathAttr + '">' + fileCell + '</td>'
                    + '<td><span class="sids-pill ' + statusInfo.cls + '">' + escapeHtml(statusInfo.label) + '</span></td>'
                    + '<td>' + r.rf.toFixed(4) + '</td>'
                    + '<td>' + r.ng.toFixed(4) + '</td>'
                    + '<td class="' + meanClass + '">' + r.mean.toFixed(4) + '</td>'
                    + '<td><code class="sids-code">' + escapeHtml(r.decision || '') + '</code></td>'
                    + '<td>' + actions + '</td>'
                    + '</tr>';
            }).join('');
        }).catch(function () {});
    }
    // initXaiRowClicks is a no-op now that the 🔬 button replaces row clicks.
    function initXaiRowClicks() {}

    function refreshMlTelemetry() {
        var host = document.querySelector('[data-sids-ml-telemetry]');
        if (!host) { return; }
        sidsFetch('health-strip').then(function (data) {
            var get = function (k) { return host.querySelector('[data-key="' + k + '"]'); };
            if (get('status'))       { get('status').textContent       = data.ml ? data.ml.detail : '—'; }
            if (get('whitelist'))    { get('whitelist').textContent    = 'see /test-ml for size'; }
            if (get('latency'))      { get('latency').textContent      = data.fim ? data.fim.detail : '—'; }
            if (get('llm_provider')) { get('llm_provider').textContent = data.llm ? data.llm.detail : '—'; }
        }).catch(function () {});
    }

    /* ---- Live PHP Traffic (Layer 2) -------------------------------------
       Inbound rows come from the flat traffic.log the Layer 0 prepend writes
       (every PHP request, incl. direct webshell hits); outbound rows are the
       site's own egress from the C2 table. Polled every 5s for a "live" feel,
       independent of the slower WP heartbeat, and pausable while reading. */
    var trafficState = { direction: '', paused: false, timer: null };

    function trafficVerdictPill(v) {
        var map = {
            pass:    ['sids-pill-gray',  'PASS'],
            scan:    ['sids-pill-yellow','SCAN'],
            held:    ['sids-pill-warn',  'HELD'],
            blocked: ['sids-pill-red',   'BLOCKED'],
            egress:  ['sids-pill-green', 'EGRESS']
        };
        var m = map[v] || ['sids-pill-gray', (v || '?').toUpperCase()];
        return '<span class="sids-pill ' + m[0] + '">' + m[1] + '</span>';
    }

    function refreshTrafficLog() {
        var body = document.querySelector('[data-sids-traffic-log] tbody');
        if (!body) { return; }
        var qs = 'traffic?limit=120' + (trafficState.direction ? '&direction=' + trafficState.direction : '');
        sidsFetch(qs).then(function (data) {
            var countEl = document.querySelector('[data-sids-traffic-count]');
            if (countEl) { countEl.textContent = (data.count || 0) ? '(' + data.count + ')' : ''; }
            var rows = data.rows || [];
            if (!rows.length) {
                body.innerHTML = '<tr><td colspan="8"><em>No PHP traffic recorded yet. Browse the site to populate this.</em></td></tr>';
                return;
            }
            body.innerHTML = rows.map(function (r) {
                var urlRaw  = r.url || '';
                var urlAttr = escapeHtml(urlRaw);
                var ipRaw   = r.ip || '';
                var ipAttr  = escapeHtml(ipRaw);
                var fileRaw = r.file || '';
                var fileAttr = escapeHtml(fileRaw);

                var dirPill = (r.direction === 'inbound')
                    ? '<span class="sids-pill sids-pill-red">📥 IN</span>'
                    : '<span class="sids-pill sids-pill-green">📤 OUT</span>';

                var urlShort = urlRaw.length > 60 ? urlRaw.slice(0, 60) + '…' : urlRaw;

                var canBlockIp = ipRaw
                    && ipRaw !== 'internal'
                    && ipRaw !== '127.0.0.1' && ipRaw !== '::1'
                    && ipRaw.indexOf('192.168.') !== 0
                    && ipRaw.indexOf('10.') !== 0
                    && ipRaw.indexOf('172.16.') !== 0
                    && ipRaw.indexOf('172.21.') !== 0
                    && ipRaw.indexOf('172.22.') !== 0;

                var actions = '<div class="sids-fim-actions">'
                    + (urlRaw ? '<button class="sids-icon-btn" title="Copy the URL" data-sids-fim-copy="' + urlAttr + '">🔗</button>' : '')
                    + (r.direction === 'inbound' && fileRaw ? '<button class="sids-icon-btn" title="Open the PHP file in XAI Forensics" data-sids-fim-inspect="' + fileAttr + '">🔬</button>' : '')
                    + (canBlockIp ? '<button class="sids-icon-btn sids-icon-danger" title="Block this IP for 24h" data-sids-l0-block-ip="' + ipAttr + '">🚫</button>' : '')
                    + (ipRaw ? '<button class="sids-icon-btn" title="Copy IP" data-sids-fim-copy="' + ipAttr + '">📋</button>' : '')
                    + '</div>';

                return '<tr>'
                    + '<td>' + escapeHtml(r.time || '') + '</td>'
                    + '<td>' + dirPill + '</td>'
                    + '<td>' + (ipAttr ? '<code class="sids-code">' + ipAttr + '</code>' : '<em>—</em>') + '</td>'
                    + '<td>' + (r.http ? '<span class="sids-pill sids-pill-gray">' + escapeHtml(r.http) + '</span>' : '<em>—</em>') + '</td>'
                    + '<td><code class="sids-code" title="' + urlAttr + '">' + escapeHtml(urlShort) + '</code></td>'
                    + '<td>' + (fileRaw ? '<code class="sids-code" title="' + fileAttr + '">' + escapeHtml(basename(fileRaw)) + '</code>' : '<em>—</em>') + '</td>'
                    + '<td>' + trafficVerdictPill(r.verdict) + '</td>'
                    + '<td>' + actions + '</td>'
                    + '</tr>';
            }).join('');
        }).catch(function () {
            body.innerHTML = '<tr><td colspan="8"><em>Failed to load traffic.</em></td></tr>';
        });
    }

    function initTrafficToolbar() {
        var chipbar = document.querySelector('[data-sids-traffic-chipbar]');
        if (chipbar && !chipbar.dataset.sidsWired) {
            chipbar.dataset.sidsWired = '1';
            chipbar.addEventListener('click', function (e) {
                var chip = e.target.closest('[data-sids-traffic-dir]');
                if (!chip) { return; }
                e.preventDefault();
                trafficState.direction = chip.getAttribute('data-sids-traffic-dir');
                chipbar.querySelectorAll('.sids-chip').forEach(function (c) { c.classList.remove('sids-chip-active'); });
                chip.classList.add('sids-chip-active');
                refreshTrafficLog();
            });
        }
        var pause = document.querySelector('[data-sids-traffic-pause]');
        if (pause && !pause.dataset.sidsWired) {
            pause.dataset.sidsWired = '1';
            pause.addEventListener('click', function (e) {
                e.preventDefault();
                trafficState.paused = !trafficState.paused;
                pause.textContent = trafficState.paused ? '▶' : '⏸';
                pause.title = trafficState.paused ? 'Resume auto-refresh' : 'Pause auto-refresh';
                if (!trafficState.paused) { refreshTrafficLog(); }
            });
        }
        var refresh = document.querySelector('[data-sids-traffic-refresh]');
        if (refresh && !refresh.dataset.sidsWired) {
            refresh.dataset.sidsWired = '1';
            refresh.addEventListener('click', function (e) { e.preventDefault(); refreshTrafficLog(); });
        }
        // Live 5s poll, independent of the WP heartbeat. Only ticks when the
        // table is on-screen and not paused.
        if (!trafficState.timer) {
            trafficState.timer = setInterval(function () {
                if (trafficState.paused) { return; }
                if (!document.querySelector('[data-sids-traffic-log] tbody')) { return; }
                refreshTrafficLog();
            }, 5000);
        }
    }

    function initDefenseLayers() {
        refreshLayer0Status();
        refreshWafLog();
        refreshFimBaseline();
        refreshBruteForceJail();
        refreshTrapsStatus();
        refreshDeceptionLog();
        refreshImmutabilityLog();
        refreshUploadLog();
        refreshTrafficLog();
        initTrafficToolbar();
        refreshXaiLab();
        refreshMlTelemetry();
        initFimSearch();
        initXaiRowClicks();

        if (typeof jQuery !== 'undefined' && jQuery(document)) {
            jQuery(document).on('heartbeat-tick.smart-ids-layers', function () {
                refreshLayer0Status();
                refreshWafLog();
                refreshBruteForceJail();
                refreshTrapsStatus();
                refreshDeceptionLog();
                refreshImmutabilityLog();
                refreshUploadLog();
                refreshXaiLab();
                refreshMlTelemetry();
            });
        }
    }

    /* ================================================================
       10. Forensics page (XAI Lab) — radar + LLM panel + code viewer
       ================================================================ */
    var FORENSICS_RADAR = null;
    var FORENSICS_VIEW  = 'grouped';
    var FORENSICS_DATA  = null;

    function initForensics() {
        var wrap = document.querySelector('[data-sids-forensics]');
        if (!wrap) { return; }
        var id = parseInt(wrap.dataset.sidsForensics, 10);
        if (!id) { return; }

        loadForensicsDetail(id);

        // Radar view toggle
        document.querySelectorAll('[data-sids-radar-view]').forEach(function (btn) {
            btn.addEventListener('click', function () {
                document.querySelectorAll('[data-sids-radar-view]').forEach(function (b) { b.classList.remove('active'); });
                btn.classList.add('active');
                FORENSICS_VIEW = btn.dataset.sidsRadarView;
                if (FORENSICS_DATA) { renderForensicsRadar(FORENSICS_DATA); }
            });
        });

        // LLM re-run
        var rerun = document.querySelector('[data-sids-llm-rerun]');
        if (rerun) {
            rerun.addEventListener('click', function () {
                rerun.disabled = true;
                var panel = document.querySelector('[data-sids-forensics-llm]');
                if (panel) {
                    panel.innerHTML = '<div class="sids-llm-loading"><em>Re-running LLM…</em></div>';
                }
                fetch(REST_BASE + 'forensics-llm', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json', 'X-WP-Nonce': REST_NONCE },
                    credentials: 'same-origin',
                    body: JSON.stringify({ id: id })
                })
                .then(function (r) { return r.json(); })
                .then(function (data) {
                    if (panel) {
                        if (data.verdict) {
                            panel.innerHTML = renderLlmPanel({
                                cached: false,
                                verdict: data.verdict,
                                reason: data.reason,
                                logged_at: 'just now (' + data.latency_ms + 'ms)',
                                provider: data.provider,
                                model: data.model
                            });
                        } else {
                            panel.innerHTML = '<div class="sids-llm-fail">' + escapeHtml(data.message || 'LLM call failed') + '</div>';
                        }
                    }
                    rerun.disabled = false;
                })
                .catch(function (err) {
                    if (panel) { panel.innerHTML = '<div class="sids-llm-fail">' + escapeHtml(err.message) + '</div>'; }
                    rerun.disabled = false;
                });
            });
        }

        // ML re-run — refetches RF/NG scores and 58-feature vector,
        // updates radar + feature table + decision rule diagram in place.
        var mlRerun = document.querySelector('[data-sids-ml-rerun]');
        if (mlRerun) {
            mlRerun.addEventListener('click', function () {
                mlRerun.disabled = true;
                var resultEl = document.querySelector('[data-sids-ml-rerun-result]');
                if (resultEl) { resultEl.textContent = '⏳ Re-running ML…'; }

                fetch(REST_BASE + 'forensics-ml', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json', 'X-WP-Nonce': REST_NONCE },
                    credentials: 'same-origin',
                    body: JSON.stringify({ id: id })
                })
                .then(function (r) { return r.json(); })
                .then(function (data) {
                    if (data.status !== 'ok') {
                        if (resultEl) { resultEl.innerHTML = '<span class="sids-llm-fail">' + escapeHtml(data.message || 'ML re-run failed') + '</span>'; }
                        mlRerun.disabled = false;
                        return;
                    }
                    // Splice fresh numbers into FORENSICS_DATA + re-render visuals.
                    if (FORENSICS_DATA) {
                        FORENSICS_DATA.rf = data.rf;
                        FORENSICS_DATA.ng = data.ng;
                        if (data.features) { FORENSICS_DATA.features = data.features; }
                        renderForensicsRules(FORENSICS_DATA);
                        renderForensicsRadar(FORENSICS_DATA);
                        renderForensicsFeatureTable(FORENSICS_DATA);
                    }
                    if (resultEl) {
                        var delta = '';
                        if (typeof data.prev_rf === 'number') {
                            var drf = (data.rf - data.prev_rf).toFixed(3);
                            var dng = (data.ng - data.prev_ng).toFixed(3);
                            delta = ' (Δrf=' + (drf >= 0 ? '+' : '') + drf + ', Δng=' + (dng >= 0 ? '+' : '') + dng + ')';
                        }
                        resultEl.innerHTML = '<span style="color:var(--sids-cyan)">✓ ML re-ran in ' + data.latency_ms + 'ms · RF=' + data.rf.toFixed(3) + ' NG=' + data.ng.toFixed(3) + delta + '</span>';
                    }
                    mlRerun.disabled = false;
                })
                .catch(function (err) {
                    if (resultEl) { resultEl.innerHTML = '<span class="sids-llm-fail">' + escapeHtml(err.message) + '</span>'; }
                    mlRerun.disabled = false;
                });
            });
        }
    }

    function loadForensicsDetail(id) {
        sidsFetch('forensics-detail?id=' + encodeURIComponent(id)).then(function (data) {
            FORENSICS_DATA = data;
            renderForensicsHeader(data);
            renderForensicsRules(data);
            renderForensicsRadar(data);
            renderForensicsFeatureTable(data);
            renderForensicsLlm(data);
            renderForensicsCode(data);
        }).catch(function () {
            var hdr = document.querySelector('[data-sids-forensics-header]');
            if (hdr) { hdr.innerHTML = '<p class="sids-review-error">Failed to load forensic record.</p>'; }
        });
    }

    function renderForensicsHeader(data) {
        var b = data.blocklist || {};
        var host = document.querySelector('[data-sids-forensics-header]');
        if (!host) { return; }
        var routeBadge = b.decision ? '<code class="sids-code">' + escapeHtml(b.decision) + '</code>' : '—';
        host.innerHTML = ''
            + '<div class="sids-forensics-card">'
            +   '<div class="sids-forensics-row">'
            +     '<dl><dt>File</dt><dd><code class="sids-code">' + escapeHtml(b.file_path || '') + '</code></dd></dl>'
            +     '<dl><dt>SHA-256</dt><dd><code class="sids-code">' + escapeHtml(b.file_hash || '') + '</code></dd></dl>'
            +   '</div>'
            +   '<div class="sids-forensics-row">'
            +     '<dl><dt>Status</dt><dd><span class="sids-pill sids-pill-' + statePillFromStatus(b.status) + '">' + escapeHtml(b.status || '') + '</span></dd></dl>'
            +     '<dl><dt>RF / NG</dt><dd>' + Number(b.rf_score).toFixed(4) + ' / ' + Number(b.ng_score).toFixed(4) + ' (max ' + Number(b.max).toFixed(4) + ', gap ' + Number(b.gap).toFixed(4) + ')</dd></dl>'
            +     '<dl><dt>Decision route</dt><dd>' + routeBadge + '</dd></dl>'
            +     '<dl><dt>Source IP</dt><dd><code class="sids-code">' + escapeHtml(b.ip_address || '') + '</code></dd></dl>'
            +     '<dl><dt>Created</dt><dd>' + escapeHtml(b.created_at || '') + '</dd></dl>'
            +   '</div>'
            + '</div>';
    }

    function statePillFromStatus(s) {
        if (!s) { return 'gray'; }
        if (s.indexOf('block') !== -1) { return 'red'; }
        if (s.indexOf('quarantine') !== -1) { return 'yellow'; }
        if (s.indexOf('release') !== -1 || s === 'llm_confirmed_benign') { return 'green'; }
        return 'gray';
    }

    function renderForensicsRules(data) {
        var host = document.querySelector('[data-sids-forensics-rules]');
        if (!host || !data.decision_route) { return; }
        var rules = data.decision_route.rules || [];
        host.innerHTML = rules.map(function (r) {
            var cls = r.active ? 'sids-rule-active' : '';
            var marker = r.active ? '▶ ' : '   ';
            var arrowClass = r.arrow === 'BLOCK' ? 'sids-rule-block' : r.arrow === 'PASS + cache' ? 'sids-rule-pass' : 'sids-rule-quar';
            return '<tr class="' + cls + '"><th>' + escapeHtml(marker + r.label) + '</th><td class="' + arrowClass + '">→ ' + escapeHtml(r.arrow) + '</td></tr>';
        }).join('');
        var summary = document.querySelector('[data-sids-forensics-route-summary]');
        if (summary) { summary.textContent = data.decision_route.summary || ''; }
    }

    function renderForensicsRadar(data) {
        var canvas = document.querySelector('[data-sids-forensics-radar]');
        if (!canvas || typeof Chart === 'undefined') { return; }
        if (!data.features || Object.keys(data.features).length === 0) {
            canvas.style.display = 'none';
            return;
        }
        canvas.style.display = 'block';

        var labels, values, max;
        if (FORENSICS_VIEW === 'full') {
            labels = Object.keys(data.features);
            values = labels.map(function (k) { return Number(data.features[k]) || 0; });
            max = Math.max.apply(null, values.concat([1]));
        } else {
            var groups = data.feature_groups || {};
            labels = Object.keys(groups);
            values = labels.map(function (g) {
                var keys = Object.keys(groups[g] || {});
                if (keys.length === 0) { return 0; }
                var sum = keys.reduce(function (a, k) { return a + Math.abs(Number(groups[g][k]) || 0); }, 0);
                return sum / keys.length; // bucket mean
            });
            max = Math.max.apply(null, values.concat([1]));
        }

        var normalized = values.map(function (v) {
            if (max <= 0) { return 0; }
            return Math.min(1, v / max);
        });

        if (FORENSICS_RADAR) { FORENSICS_RADAR.destroy(); }
        FORENSICS_RADAR = new Chart(canvas.getContext('2d'), {
            type: 'radar',
            data: {
                labels: labels,
                datasets: [{
                    label: FORENSICS_VIEW === 'full' ? 'Feature value (normalized)' : 'Group mean (normalized)',
                    data: normalized,
                    backgroundColor: 'rgba(6,182,212,0.20)',
                    borderColor: '#06b6d4',
                    pointBackgroundColor: '#06b6d4',
                    pointBorderColor: '#0f172a',
                    pointRadius: 3,
                    borderWidth: 2
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                scales: {
                    r: {
                        suggestedMin: 0,
                        suggestedMax: 1,
                        ticks: { display: false },
                        angleLines: { color: '#1e293b' },
                        grid: { color: '#1e293b' },
                        pointLabels: {
                            color: '#94a3b8',
                            font: { size: FORENSICS_VIEW === 'full' ? 9 : 11, family: 'JetBrains Mono, monospace' }
                        }
                    }
                },
                plugins: {
                    legend: { display: false },
                    tooltip: {
                        callbacks: {
                            label: function (ctx) {
                                var rawIndex = ctx.dataIndex;
                                var raw = values[rawIndex];
                                return ctx.label + ': ' + (typeof raw === 'number' ? raw.toFixed(4) : raw);
                            }
                        }
                    }
                }
            }
        });
    }

    function renderForensicsFeatureTable(data) {
        var host = document.querySelector('[data-sids-forensics-features]');
        if (!host) { return; }
        if (data.ml_error) {
            host.innerHTML = '<p class="sids-review-error">ML engine error: ' + escapeHtml(data.ml_error) + '</p>';
            return;
        }
        if (!data.feature_groups || Object.keys(data.feature_groups).length === 0) {
            host.innerHTML = '<p><em>Feature vector unavailable. Re-quarantine the file or check ML engine status.</em></p>';
            return;
        }
        var groups = data.feature_groups;
        var html = '<table class="sids-feature-grid">';
        Object.keys(groups).forEach(function (g) {
            var keys = Object.keys(groups[g] || {});
            if (!keys.length) { return; }
            html += '<tr><th class="sids-feature-group">' + escapeHtml(g) + '</th><td>';
            html += keys.map(function (k) {
                return '<span class="sids-feature-chip">' + escapeHtml(k) + ' <strong>' + Number(groups[g][k]).toFixed(4) + '</strong></span>';
            }).join(' ');
            html += '</td></tr>';
        });
        html += '</table>';
        host.innerHTML = html;
    }

    function renderForensicsLlm(data) {
        var host = document.querySelector('[data-sids-forensics-llm]');
        if (!host) { return; }
        host.innerHTML = renderLlmPanel(data.llm || { cached: false });
    }
    function renderLlmPanel(llm) {
        if (!llm || (!llm.cached && !llm.verdict)) {
            return '<p><em>No LLM verdict on record. Click <strong>Re-run LLM</strong> to analyze.</em></p>';
        }
        var verdictClass = llm.verdict === 'malicious' ? 'sids-llm-malicious'
                         : llm.verdict === 'benign'    ? 'sids-llm-benign'
                         : llm.verdict === 'suspicious'? 'sids-llm-suspicious'
                         : 'sids-llm-uncertain';
        var meta = '';
        if (llm.logged_at) { meta += '<span>Logged: ' + escapeHtml(llm.logged_at) + '</span>'; }
        if (llm.provider)  { meta += '<span>Provider: ' + escapeHtml(llm.provider) + '</span>'; }
        if (llm.model)     { meta += '<span>Model: ' + escapeHtml(llm.model) + '</span>'; }
        return ''
            + '<div class="sids-llm-card ' + verdictClass + '">'
            +   '<div class="sids-llm-header">'
            +     '<span class="sids-llm-verdict">' + escapeHtml(String(llm.verdict).toUpperCase()) + '</span>'
            +     '<span class="sids-llm-meta">' + meta + '</span>'
            +   '</div>'
            +   '<div class="sids-llm-reason">' + escapeHtml(llm.reason || '(no reasoning recorded)') + '</div>'
            + '</div>';
    }

    function renderForensicsCode(data) {
        var host = document.querySelector('[data-sids-forensics-code]');
        if (!host) { return; }
        var c = data.content || {};
        if (!c.available) {
            host.innerHTML = '<p><em>File no longer on disk and no quarantine copy exists.</em></p>';
            return;
        }
        var lines = String(c.preview || '').split('\n');
        var rows  = lines.map(function (line, idx) {
            return '<tr><td class="sids-code-ln">' + (idx + 1) + '</td><td class="sids-code-line">' + tintPhp(line) + '</td></tr>';
        }).join('');
        var meta = '';
        if (c.size)      { meta += (c.size).toLocaleString() + ' bytes '; }
        if (c.lines)     { meta += '· ' + c.lines + ' lines '; }
        if (c.truncated) { meta += '· truncated to 50 KB'; }
        host.innerHTML = '<div class="sids-code-meta">' + escapeHtml(meta) + '</div>'
                      + '<table class="sids-code-table">' + rows + '</table>';
    }

    function tintPhp(s) {
        // Escape first, then apply very light tinting via class injection.
        var e = escapeHtml(s);
        // PHP open/close tags
        e = e.replace(/(&lt;\?php|\?&gt;)/g, '<span class="t-tag">$1</span>');
        // Strings (rough)
        e = e.replace(/(&#39;[^&]*?&#39;|&quot;[^&]*?&quot;)/g, '<span class="t-str">$1</span>');
        // Comments
        e = e.replace(/(\/\/[^\n]*|#[^\n]*)/g, '<span class="t-com">$1</span>');
        // Risky funcs
        e = e.replace(/\b(eval|assert|system|exec|shell_exec|passthru|base64_decode|gzuncompress|str_rot13|preg_replace|create_function|file_put_contents|call_user_func(?:_array)?|include(?:_once)?|require(?:_once)?)\b/g, '<span class="t-danger">$1</span>');
        // Variables
        e = e.replace(/(\$[A-Za-z_][A-Za-z0-9_]*)/g, '<span class="t-var">$1</span>');
        return e;
    }

    /* ================================================================
       C2 Surveillance — observed outbound callbacks, grouped by host.
       Layer 2 page only. Polls every 15s.
       ================================================================ */
    function sidsPostJson(path, body) {
        return fetch(REST_BASE + path, {
            method: 'POST',
            credentials: 'same-origin',
            headers: { 'Content-Type': 'application/json', 'X-WP-Nonce': REST_NONCE },
            body: JSON.stringify(body || {})
        }).then(function (r) {
            return r.json().then(function (j) { return { ok: r.ok, code: r.status, body: j }; });
        });
    }

    function fmtTime(t) {
        if (!t) { return '—'; }
        // server returns "YYYY-MM-DD HH:MM:SS" in UTC; show as-is with " UTC".
        return t + ' UTC';
    }

    function renderC2Row(row) {
        var statusPill = row.status === 'blocked'
            ? '<span class="sids-pill sids-pill-red">BLOCKED</span>'
            : '<span class="sids-pill sids-pill-yellow">OBSERVE</span>';
        var blockBtn = row.status === 'blocked'
            ? '<button class="button" data-sids-c2-unblock="' + escapeHtml(row.host) + '">Unblock</button>'
            : '<button class="button button-primary" data-sids-c2-block="' + escapeHtml(row.host) + '">Block</button>';

        // Direction pill — uses the SUM(CASE WHEN attacker_ip='internal')
        // counts computed in the REST handler. 'both' means the host has been
        // observed in both directions, which is unusual and worth flagging.
        var dirPill;
        if (row.direction === 'both') {
            dirPill = '<span class="sids-pill sids-pill-yellow" title="' + row.hits_inbound + ' inbound + ' + row.hits_outbound + ' outbound">⇆ BOTH</span>';
        } else if (row.direction === 'inbound') {
            dirPill = '<span class="sids-pill sids-pill-red" title="Extracted from a held webshell\'s content by Layer 0 — attacker-driven">📥 INBOUND</span>';
        } else {
            dirPill = '<span class="sids-pill sids-pill-green" title="Outbound call from WP-side code (wp_remote_*) — usually legitimate">📤 OUTBOUND</span>';
        }

        return '<tr data-c2-direction="' + escapeHtml(row.direction || '') + '">'
            + '<td><code class="sids-code">' + escapeHtml(row.host) + '</code></td>'
            + '<td>' + dirPill + '</td>'
            + '<td>' + (row.resolved_ip ? '<code class="sids-code">' + escapeHtml(row.resolved_ip) + '</code>' : '<em>unresolved</em>') + '</td>'
            + '<td>' + row.hits + '</td>'
            + '<td>' + row.file_count + '</td>'
            + '<td>' + fmtTime(row.last_seen) + '</td>'
            + '<td>' + statusPill + '</td>'
            + '<td class="sids-c2-actions">'
            +   '<button class="button" data-sids-c2-details="' + escapeHtml(row.host) + '">Show details</button> '
            +   blockBtn
            + '</td>'
            + '</tr>';
    }

    function loadC2Surveillance() {
        var table = document.querySelector('[data-sids-c2-surveillance]');
        if (!table) { return; }
        var tbody = table.querySelector('tbody');
        sidsFetch('c2-surveillance').then(function (data) {
            if (!data.rows || data.rows.length === 0) {
                tbody.innerHTML = '<tr><td colspan="7"><em>No C2 callbacks observed yet.</em></td></tr>';
                return;
            }
            tbody.innerHTML = data.rows.map(renderC2Row).join('');
        }).catch(function () {
            tbody.innerHTML = '<tr><td colspan="7" class="sids-review-error">Failed to load C2 surveillance.</td></tr>';
        });
    }

    function openC2Drawer(host) {
        var drawer  = document.querySelector('[data-sids-drawer]');
        var overlay = document.querySelector('[data-sids-drawer-overlay]');
        if (!drawer) { return; }
        drawer.hidden = false;
        overlay.hidden = false;
        drawer.setAttribute('aria-hidden', 'false');
        void drawer.offsetWidth;
        drawer.classList.add('open');
        overlay.classList.add('open');

        var body = drawer.querySelector('[data-sids-drawer-body]');
        var ev   = drawer.querySelector('[data-sids-drawer-event]');
        var meta = drawer.querySelector('[data-sids-drawer-meta]');
        body.innerHTML = '<div class="sids-drawer-loading"><em>Loading flow timeline…</em></div>';
        ev.textContent = '🌐 Host details';
        meta.textContent = host;

        sidsFetch('c2-surveillance/' + encodeURIComponent(host)).then(function (data) {
            var flows = data.flows || [];

            // Per-direction counts derived from the flow list.
            var inboundCount = 0, outboundCount = 0;
            flows.forEach(function (f) {
                if ((f.method === 'outbound') || (f.attacker_ip === 'internal')) {
                    outboundCount++;
                } else if (f.attacker_ip) {
                    inboundCount++;
                }
            });

            // Source-file & source-IP unique counts for the summary card.
            var sourceFiles = {};
            var sourceIps   = {};
            flows.forEach(function (f) {
                if (f.source_file) { sourceFiles[f.source_file] = 1; }
                if (f.attacker_ip)  { sourceIps[f.attacker_ip]   = 1; }
            });
            var fileCount = Object.keys(sourceFiles).length;
            var ipCount   = Object.keys(sourceIps).length;

            // ── Status / action row ──
            var statusPill = data.is_blocked
                ? '<span class="sids-pill sids-pill-red">BLOCKED</span>'
                : '<span class="sids-pill sids-pill-yellow">OBSERVED · not enforced</span>';
            var actionBtn = data.is_blocked
                ? '<button class="button" data-sids-c2-drawer-unblock="' + escapeHtml(data.host) + '">↩ Unblock this host</button>'
                : '<button class="button button-primary" data-sids-c2-drawer-block="' + escapeHtml(data.host) + '">🚫 Block this host</button>';

            // ── Stat tiles row ──
            var tiles = '<div class="sids-drawer-tiles">'
                + '<div class="sids-drawer-tile"><div class="sids-tile-num">' + flows.length + '</div><div class="sids-tile-label">Total flows</div></div>'
                + '<div class="sids-drawer-tile ' + (inboundCount  ? 'sids-tile-bad'  : '') + '"><div class="sids-tile-num">' + inboundCount  + '</div><div class="sids-tile-label">📥 Inbound</div></div>'
                + '<div class="sids-drawer-tile ' + (outboundCount ? 'sids-tile-ok'   : '') + '"><div class="sids-tile-num">' + outboundCount + '</div><div class="sids-tile-label">📤 Outbound</div></div>'
                + '<div class="sids-drawer-tile"><div class="sids-tile-num">' + fileCount + '</div><div class="sids-tile-label">Files</div></div>'
                + '<div class="sids-drawer-tile"><div class="sids-tile-num">' + ipCount + '</div><div class="sids-tile-label">Source IPs</div></div>'
                + '</div>';

            // ── Compact key facts (one line each) ──
            var resolvedHtml = data.resolved_ip
                ? '<code class="sids-code">' + escapeHtml(data.resolved_ip) + '</code>'
                : '<em class="sids-muted">unresolved</em>';
            var firstSeen = flows.length ? flows[flows.length - 1].ts : '—';
            var lastSeen  = flows.length ? flows[0].ts                : '—';
            var facts = '<dl class="sids-drawer-facts">'
                + '<dt>Host</dt>       <dd><code class="sids-code">' + escapeHtml(data.host) + '</code></dd>'
                + '<dt>Resolved IP</dt><dd>' + resolvedHtml + '</dd>'
                + '<dt>Status</dt>     <dd>' + statusPill + '</dd>'
                + '<dt>First seen</dt> <dd>' + escapeHtml(firstSeen) + '</dd>'
                + '<dt>Last seen</dt>  <dd>' + escapeHtml(lastSeen) + '</dd>'
                + '</dl>';

            // ── Flow timeline with filter chips ──
            var timelineHtml = '<h4>Flow timeline <span class="sids-section-sub">(' + flows.length + ' rows)</span></h4>';
            timelineHtml += '<div class="sids-drawer-filterbar" data-sids-c2-flow-filter>'
                + '<button class="sids-chip sids-chip-active" data-flow-filter="">All</button>'
                + '<button class="sids-chip" data-flow-filter="inbound">📥 Inbound</button>'
                + '<button class="sids-chip" data-flow-filter="outbound">📤 Outbound</button>'
                + '</div>';

            if (!flows.length) {
                timelineHtml += '<p><em>No flow records.</em></p>';
            } else {
                timelineHtml += '<table class="sids-drawer-table sids-drawer-flow-table"><thead><tr>'
                    + '<th>Time</th><th>Direction</th><th>Source IP</th><th>URL</th><th>Source file</th><th>Actions</th>'
                    + '</tr></thead><tbody>';
                flows.forEach(function (f) {
                    var isOutbound = (f.method === 'outbound') || (f.attacker_ip === 'internal');
                    var direction  = isOutbound ? 'outbound' : (f.attacker_ip ? 'inbound' : 'unknown');
                    var dirPill    = isOutbound
                        ? '<span class="sids-pill sids-pill-green">📤 OUT</span>'
                        : (direction === 'inbound'
                            ? '<span class="sids-pill sids-pill-red">📥 IN</span>'
                            : '<span class="sids-pill sids-pill-gray">?</span>');

                    var ipDisplay = f.attacker_ip
                        ? '<code class="sids-code">' + escapeHtml(f.attacker_ip) + '</code>'
                        : '<em>—</em>';

                    var fileAttr = escapeHtml(f.source_file || '');
                    var fileCell = f.source_file
                        ? '<code class="sids-code" title="' + fileAttr + '">' + escapeHtml(basename(f.source_file)) + '</code>'
                        : '<em>—</em>';

                    var ipRaw = f.attacker_ip || '';
                    var canBlockIp = ipRaw
                        && ipRaw !== 'internal'
                        && ipRaw !== '127.0.0.1' && ipRaw !== '::1'
                        && ipRaw.indexOf('192.168.') !== 0
                        && ipRaw.indexOf('10.') !== 0
                        && ipRaw.indexOf('172.') !== 0;

                    var rowActions = '<div class="sids-fim-actions">'
                        + (f.source_file
                            ? '<button class="sids-icon-btn" title="Open file in XAI Forensics" data-sids-fim-inspect="' + fileAttr + '">🔬</button>'
                            : '')
                        + (canBlockIp
                            ? '<button class="sids-icon-btn sids-icon-danger" title="Block this source IP for 24h" data-sids-l0-block-ip="' + escapeHtml(ipRaw) + '">🚫</button>'
                            : '')
                        + (f.c2_url
                            ? '<button class="sids-icon-btn" title="Copy URL" data-sids-fim-copy="' + escapeHtml(f.c2_url) + '">📋</button>'
                            : '')
                        + '</div>';

                    timelineHtml += '<tr data-flow-direction="' + direction + '">'
                        + '<td>' + escapeHtml(f.ts || '') + '</td>'
                        + '<td>' + dirPill + '</td>'
                        + '<td>' + ipDisplay + '</td>'
                        + '<td><code class="sids-code sids-c2-url" title="' + escapeHtml(f.c2_url || '') + '">' + escapeHtml(f.c2_url || '—') + '</code></td>'
                        + '<td>' + fileCell + '</td>'
                        + '<td>' + rowActions + '</td>'
                        + '</tr>';
                });
                timelineHtml += '</tbody></table>';
            }

            body.innerHTML = ''
                + tiles
                + '<div class="sids-drawer-action-row">' + actionBtn + '</div>'
                + facts
                + timelineHtml;

            // Wire the filter chips. The drawer body is re-rendered every
            // time it opens, so we attach a one-time delegated handler on
            // the filter bar.
            var fbar = body.querySelector('[data-sids-c2-flow-filter]');
            if (fbar) {
                fbar.addEventListener('click', function (e) {
                    var chip = e.target.closest('[data-flow-filter]');
                    if (!chip) { return; }
                    e.preventDefault();
                    var want = chip.getAttribute('data-flow-filter');
                    fbar.querySelectorAll('.sids-chip').forEach(function (c) { c.classList.remove('sids-chip-active'); });
                    chip.classList.add('sids-chip-active');
                    body.querySelectorAll('[data-flow-direction]').forEach(function (tr) {
                        tr.style.display = (!want || tr.getAttribute('data-flow-direction') === want) ? '' : 'none';
                    });
                });
            }
        }).catch(function () {
            body.innerHTML = '<p class="sids-review-error">Failed to load flow details.</p>';
        });
    }

    function c2BlockHost(host) {
        if (!host) { return; }
        return sidsPostJson('c2-block', { host: host }).then(function (res) {
            if (res.ok && res.body.status === 'ok') {
                window.alert('Host blocked: ' + host + ' (IP ' + res.body.ip + ')');
                loadC2Surveillance();
                return true;
            }
            window.alert('Block failed: ' + ((res.body && res.body.message) || res.code));
            return false;
        });
    }

    function c2UnblockHost(host) {
        if (!host) { return; }
        return sidsPostJson('c2-unblock', { host: host }).then(function (res) {
            if (res.ok && res.body.status === 'ok') {
                window.alert('Host unblocked: ' + host);
                loadC2Surveillance();
                return true;
            }
            window.alert('Unblock failed: ' + ((res.body && res.body.message) || res.code));
            return false;
        });
    }

    function initC2Surveillance() {
        var table = document.querySelector('[data-sids-c2-surveillance]');
        if (!table) { return; }
        loadC2Surveillance();
        setInterval(loadC2Surveillance, 15000);

        // Delegated click handlers — table rows + drawer.
        document.addEventListener('click', function (e) {
            var detailsBtn = e.target.closest('[data-sids-c2-details]');
            if (detailsBtn) {
                e.preventDefault();
                openC2Drawer(detailsBtn.getAttribute('data-sids-c2-details'));
                return;
            }
            var blockBtn = e.target.closest('[data-sids-c2-block], [data-sids-c2-drawer-block]');
            if (blockBtn) {
                e.preventDefault();
                var host = blockBtn.getAttribute('data-sids-c2-block') || blockBtn.getAttribute('data-sids-c2-drawer-block');
                if (window.confirm('Block all outbound traffic to ' + host + '?\n\nThis adds the resolved IP to the iptables block list.')) {
                    c2BlockHost(host);
                }
                return;
            }
            var unblockBtn = e.target.closest('[data-sids-c2-unblock], [data-sids-c2-drawer-unblock]');
            if (unblockBtn) {
                e.preventDefault();
                var h = unblockBtn.getAttribute('data-sids-c2-unblock') || unblockBtn.getAttribute('data-sids-c2-drawer-unblock');
                if (window.confirm('Unblock ' + h + '? Outbound traffic to this host will resume.')) {
                    c2UnblockHost(h);
                }
            }
        });
    }

    /* ================================================================
       Boot
       ================================================================ */
    document.addEventListener('DOMContentLoaded', function() {
        initConfirmModals();
        initQuarantineActions();
        initActionCenter();
        initThreatMap();
        initTables();
        initTableSort();
        initLiveClock();
        initThreatFilters();
        initDrawer();
        initTestButtons();
        initInfrastructure();
        initDefenseLayers();
        initForensics();
        initChromeAndDashboard();
        initC2Surveillance();
    });
})();
