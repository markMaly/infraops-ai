"""
V2.33 Mega-Smart UI Extensions
Rich visual components for confidence, strategies, patterns, and knowledge insights.
"""

# Confidence gauge with trend and factors breakdown
CONFIDENCE_GAUGE_HTML = """
<div id="confidence-gauge-v233" class="card stack" style="margin: 1rem 0;">
	<div class="row between">
		<h4>📊 Analysis Confidence</h4>
		<span id="confidence-trend" class="muted" style="font-size: 0.85rem;"></span>
	</div>

	<!-- Main confidence gauge -->
	<div style="display: flex; align-items: center; gap: 1rem; margin: 1rem 0;">
		<div style="flex: 1;">
			<progress id="confidence-progress" value="0" max="100" style="width: 100%; height: 24px; border-radius: 4px;"></progress>
			<div class="row between" style="font-size: 0.75rem; margin-top: 0.25rem;">
				<span>Low</span>
				<span id="confidence-percent">0%</span>
				<span>High</span>
			</div>
		</div>
		<div id="confidence-badge" class="badge" style="min-width: 3rem; text-align: center; font-weight: bold;">—</div>
	</div>

	<!-- Confidence factors breakdown -->
	<details id="confidence-factors-detail">
		<summary style="cursor: pointer; color: var(--muted); font-size: 0.9rem;">📈 Factors</summary>
		<div id="confidence-factors" class="stack" style="font-size: 0.85rem; margin-top: 0.5rem;">
			<div class="row between">
				<span>Freshness:</span>
				<span id="factor-freshness" class="muted">—</span>
			</div>
			<div class="row between">
				<span>Source Diversity:</span>
				<span id="factor-diversity" class="muted">—</span>
			</div>
			<div class="row between">
				<span>Pattern History Boost:</span>
				<span id="factor-pattern" class="muted">+0%</span>
			</div>
			<div class="row between">
				<span>Contradiction Penalty:</span>
				<span id="factor-contradiction" class="muted">—</span>
			</div>
		</div>
	</details>
</div>

<style>
	#confidence-progress {
		background: linear-gradient(90deg, var(--panel2) 0%, var(--panel2) 100%);
		border: 1px solid var(--border);
	}
	#confidence-progress[value="0"] { accent-color: var(--muted); }
	#confidence-progress[value^="1"] { accent-color: #ff6b6b; }  /* Red: <40% */
	#confidence-progress[value^="2"] { accent-color: #ff6b6b; }
	#confidence-progress[value^="3"] { accent-color: #ff6b6b; }
	#confidence-progress[value^="4"] { accent-color: #ffa500; } /* Orange: 40-60% */
	#confidence-progress[value^="5"] { accent-color: #ffa500; }
	#confidence-progress[value^="6"] { accent-color: #ffd700; } /* Yellow: 60-80% */
	#confidence-progress[value^="7"] { accent-color: #ffd700; }
	#confidence-progress[value^="8"] { accent-color: var(--green); } /* Green: 80-100% */
	#confidence-progress[value^="9"] { accent-color: var(--green); }
	#confidence-progress[value^="100"] { accent-color: var(--green); }

	#confidence-badge {
		font-size: 1.2rem;
		padding: 0.5rem;
		border-radius: 6px;
		background: var(--panel2);
		border: 1px solid var(--border);
	}
</style>
"""

# Strategy recommendation cards with success metrics
STRATEGY_CARDS_HTML = """
<div id="strategy-recommendations-v233" class="card stack" style="margin: 1rem 0;">
	<h4>🎯 Recommended Strategies (by success rate)</h4>

	<div id="strategies-container" class="stack" style="gap: 0.75rem;">
		<!-- Populated by JavaScript with strategy cards -->
	</div>

	<style>
		.strategy-card {
			border: 1px solid var(--border);
			border-radius: 6px;
			padding: 0.75rem;
			background: var(--panel2);
			transition: all 0.2s;
		}
		.strategy-card:hover {
			border-color: var(--accent);
			box-shadow: 0 0 8px rgba(113, 185, 250, 0.2);
		}
		.strategy-card.recommended {
			border-color: var(--green);
			background: rgba(115, 214, 174, 0.1);
		}
		.strategy-header {
			display: flex;
			align-items: center;
			justify-content: space-between;
			margin-bottom: 0.5rem;
		}
		.strategy-index {
			display: inline-block;
			min-width: 1.5rem;
			height: 1.5rem;
			line-height: 1.5rem;
			text-align: center;
			background: var(--active);
			color: var(--accent);
			border-radius: 50%;
			font-weight: bold;
			font-size: 0.8rem;
		}
		.strategy-name {
			font-weight: 600;
			flex: 1;
			margin-left: 0.5rem;
		}
		.success-badge {
			background: var(--green);
			color: white;
			padding: 0.25rem 0.5rem;
			border-radius: 4px;
			font-size: 0.8rem;
			font-weight: bold;
		}
		.approval-badge {
			background: var(--accent);
			color: white;
			padding: 0.25rem 0.5rem;
			border-radius: 4px;
			font-size: 0.75rem;
			margin-left: 0.25rem;
		}
		.strategy-details {
			font-size: 0.85rem;
			color: var(--muted);
			line-height: 1.4;
		}
		.metric-row {
			display: flex;
			justify-content: space-between;
			padding: 0.25rem 0;
		}
	</style>
</div>
"""

# Pattern insights panel
PATTERN_INSIGHTS_HTML = """
<div id="pattern-insights-v233" class="card stack" style="margin: 1rem 0; border-left: 4px solid var(--accent);">
	<h4>🧠 Pattern Insights (Auto-Memory)</h4>

	<div id="pattern-content" class="stack" style="font-size: 0.9rem; gap: 0.5rem;">
		<!-- Similar incidents -->
		<div id="similar-incidents-section" style="display: none;">
			<strong>📍 Similar Incidents:</strong>
			<ul id="similar-incidents-list" style="margin: 0.25rem 0 0 1.5rem; padding: 0;"></ul>
		</div>

		<!-- Strategy conflicts -->
		<div id="conflicts-section" style="display: none;">
			<strong style="color: var(--amber);">⚠️ Strategy Conflicts:</strong>
			<p id="conflicts-text" class="muted" style="margin: 0.25rem 0 0 0;"></p>
		</div>

		<!-- Knowledge stats -->
		<div id="knowledge-stats-section" style="display: none;">
			<strong>📚 Knowledge Base:</strong>
			<div id="knowledge-stats" style="margin-left: 0.75rem; font-size: 0.85rem;">
				<div class="row between">
					<span>Total learned repairs:</span>
					<span id="stat-repairs" class="badge">0</span>
				</div>
				<div class="row between">
					<span>Avg confidence:</span>
					<span id="stat-avg-conf" class="badge">—</span>
				</div>
				<div class="row between">
					<span>User-approved:</span>
					<span id="stat-approved" class="badge">0</span>
				</div>
			</div>
		</div>

		<!-- Best strategy for this fingerprint -->
		<div id="best-strategy-section" style="display: none;">
			<strong style="color: var(--green);">✨ Best Repair for This:</strong>
			<p id="best-strategy-text" class="muted" style="margin: 0.25rem 0 0 0;"></p>
		</div>
	</div>

	<style>
		#pattern-insights-v233 {
			background: linear-gradient(135deg, rgba(115, 214, 174, 0.05) 0%, rgba(113, 185, 250, 0.05) 100%);
		}
		#similar-incidents-list li {
			margin-bottom: 0.25rem;
			list-style-type: circle;
		}
		#similar-incidents-list li strong {
			color: var(--accent);
		}
	</style>
</div>
"""

# Operator approval UI with smart defaults
OPERATOR_WORKFLOW_HTML = """
<div id="operator-workflow-v233" class="card stack" style="margin: 1rem 0; border-top: 3px solid var(--accent); padding-top: 1rem;">
	<div class="row between" style="align-items: center;">
		<h4 style="margin: 0;">👤 Operator Decision</h4>
		<span id="operator-recommendation-badge" class="badge" style="background: var(--green);"></span>
	</div>

	<p id="operator-prompt" class="muted" style="margin: 0.5rem 0;"></p>

	<div class="row" style="gap: 0.5rem; margin-top: 1rem;">
		<button id="btn-approve-repair" class="primary" style="flex: 1;">
			✅ Approve & Execute
		</button>
		<button id="btn-reject-repair" style="flex: 1; background: #ff6b6b; border-color: #ff5252; color: white;">
			❌ Reject & Escalate
		</button>
		<button id="btn-wait-more-info" style="flex: 1;">
			⏳ Wait (More Info)
		</button>
	</div>

	<!-- Approval reason tracking -->
	<details id="approval-reason-detail" style="margin-top: 0.75rem;">
		<summary style="cursor: pointer; font-size: 0.85rem; color: var(--muted);">📝 Why</summary>
		<textarea id="approval-reason" placeholder="Optional: explain your decision..." 
				  style="width: 100%; min-height: 60px; margin-top: 0.5rem; padding: 0.5rem; 
						 background: var(--panel); border: 1px solid var(--border); border-radius: 4px;
						 color: var(--text); font-family: inherit;"></textarea>
	</details>

	<div id="approval-status" class="note" style="display: none; margin-top: 0.75rem;"></div>

	<style>
		#btn-approve-repair {
			background: var(--green);
			border-color: #47b881;
		}
		#btn-approve-repair:hover {
			background: #5dd18e;
		}
		#operator-recommendation-badge {
			font-size: 0.8rem;
			max-width: 150px;
			white-space: nowrap;
			overflow: hidden;
			text-overflow: ellipsis;
		}
	</style>
</div>
"""

# Visual timeline of repair attempts
REPAIR_TIMELINE_HTML = """
<div id="repair-timeline-v233" class="card stack" style="margin: 1rem 0;">
	<h4>⏱️ Repair Attempts Timeline</h4>

	<div id="timeline-container" style="position: relative; padding-left: 2rem;">
		<!-- Timeline entries populated by JavaScript -->
	</div>

	<style>
		#timeline-container::before {
			content: '';
			position: absolute;
			left: 0.5rem;
			top: 0;
			bottom: 0;
			width: 2px;
			background: var(--border);
		}

		.timeline-entry {
			display: flex;
			margin-bottom: 1.5rem;
			position: relative;
		}

		.timeline-marker {
			position: absolute;
			left: -1.75rem;
			width: 1rem;
			height: 1rem;
			border-radius: 50%;
			background: var(--panel2);
			border: 2px solid var(--border);
			top: 0.5rem;
		}

		.timeline-entry.success .timeline-marker {
			background: var(--green);
			border-color: #47b881;
		}
		.timeline-entry.failed .timeline-marker {
			background: #ff6b6b;
			border-color: #ff5252;
		}
		.timeline-entry.pending .timeline-marker {
			background: var(--accent);
			border-color: #397eb9;
			animation: pulse 2s infinite;
		}

		@keyframes pulse {
			0%, 100% { opacity: 1; }
			50% { opacity: 0.5; }
		}

		.timeline-content {
			flex: 1;
			background: var(--panel2);
			padding: 0.75rem;
			border-radius: 4px;
			border: 1px solid var(--border);
		}

		.timeline-header {
			font-weight: 600;
			margin-bottom: 0.25rem;
			display: flex;
			justify-content: space-between;
			align-items: center;
		}

		.timeline-time {
			font-size: 0.8rem;
			color: var(--muted);
		}

		.timeline-status {
			display: inline-block;
			font-size: 0.75rem;
			padding: 0.2rem 0.4rem;
			border-radius: 3px;
			background: var(--active);
			color: var(--accent);
		}

		.timeline-details {
			font-size: 0.85rem;
			color: var(--muted);
			line-height: 1.4;
		}
	</style>
</div>
"""

# Chat message with embedded knowledge context
CHAT_KNOWLEDGE_HINT_HTML = """
<div id="chat-knowledge-hint" class="note" style="background: rgba(113, 185, 250, 0.1); border-left: 3px solid var(--accent); margin: 0.5rem 0;">
	<strong>💡 Smart Suggestion:</strong> <span id="hint-text"></span>
	<div id="hint-recommendations" style="margin-top: 0.5rem; font-size: 0.9rem;"></div>
</div>
"""

# Combine all components into single extension
MEGA_SMART_UI_EXTENSION = (
	CONFIDENCE_GAUGE_HTML + "\n" +
	STRATEGY_CARDS_HTML + "\n" +
	PATTERN_INSIGHTS_HTML + "\n" +
	OPERATOR_WORKFLOW_HTML + "\n" +
	REPAIR_TIMELINE_HTML + "\n" +
	CHAT_KNOWLEDGE_HINT_HTML
)

# JavaScript logic for smart visualization
MEGA_SMART_UI_JAVASCRIPT = """
<script>
// V2.33 Mega-Smart UI Logic

// Update confidence gauge with live data
function updateConfidenceGauge(artifact) {
	const conf = artifact.confidence || 0;
	const pct = Math.round(conf * 100);

	// Update progress bar
	document.getElementById('confidence-progress').value = pct;
	document.getElementById('confidence-percent').textContent = pct + '%';

	// Update confidence badge with color
	const badge = document.getElementById('confidence-badge');
	badge.textContent = pct + '%';
	if (pct < 40) badge.style.color = '#ff6b6b';
	else if (pct < 60) badge.style.color = '#ffa500';
	else if (pct < 80) badge.style.color = '#ffd700';
	else badge.style.color = 'var(--green)';

	// Update confidence factors
	const factors = artifact.confidence_factors || {};
	document.getElementById('factor-freshness').textContent = 
		Math.round((factors.freshness || 0) * 100) + '%';
	document.getElementById('factor-diversity').textContent = 
		Math.round((factors.source_diversity || 0) * 100) + '%';
	document.getElementById('factor-pattern').textContent = 
		'+'+ Math.round((factors.pattern_history_boost || 0) * 100) + '%';
	document.getElementById('factor-contradiction').textContent = 
		'' + Math.round((factors.contradiction_penalty || 1) * 100) + '%';
}

// Render strategy cards with success rates
function renderStrategyCards(strategies, strategyPrediction) {
	const container = document.getElementById('strategies-container');
	container.innerHTML = '';

	if (!strategies || strategies.length === 0) return;

	const predictionMap = (strategyPrediction && strategyPrediction.confidence_per_strategy) || {};

	strategies.forEach((strat, idx) => {
		const confLevel = predictionMap[strat.strategy_index] || predictionMap[idx+1] || 0.5;
		const isRecommended = strat.strategy_index === (strategyPrediction?.best_strategy_index || 1);

		const card = document.createElement('div');
		card.className = 'strategy-card' + (isRecommended ? ' recommended' : '');
		card.innerHTML = \`
			<div class="strategy-header">
				<div>
					<span class="strategy-index">\${strat.strategy_index || idx+1}</span>
					<span class="strategy-name">\${strat.name || 'Strategy ' + (idx+1)}</span>
				</div>
				<div>
					<span class="success-badge">\${Math.round(confLevel * 100)}% success</span>
					\${strat.user_approved ? '<span class="approval-badge">✅ Approved</span>' : ''}
				</div>
			</div>
			<div class="strategy-details">
				<div class="metric-row">
					<span>Description:</span>
					<span>\${strat.description || strat.expected_effect || 'N/A'}</span>
				</div>
				<div class="metric-row">
					<span>Timeout:</span>
					<span>\${strat.timeout_seconds || 60}s</span>
				</div>
				\${strat.idempotency_key ? '<div class="metric-row"><span>Idempotency:</span><span>' + strat.idempotency_key + '</span></div>' : ''}
			</div>
		\`;
		container.appendChild(card);
	});
}

// Display pattern insights
function renderPatternInsights(contextData) {
	if (!contextData || contextData.status !== 'context_available') return;

	const similar = contextData.similar_past_incidents || 0;
	const suggestions = contextData.suggestions || [];
	const has_conflicts = contextData.has_conflicting_strategies;
	const best = contextData.best_strategy;

	// Similar incidents
	if (similar > 0) {
		document.getElementById('similar-incidents-section').style.display = 'block';
		const list = document.getElementById('similar-incidents-list');
		list.innerHTML = suggestions.map(s => 
			\`<li><strong>Strategy \${s.strategy_index}:</strong> \${Math.round(s.confidence*100)}% confidence \${s.user_approved ? '✅' : ''}</li>\`
		).join('');
	}

	// Conflicts
	if (has_conflicts) {
		document.getElementById('conflicts-section').style.display = 'block';
		document.getElementById('conflicts-text').textContent = 
			\`This incident type has been resolved by \${contextData.conflict_count} different strategies. Results may vary.\`;
	}

	// Best strategy recommendation
	if (best) {
		document.getElementById('best-strategy-section').style.display = 'block';
		document.getElementById('best-strategy-text').textContent = 
			contextData.strategy_recommendation || 'Use strategy ' + best;
	}
}

// Render repair timeline
function renderRepairTimeline(journal) {
	const container = document.getElementById('timeline-container');
	container.innerHTML = '';

	if (!journal || !Array.isArray(journal)) return;

	// Process recent entries (last 5)
	journal.slice(0, 5).reverse().forEach((entry, idx) => {
		const status = entry.status || entry.phase || 'pending';
		const statusClass = status.includes('resolved') ? 'success' : 
						   status.includes('escalat') ? 'failed' : 'pending';

		const timeEl = document.createElement('div');
		timeEl.className = 'timeline-entry ' + statusClass;
		timeEl.innerHTML = \`
			<div class="timeline-marker"></div>
			<div class="timeline-content">
				<div class="timeline-header">
					<span>\${entry.phase || status}</span>
					<span class="timeline-status">\${status}</span>
					<span class="timeline-time">\${new Date(entry.ts * 1000).toLocaleTimeString()}</span>
				</div>
				<div class="timeline-details">
					\${entry.data && entry.data.detail ? entry.data.detail : entry.data?.reason || 'Processing...'}
				</div>
			</div>
		\`;
		container.appendChild(timeEl);
	});
}

// Smart operator recommendation
function updateOperatorDecision(artifact) {
	const conf = artifact.confidence || 0;
	const hasOperatorSuggest = !!artifact.operator_suggestion;

	const badge = document.getElementById('operator-recommendation-badge');
	const prompt = document.getElementById('operator-prompt');

	if (hasOperatorSuggest) {
		badge.textContent = '⚠️ Manual Review';
		badge.style.background = var(--amber);
		prompt.textContent = 'This incident type is not yet automated. Manual resolution required.';
	} else if (conf >= 0.8) {
		badge.textContent = '✅ Auto-Approved';
		badge.style.background = var(--green);
		prompt.textContent = 'Based on confidence and pattern history, this repair can execute automatically.';
		document.getElementById('btn-approve-repair').innerText = '🚀 Auto-Executing...';
	} else if (conf >= 0.6) {
		badge.textContent = '⏳ Awaiting';
		badge.style.background = var(--accent);
		prompt.textContent = 'Moderate confidence. Please review before approving.';
	} else {
		badge.textContent = '❌ Uncertain';
		badge.style.background = '#ff6b6b';
		prompt.textContent = 'Low confidence. Please investigate or provide more info.';
	}
}

// Initialize all mega-smart UI elements
function initMegaSmartUI(artifact, contextData, journal) {
	if (artifact) {
		updateConfidenceGauge(artifact);
		renderStrategyCards(artifact.candidate_strategies, contextData);
		updateOperatorDecision(artifact);
	}

	if (contextData) {
		renderPatternInsights(contextData);
	}

	if (journal) {
		renderRepairTimeline(journal);
	}
}

// Confidence trending visualization
function renderConfidenceTrend(trendData) {
	// trendData: {fingerprint, history: [{time, confidence, source}, ...], current, direction}
	const container = document.getElementById('confidence-trend-container');
	if (!container) return;

	const trend = trendData.direction || 'stable'; // 'up', 'down', 'stable'
	const trendIcon = trend === 'up' ? '📈' : trend === 'down' ? '📉' : '➡️';
	const currentConf = (trendData.current * 100).toFixed(0);

	const html = `
		<div class="card stack" style="margin: 1rem 0; background: var(--bg-alt); border-left: 3px solid var(--accent);">
			<div class="row between">
				<h4 style="margin: 0;">${trendIcon} Confidence Trend</h4>
				<span class="badge" style="background: var(--accent);">${currentConf}%</span>
			</div>
			<div id="confidence-chart" style="width: 100%; height: 120px; margin: 1rem 0; position: relative;">
				<svg width="100%" height="100%" viewBox="0 0 400 120" style="border-bottom: 1px solid var(--border);">
					<defs>
						<linearGradient id="confGradient" x1="0%" y1="0%" x2="0%" y2="100%">
							<stop offset="0%" style="stop-color: var(--accent); stop-opacity: 0.3;" />
							<stop offset="100%" style="stop-color: var(--accent); stop-opacity: 0;" />
						</linearGradient>
					</defs>
					<polyline id="confidence-line" points="" stroke="var(--accent)" stroke-width="2" fill="none" />
					<polygon id="confidence-area" points="" fill="url(#confGradient)" />
				</svg>
			</div>
			<div class="row between small" style="font-size: 0.8rem; color: var(--muted); gap: 0.5rem;">
				<span>${trendData.history ? trendData.history.length + ' samples' : '0 samples'}</span>
				<span>Avg: ${trendData.history && trendData.history.length > 0 
					? ((trendData.history.reduce((a,b) => a + b.confidence, 0) / trendData.history.length) * 100).toFixed(0) 
					: '0'}%</span>
				<span>Period: ${trendData.period || 'recent'}</span>
			</div>
		</div>
	`;

	container.innerHTML = html;

	// Plot trend line
	if (trendData.history && trendData.history.length > 1) {
		plotConfidenceTrendLine(trendData.history);
	}
}

function plotConfidenceTrendLine(history) {
	// history: [{time, confidence, ...}, ...]
	const lineElem = document.getElementById('confidence-line');
	const areaElem = document.getElementById('confidence-area');

	if (!lineElem || !history.length) return;

	const maxX = 400;
	const maxY = 120;
	const pointSpacing = maxX / Math.max(1, history.length - 1);

	let linePoints = '';
	let areaPoints = `0,${maxY} `;

	history.forEach((sample, i) => {
		const x = i * pointSpacing;
		const y = maxY - (sample.confidence * maxY);
		linePoints += `${x},${y} `;
		areaPoints += `${x},${y} `;
	});

	areaPoints += `${maxX},${maxY}`;
	lineElem.setAttribute('points', linePoints);
	areaElem.setAttribute('points', areaPoints);
}

function renderKnowledgeTrendingStats(stats) {
	// stats: {total_entries, high_confidence, low_confidence, avg_age_hours, fingerprints}
	const container = document.getElementById('knowledge-stats-container');
	if (!container) return;

	const highPercent = stats.total_entries > 0 
		? ((stats.high_confidence / stats.total_entries) * 100).toFixed(0)
		: 0;

	const html = `
		<div class="card stack" style="margin: 1rem 0; background: #f5f5f5; border-top: 3px solid #4CAF50;">
			<div class="row between">
				<h4 style="margin: 0;">📚 Knowledge Quality Metrics</h4>
				<span class="badge" style="background: #4CAF50;">${highPercent}% High-Confidence</span>
			</div>
			<div class="row between small" style="gap: 1rem; margin-top: 1rem;">
				<div>
					<strong>${stats.total_entries}</strong> Total Entries
				</div>
				<div>
					<strong>${stats.high_confidence}</strong> High-Confidence
				</div>
				<div>
					<strong>${stats.low_confidence}</strong> Low-Confidence
				</div>
				<div>
					<strong>${stats.fingerprints}</strong> Fingerprints
				</div>
			</div>
			<div class="row between small muted" style="margin-top: 0.5rem; font-size: 0.8rem;">
				<span>Avg Age: ${(stats.avg_age_hours || 0).toFixed(1)} hours</span>
				<span>Expired: ${stats.expired || 0}</span>
			</div>
		</div>
	`;

	container.innerHTML = html;
}

function renderStrategySuccessRates(strategies) {
	// strategies: {strategy_name: {success_rate, attempts, conflicts}, ...}
	const container = document.getElementById('strategy-rates-container');
	if (!container) return;

	let html = '<div class="card stack" style="margin: 1rem 0; background: #f9f9f9;">' +
		'<h4 style="margin: 0; margin-bottom: 1rem;">🎯 Strategy Success Rates</h4>';

	for (const [name, stats] of Object.entries(strategies)) {
		const rate = ((stats.success_rate || 0) * 100).toFixed(0);
		const color = rate >= 70 ? '#4CAF50' : rate >= 50 ? '#FFC107' : '#f44336';
		html += `
			<div class="row between small" style="margin: 0.5rem 0; padding: 0.5rem; background: white; border-radius: 4px;">
				<span><strong>${name}</strong></span>
				<span style="color: ${color}; font-weight: bold;">${rate}%</span>
				<span class="muted" style="font-size: 0.75rem;">${stats.attempts || 0} attempts${stats.conflicts ? ', ' + stats.conflicts + ' conflicts' : ''}</span>
			</div>
		`;
	}

	html += '</div>';
	container.innerHTML = html;
}

</script>
"""
