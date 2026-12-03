"""
V2.33 UI Extension Snippets

This file contains HTML/JavaScript fragments for extending ui/index.html with:
- Confidence scoring displays
- Multi-strategy repair options
- Operator task workflow
- Knowledge bridge learning feedback

The upgrade script will inject these sections into the appropriate places in index.html.
"""

# Resolver settings extension: Add confidence threshold control
RESOLVER_SETTINGS_EXTENSION_HTML = """
<div id="resolver-settings-v233" class="card stack">
	<h3>🤖 Autonomous Repair Settings</h3>
	<label>Alloy Service Auto-Recovery</label>
	<div class="row">
		<input type="checkbox" id="alloy-auto-enable" checked> <label class="check">Enable automatic repair for 'Alloy stopped' alerts</label>
	</div>
	<label>Confidence Threshold <small>(0.0 = never auto-repair, 1.0 = only very high confidence)</small></label>
	<input type="range" id="alloy-confidence-threshold" min="0" max="100" value="70" step="1"> <span id="threshold-display">70%</span>
	<p class="note">When independently verified, repairs with sufficient confidence execute automatically. Unsupported incidents or low confidence require operator approval.</p>
</div>
"""

# Resolver incidents display: Show decision artifacts and strategies
RESOLVER_INCIDENTS_EXTENSION_HTML = """
<div id="resolver-decision-v233" class="card stack">
	<h3 id="resolver-phase-title">Incident Analysis</h3>
	<dl class="row between">
		<dt class="muted">Phase:</dt> <dd id="resolver-phase" class="badge">diagnosing</dd>
		<dt class="muted">Confidence:</dt> <dd id="resolver-confidence" class="badge">—</dd>
		<dt class="muted">Attempt:</dt> <dd id="resolver-attempt" class="badge">1 / 3</dd>
	</dl>

	<!-- Decision artifact: Observation and confidence -->
	<details id="decision-observation">
		<summary>📊 Observation &amp; Evidence</summary>
		<p id="observation-text" class="muted"></p>
		<small id="confidence-breakdown"></small>
	</details>

	<!-- Hypotheses and root causes -->
	<details id="decision-hypotheses" open>
		<summary>🔍 Hypotheses (Ranked by Confidence)</summary>
		<div id="hypotheses-list" class="stack"></div>
	</details>

	<!-- Repair strategies -->
	<details id="decision-strategies" open>
		<summary>🔧 Repair Strategies</summary>
		<div id="strategies-list" class="stack"></div>
	</details>

	<!-- Verification contract -->
	<details id="decision-verification">
		<summary>✓ Verification Required</summary>
		<p id="verification-text" class="muted"></p>
	</details>

	<!-- Operator task (for unsupported incidents) -->
	<div id="operator-task-section" style="display:none;">
		<h4 class="warning">⚠️ Manual Resolution Required</h4>
		<p id="operator-suggestion"></p>
		<div id="preventive-diagnostics" class="note stack"></div>
	</div>

	<!-- Journal/audit log -->
	<details id="resolver-journal">
		<summary>📝 Action Journal</summary>
		<div id="journal-entries" class="stack"></div>
	</details>
</div>
"""

# Chat extensions: Show confidence feedback and knowledge events
CHAT_EXTENSIONS_HTML = """
<div id="chat-resolver-link" class="note" style="display:none;">
	<strong>🔗 Linked Resolver Case:</strong> <span id="linked-incident"></span>
	<span class="muted">(Confidence: <span id="linked-confidence"></span>)</span>
</div>

<div id="chat-knowledge-feedback" style="display:none;">
	<h4>📚 Knowledge Feedback</h4>
	<p class="muted" id="feedback-prompt"></p>
	<div class="row">
		<button onclick="chatKnowledgeEvent('approve')" class="primary">✓ Approve This Repair</button>
		<button onclick="chatKnowledgeEvent('reject')" class="danger">✗ Reject This Repair</button>
		<input type="text" id="feedback-note" placeholder="Optional note on why...">
	</div>
</div>
"""

# JavaScript functions for V2.33 UI interactions
RESOLVER_UI_JAVASCRIPT = """
<script>
// V2.33 Resolver UI Functions

function updateResolverSettingsFromForm() {
	const settings = {
		analysis_model: document.getElementById('analysis-model')?.value || 'gpt-5.4-mini',
		resolution_model: document.getElementById('resolution-model')?.value || 'gpt-5.4-mini',
		verification_model: document.getElementById('verification-model')?.value || 'gpt-4.1-mini',
		max_attempts: parseInt(document.getElementById('max-attempts')?.value || '3'),
		retry_seconds: parseInt(document.getElementById('retry-seconds')?.value || '3600'),
		verify_seconds: parseInt(document.getElementById('verify-seconds')?.value || '180'),
		deadline_seconds: parseInt(document.getElementById('deadline-seconds')?.value || '14400'),
		alloy_start_auto_enabled: document.getElementById('alloy-auto-enable')?.checked || true,
		alloy_start_confidence_threshold: (parseInt(document.getElementById('alloy-confidence-threshold')?.value || '70') / 100)
	};
	return settings;
}

function displayResolverIncident(incident) {
	const caseData = incident.resolver_case;
	if (!caseData) return;

	const phase = caseData.phase || 'queued';
	const phaseNames = {
		'diagnosing': 'Analyzing',
		'planning': 'Planning Repair',
		'resolving': 'Executing Repair',
		'verifying': 'Verifying Fix',
		'verification_review': 'Reviewing Verification',
		'awaiting_approval': 'Awaiting Approval',
		'resolved': 'Resolved',
		'escalated': 'Escalated to Operator'
	};

	document.getElementById('resolver-phase').textContent = phaseNames[phase] || phase;
	document.getElementById('resolver-attempt').textContent = (caseData.attempts || 0) + ' / ' + (caseData.max_attempts || 3);

	// Parse and display decision artifact if available
	if (incident.report && incident.report.includes('"observation"')) {
		try {
			const match = incident.report.match(/\\{.*"observation".*?\\}/s);
			if (match) {
				const artifact = JSON.parse(match[0]);
				displayDecisionArtifact(artifact);
			}
		} catch (e) {
			// Artifact parsing failed; display as text
		}
	}

	// Display journal entries
	const journal = incident.resolver_journal || [];
	const journalHtml = journal.slice(0, 5).map(entry => {
		const ts = new Date(entry.ts * 1000).toLocaleString();
		return `<div class="row"><strong>${entry.phase}</strong>: ${entry.data?.detail || '—'} <small>${ts}</small></div>`;
	}).join('');
	document.getElementById('journal-entries').innerHTML = journalHtml;
}

function displayDecisionArtifact(artifact) {
	// Confidence display
	const conf = artifact.confidence || 0;
	const confPercent = Math.round(conf * 100);
	const confBadgeClass = conf >= 0.7 ? 'success' : conf >= 0.5 ? 'warning' : 'error';
	document.getElementById('resolver-confidence').textContent = confPercent + '%';
	document.getElementById('resolver-confidence').className = 'badge ' + confBadgeClass;

	// Confidence factors breakdown
	const factors = artifact.confidence_factors || {};
	const breakdown = Object.entries(factors)
		.map(([k, v]) => `${k}: ${Math.round(v * 100)}%`)
		.join(' • ');
	document.getElementById('confidence-breakdown').textContent = breakdown;

	// Observation
	document.getElementById('observation-text').textContent = artifact.observation || '(No observation recorded)';

	// Hypotheses
	const hypHtml = (artifact.hypotheses || []).map(h => {
		const hconf = Math.round((h.confidence || 0) * 100);
		return `<div class="row between"><span><strong>${h.root_cause}</strong> (${hconf}% confidence)</span> <span class="muted">${h.impact || '?'}</span></div>`;
	}).join('');
	document.getElementById('hypotheses-list').innerHTML = hypHtml || '<p class="muted">No hypotheses generated</p>';

	// Strategies  
	const stratHtml = (artifact.candidate_strategies || []).map((s, i) => {
		return `<div class="card">
			<strong>${s.name || 'Strategy ' + (i+1)}</strong>
			<p class="muted">${s.description || s.expected_effect || '—'}</p>
			<small>Preconditions: ${JSON.stringify(s.preconditions).substring(0, 60)}...</small>
		</div>`;
	}).join('');
	document.getElementById('strategies-list').innerHTML = stratHtml || '<p class="muted">No strategies available</p>';

	// Verification
	const verif = artifact.verification_contract || {};
	const verifText = `Check: ${verif.check_type} query '${verif.query}' = ${verif.expected_result} (within ${verif.freshness_seconds}s)`;
	document.getElementById('verification-text').textContent = verifText;

	// Operator task
	if (artifact.operator_suggestion) {
		document.getElementById('operator-task-section').style.display = 'block';
		document.getElementById('operator-suggestion').textContent = artifact.operator_suggestion;
		// TODO: populate preventive_diagnostics from chat extensions
	}
}

function chatKnowledgeEvent(eventType) {
	const note = document.getElementById('feedback-note')?.value || '';
	const linkedIncident = document.getElementById('linked-incident')?.textContent || '';

	fetch('/history', {
		method: 'POST',
		headers: { 'Content-Type': 'application/json' },
		body: JSON.stringify({
			role: 'assistant',
			content: `[Knowledge Event] User ${eventType}-d repair for incident ${linkedIncident}. Note: ${note}`
		})
	}).then(() => {
		alert('Feedback recorded. Thank you!');
	}).catch(err => console.error('Knowledge event failed:', err));
}

// Initialize resolver settings UI
document.addEventListener('DOMContentLoaded', () => {
	const thresholdSlider = document.getElementById('alloy-confidence-threshold');
	const thresholdDisplay = document.getElementById('threshold-display');
	if (thresholdSlider) {
		thresholdSlider.addEventListener('input', (e) => {
			thresholdDisplay.textContent = e.target.value + '%';
		});
	}
});
</script>
"""

# Manifest of UI changes
UI_CHANGES = {
	'resolver_settings_section': {
		'location': 'After existing resolver settings inputs',
		'html': RESOLVER_SETTINGS_EXTENSION_HTML,
		'description': 'Add autonomy enable/disable and confidence threshold controls'
	},
	'resolver_incidents_display': {
		'location': 'Within incidents detail view',
		'html': RESOLVER_INCIDENTS_EXTENSION_HTML,
		'description': 'Display decision artifacts, confidence, strategies, and operator tasks'
	},
	'chat_extensions': {
		'location': 'Within chat message composer area',
		'html': CHAT_EXTENSIONS_HTML,
		'description': 'Show resolver link and knowledge feedback buttons'
	},
	'resolver_javascript': {
		'location': 'In main script section',
		'javascript': RESOLVER_UI_JAVASCRIPT,
		'description': 'Add UI interaction handlers for confidence, strategies, and feedback'
	}
}

# V2.33+ MEGA-SMART UI Extensions (Advanced visualizations)
MEGA_SMART_UI_COMPONENTS = {
	'confidence_gauge': {
		'location': 'Resolver incidents detail - top of decision section',
		'description': 'Live confidence gauge with factors breakdown, color-coded (red/orange/yellow/green)',
		'content': """
<div id="confidence-gauge-v233" class="card stack" style="margin: 1rem 0; padding: 1rem; background: linear-gradient(135deg, rgba(113, 185, 250, 0.1) 0%, rgba(115, 214, 174, 0.1) 100%); border-radius: 6px;">
	<div class="row between" style="align-items: center; margin-bottom: 1rem;">
		<h4 style="margin: 0;">📊 Analysis Confidence</h4>
		<span id="confidence-trend" class="muted" style="font-size: 0.85rem;"></span>
	</div>

	<!-- Main confidence gauge -->
	<div style="display: flex; align-items: center; gap: 1rem;">
		<div style="flex: 1;">
			<progress id="confidence-progress" value="0" max="100" style="width: 100%; height: 24px; border-radius: 4px; accent-color: var(--accent);"></progress>
			<div class="row between" style="font-size: 0.75rem; margin-top: 0.25rem;">
				<span>Low</span>
				<span id="confidence-percent">0%</span>
				<span>High</span>
			</div>
		</div>
		<div id="confidence-badge" class="badge" style="min-width: 3rem; text-align: center; font-weight: bold; font-size: 1.1rem;">—</div>
	</div>

	<!-- Confidence factors breakdown -->
	<details id="confidence-factors-detail" style="margin-top: 0.75rem;">
		<summary style="cursor: pointer; color: var(--muted); font-size: 0.9rem; font-weight: 600;">📈 Factors Breakdown</summary>
		<div id="confidence-factors" class="stack" style="font-size: 0.85rem; margin-top: 0.5rem; padding: 0.5rem; background: var(--panel); border-radius: 4px;">
			<div class="row between">
				<span>Evidence Freshness:</span>
				<span id="factor-freshness" class="muted">—</span>
			</div>
			<div class="row between">
				<span>Source Diversity:</span>
				<span id="factor-diversity" class="muted">—</span>
			</div>
			<div class="row between">
				<span>Pattern History Boost:</span>
				<span id="factor-pattern" class="muted" style="color: var(--green);">+0%</span>
			</div>
			<div class="row between">
				<span>Contradiction Penalty:</span>
				<span id="factor-contradiction" class="muted">N/A</span>
			</div>
		</div>
	</details>
</div>
"""
	},
	'strategy_cards': {
		'location': 'Resolver incidents - strategies section',
		'description': 'Strategy cards with success % badges, user approval indicators, and recommendations',
		'content': """
<div id="strategy-recommendations-v233" class="stack" style="gap: 0.75rem; margin-top: 0.5rem;">
	<!-- Strategy cards are populated by JavaScript -->
</div>

<script>
function renderStrategyCard(strategy, index, predictionData) {
	const confLevel = (predictionData && predictionData.confidence_per_strategy && predictionData.confidence_per_strategy[strategy.strategy_index || index+1]) || 0.5;
	const isRecommended = strategy.strategy_index === (predictionData?.best_strategy_index || 1);

	const card = document.createElement('div');
	card.className = 'card' + (isRecommended ? ' recommended' : '');
	card.style.cssText = 'border-left: 4px solid ' + (isRecommended ? 'var(--green)' : 'var(--border)') + '; padding: 0.75rem;';

	const successPct = Math.round(confLevel * 100);
	card.innerHTML = \`
		<div class="row between" style="align-items: center; margin-bottom: 0.5rem;">
			<div style="display: flex; align-items: center; gap: 0.5rem;">
				<span style="display: inline-block; width: 1.5rem; height: 1.5rem; line-height: 1.5rem; text-align: center; background: var(--active); color: var(--accent); border-radius: 50%; font-weight: bold; font-size: 0.8rem;">\${strategy.strategy_index || index+1}</span>
				<strong>\${strategy.name || 'Strategy ' + (index+1)}</strong>
			</div>
			<div style="display: flex; gap: 0.5rem; align-items: center;">
				<span style="background: var(--green); color: white; padding: 0.25rem 0.5rem; border-radius: 4px; font-size: 0.8rem; font-weight: bold;">\${successPct}% success</span>
				\${strategy.user_approved || strategy.chat_feedback === 'approved' ? '<span style="background: var(--accent); color: white; padding: 0.25rem 0.5rem; border-radius: 4px; font-size: 0.75rem;">✅ Approved</span>' : ''}
			</div>
		</div>
		<p class="muted" style="margin: 0 0 0.5rem 0; font-size: 0.9rem;">\${strategy.description || strategy.expected_effect || 'N/A'}</p>
		<div style="display: grid; grid-template-columns: 1fr 1fr; gap: 0.5rem; font-size: 0.85rem;">
			<div><strong>Timeout:</strong> <span class="muted">\${strategy.timeout_seconds || 60}s</span></div>
			<div><strong>Idempotency:</strong> <span class="muted" style="overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">\${strategy.idempotency_key || 'N/A'}</span></div>
		</div>
	\`;

	return card;
}
</script>
"""
	},
	'pattern_insights': {
		'location': 'Resolver incidents - before journal section',
		'description': 'Pattern insights panel with similar incidents, strategy conflicts, and knowledge stats',
		'content': """
<div id="pattern-insights-v233" class="card stack" style="margin: 1rem 0; border-left: 4px solid var(--accent); padding: 0.75rem; background: linear-gradient(135deg, rgba(115, 214, 174, 0.05) 0%, rgba(113, 185, 250, 0.05) 100%);">
	<h4 style="margin: 0 0 0.75rem 0;">🧠 Pattern Insights (Auto-Memory)</h4>

	<div id="pattern-content" class="stack" style="font-size: 0.9rem; gap: 0.75rem;">
		<!-- Similar incidents section -->
		<div id="similar-incidents-section" style="display: none;">
			<strong style="color: var(--accent);">📍 Similar Past Incidents Found</strong>
			<ul id="similar-incidents-list" style="margin: 0.25rem 0 0 1.5rem; padding: 0; list-style-type: circle;">
				<li style="margin-bottom: 0.25rem;"><span class="muted">Loading...</span></li>
			</ul>
		</div>

		<!-- Strategy conflicts warning -->
		<div id="conflicts-section" style="display: none; padding: 0.5rem; background: rgba(255, 165, 0, 0.1); border-radius: 4px; border-left: 3px solid var(--amber);">
			<strong style="color: var(--amber);">⚠️ Strategy Conflicts Detected</strong>
			<p id="conflicts-text" class="muted" style="margin: 0.25rem 0 0 0;"></p>
		</div>

		<!-- Best strategy recommendation -->
		<div id="best-strategy-section" style="display: none; padding: 0.5rem; background: rgba(115, 214, 174, 0.1); border-radius: 4px; border-left: 3px solid var(--green);">
			<strong style="color: var(--green);">✨ Recommended Based on History</strong>
			<p id="best-strategy-text" class="muted" style="margin: 0.25rem 0 0 0;"></p>
		</div>

		<!-- Knowledge bridge stats -->
		<div id="knowledge-stats-section" style="display: none;">
			<strong>📚 Knowledge Base Stats</strong>
			<div style="margin-left: 0.75rem; font-size: 0.85rem;">
				<div class="row between" style="margin: 0.25rem 0;">
					<span>Total Learned Repairs:</span>
					<span id="stat-repairs" class="badge">0</span>
				</div>
				<div class="row between" style="margin: 0.25rem 0;">
					<span>Average Success Rate:</span>
					<span id="stat-avg-conf" class="badge" style="color: var(--green);">—</span>
				</div>
				<div class="row between" style="margin: 0.25rem 0;">
					<span>User Approvals:</span>
					<span id="stat-approved" class="badge">0</span>
				</div>
			</div>
		</div>
	</div>
</div>
"""
	},
	'operator_approval': {
		'location': 'Resolver incidents - before/after strategy cards',
		'description': 'Smart operator approval UI with auto-recommended defaults based on confidence and patterns',
		'content': """
<div id="operator-workflow-v233" class="card stack" style="margin: 1rem 0; border-top: 3px solid var(--accent); padding: 1rem; background: rgba(113, 185, 250, 0.05);">
	<div class="row between" style="align-items: center; margin-bottom: 0.75rem;">
		<h4 style="margin: 0;">👤 Operator Decision Required</h4>
		<span id="operator-rec-badge" class="badge" style="background: var(--green); font-size: 0.85rem; padding: 0.4rem 0.6rem;">✅ Ready</span>
	</div>

	<p id="operator-prompt" class="muted" style="margin-bottom: 1rem;"></p>

	<div class="row" style="gap: 0.5rem;">
		<button id="btn-approve-repair" class="primary" style="flex: 1; background: var(--green); border-color: #47b881;">
			✅ Approve & Execute
		</button>
		<button id="btn-reject-repair" style="flex: 1; background: #ff6b6b; border-color: #ff5252; color: white;">
			❌ Reject
		</button>
		<button id="btn-wait-repair" style="flex: 1;">
			⏳ Wait
		</button>
	</div>

	<details style="margin-top: 0.75rem;">
		<summary style="cursor: pointer; font-size: 0.85rem; color: var(--muted);">📝 Add Note (Optional)</summary>
		<textarea id="approval-note" placeholder="Explain your decision..." 
				  style="width: 100%; min-height: 50px; margin-top: 0.5rem; padding: 0.5rem; background: var(--panel); border: 1px solid var(--border); border-radius: 4px; color: var(--text); font-family: inherit; font-size: 0.9rem;">
		</textarea>
	</details>

	<div id="approval-status" class="note" style="display: none; margin-top: 0.75rem; background: rgba(115, 214, 174, 0.1); border-left: 3px solid var(--green);"></div>
</div>
"""
	},
	'timeline_repair_attempts': {
		'location': 'Resolver incidents - end of detail section',
		'description': 'Visual timeline of repair attempts with outcomes and durations',
		'content': """
<div id="repair-timeline-v233" class="card stack" style="margin: 1rem 0; padding: 1rem;">
	<h4 style="margin: 0 0 1rem 0;">⏱️ Repair Attempts Timeline</h4>

	<div id="timeline-container" style="position: relative; padding-left: 2.5rem;">
		<!-- Timeline entries populated by JavaScript -->
		<div style="color: var(--muted); font-size: 0.9rem;">No attempts yet.</div>
	</div>

	<style>
		#timeline-container::before {
			content: '';
			position: absolute;
			left: 1rem;
			top: 0;
			bottom: 0;
			width: 2px;
			background: var(--border);
		}

		.timeline-entry {
			display: flex;
			margin-bottom: 1.25rem;
			position: relative;
		}

		.timeline-marker {
			position: absolute;
			left: -2rem;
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
			flex-wrap: wrap;
		}

		.timeline-time {
			font-size: 0.8rem;
			color: var(--muted);
		}

		.timeline-status-badge {
			display: inline-block;
			font-size: 0.75rem;
			padding: 0.2rem 0.4rem;
			border-radius: 3px;
			background: var(--active);
			color: var(--accent);
			margin-left: 0.25rem;
		}

		.timeline-details {
			font-size: 0.85rem;
			color: var(--muted);
		}
	</style>
</div>
"""
	}
}

