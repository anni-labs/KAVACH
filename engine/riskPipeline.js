/**
 * KAVACH Unified Explainable Risk Decision Pipeline
 * Strictly distinguishes rule/heuristic risk scores (`riskScore`, 0-99)
 * from genuine ML probabilities (`modelProbability`, null when no ML model ran),
 * provides structured risk contributions, limitations, and replaces misleading
 * "SAFE" labels with `LOW_RISK_VERDICT`.
 */

export const LOW_RISK_VERDICT = 'LOW RISK — No Known Threat Signals Detected';

export function buildUnifiedRiskDecision({
  heuristicScore = 0,
  modelProbability = null,
  triggers = [],
  entities = {},
  scamType = '',
  processingMode = 'hosted',
  limitations = [],
  baseActions = [],
  verdictOverride = null
} = {}) {
  const riskScore = Math.max(0, Math.min(99, Math.round(Number(heuristicScore) || 0)));
  const cleanModelProb =
    typeof modelProbability === 'number' && Number.isFinite(modelProbability)
      ? Math.max(0, Math.min(100, Math.round(modelProbability * 10) / 10))
      : null;

  const verdict =
    verdictOverride ||
    (riskScore >= 70 ? 'CRITICAL' : riskScore >= 20 ? 'CAUTION' : LOW_RISK_VERDICT);

  const normalizedSignals = (Array.isArray(triggers) ? triggers : []).map((t, idx) => ({
    id: String(t.id || `signal_${idx + 1}`),
    category: String(t.category || t.title || t.metric || 'Signal'),
    weight: Number.isFinite(Number(t.weight)) ? Number(t.weight) : 0,
    severity:
      t.severity ||
      (Number(t.weight) >= 70 || t.status === 'WARNING' ? 'HIGH' : Number(t.weight) >= 35 ? 'MEDIUM' : 'INFO'),
    reason: String(t.reason || t.detail || '')
  }));

  const totalWeight = normalizedSignals.reduce((acc, s) => acc + Math.max(0, s.weight), 0);
  const riskContributions = normalizedSignals.map((s) => ({
    signalId: s.id,
    label: s.category,
    weight: s.weight,
    sharePct: totalWeight > 0 ? Math.round((Math.max(0, s.weight) / totalWeight) * 100) : 0
  }));

  const defaultLimitations = [
    cleanModelProb === null
      ? 'Heuristic rule score (0-99) indicates structural fraud patterns, not a calibrated ML probability.'
      : 'Heuristic transcript score and local CPU ONNX model output are reported separately; neither guarantees fraud absence.',
    processingMode === 'browser-local'
      ? 'Processed locally inside your browser session without server persistence.'
      : processingMode.includes('external-ai')
      ? 'Includes consented, redacted summary context sent to external AI/reputation APIs.'
      : 'Evaluated on local/hosted KAVACH server without contacting suspicious external links.',
    'Low risk verdicts do not certify counterparty identity or transaction safety.'
  ];

  const mergedLimitations = [...new Set([...(Array.isArray(limitations) ? limitations : []), ...defaultLimitations])];
  const recommendedActions = [
    ...new Set(
      (Array.isArray(baseActions) ? baseActions : []).filter((a) => typeof a === 'string' && a.trim().length > 0)
    )
  ];

  return {
    riskScore,
    heuristicScore: riskScore,
    modelProbability: cleanModelProb,
    verdict,
    scamType: scamType || normalizedSignals[0]?.category || 'No known indicators detected',
    processingMode,
    signals: normalizedSignals,
    riskContributions,
    evidence: {
      upis: Array.isArray(entities.upis) ? entities.upis : [],
      phones: Array.isArray(entities.phones) ? entities.phones : [],
      urls: Array.isArray(entities.urls) ? entities.urls : [],
      emails: Array.isArray(entities.emails) ? entities.emails : []
    },
    limitations: mergedLimitations,
    recommendedActions
  };
}
