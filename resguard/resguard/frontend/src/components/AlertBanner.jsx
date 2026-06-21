export default function AlertBanner({ alert, onBlock, onAnalyze, onDismiss }) {
  return (
    <div className="alert-banner" role="alert">
      <div className="alert-header">
        <span className="alert-icon" aria-hidden="true">⚠</span>
        <span className="alert-title">ResProxy attack detected</span>
        <button className="btn-icon" onClick={onDismiss} aria-label="Dismiss alert">✕</button>
      </div>
      <p className="alert-message">{alert.message}</p>
      <div className="alert-actions">
        <button className="btn btn-danger" onClick={onBlock}>Block cluster</button>
        <button className="btn btn-ghost" onClick={onAnalyze}>AI deep analysis</button>
      </div>
    </div>
  );
}
