export default function Header({ metrics, onSimulateAttack, onGenerateReport, isReporting }) {
  return (
    <header className="header">
      <div className="header-left">
        <div className="logo-mark" aria-hidden="true">🎭</div>
        <div>
          <h1 className="logo-name">UnMask</h1>
          <p className="logo-sub">AI-Powered Threat Detection Engine</p>
        </div>
      </div>
      <div className="header-right">
        <span className="pill pill-live">● Monitoring</span>
        <button className="btn btn-ghost" onClick={onGenerateReport} disabled={isReporting}>
          {isReporting ? "Generating..." : "AI Report"}
        </button>
        <button className="btn btn-danger" onClick={onSimulateAttack}>
          ⚡ Simulate Attack
        </button>
      </div>
    </header>
  );
}
