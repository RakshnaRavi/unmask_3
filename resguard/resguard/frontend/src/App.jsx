import { useState } from "react";
import Header from "./components/Header";
import MetricCards from "./components/MetricCards";
import AlertBanner from "./components/AlertBanner";
import { LiveFeed, ClusterTable, AIAnalystPanel, TrafficChart, ReportModal } from "./components/index.jsx";
import { useResGuard } from "./hooks/useResGuard";

export default function App() {
  const {
    metrics, clusters, feed, activeAlert,
    aiAnalysis, isAnalyzing,
    simulateAttack, blockCluster, analyzeCluster,
    dismissAlert, generateReport, reportData, isReporting,
  } = useResGuard();

  const [feedFilter, setFeedFilter] = useState("all");
  const [showReport, setShowReport] = useState(false);

  const handleReport = async () => { await generateReport(); setShowReport(true); };

  return (
    <div className="app">
      <Header metrics={metrics} onSimulateAttack={simulateAttack} onGenerateReport={handleReport} isReporting={isReporting} />
      <main className="main">
        <MetricCards metrics={metrics} />
        {activeAlert && (
          <AlertBanner alert={activeAlert}
            onBlock={() => blockCluster(activeAlert.cluster_id)}
            onAnalyze={() => analyzeCluster(activeAlert.cluster)}
            onDismiss={dismissAlert} />
        )}
        {(aiAnalysis || isAnalyzing) && <AIAnalystPanel analysis={aiAnalysis} isLoading={isAnalyzing} />}
        <div className="panels">
          <LiveFeed feed={feed} filter={feedFilter} onFilterChange={setFeedFilter} />
          <ClusterTable clusters={clusters} onBlock={blockCluster} />
        </div>
        <TrafficChart feed={feed} />
      </main>
      {showReport && <ReportModal report={reportData} onClose={() => setShowReport(false)} />}
    </div>
  );
}
