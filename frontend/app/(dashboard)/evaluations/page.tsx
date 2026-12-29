import EvaluationsView from "./evaluations-view";

// Dashboard data is loaded on the client after session bootstrap, so a
// navigation intentionally shows the shell while the authenticated query runs.
export const instant = false;

export default function EvaluationsPage() {
  return <EvaluationsView />;
}
