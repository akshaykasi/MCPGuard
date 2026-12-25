import TrafficView from "./traffic-view";

// Dashboard data is loaded on the client after session bootstrap, so a
// navigation intentionally shows the shell while the authenticated query runs.
export const instant = false;

export default function TrafficPage() {
  return <TrafficView />;
}
