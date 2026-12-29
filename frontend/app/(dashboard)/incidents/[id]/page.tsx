import IncidentDetailView from "./incident-detail-view";

// Dashboard data is loaded on the client after session bootstrap, so a
// navigation intentionally shows the shell while the authenticated query runs.
export const instant = false;

export default async function IncidentDetailPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = await params;
  return <IncidentDetailView incidentId={id} />;
}
