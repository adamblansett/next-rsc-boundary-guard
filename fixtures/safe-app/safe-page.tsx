export function SafeDashboardPage() {
  const items = [{ id: '1', label: 'Alpha' }];
  return (
    <ClientSummaryCard
      createdAtIso="2026-01-01T00:00:00.000Z"
      tags={['admin']}
      labels={items.map((item) => item.label)}
    />
  );
}

declare function ClientSummaryCard(props: Record<string, unknown>): unknown;
