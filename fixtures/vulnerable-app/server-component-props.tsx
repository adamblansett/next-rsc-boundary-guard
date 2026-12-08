export function ServerDashboardPage() {
  const createdAt = new Date();
  return (
    <ClientSummaryCard
      createdAt={new Date()}
      tags={new Set(['admin'])}
      accountId={BigInt(42)}
      onSelect={() => 'clicked'}
      fallbackDate={createdAt.toISOString()}
    />
  );
}

declare function ClientSummaryCard(props: Record<string, unknown>): unknown;
