'use client';

export function EnvLeakWidget() {
  const publicName = process.env.NEXT_PUBLIC_APP_NAME;
  const dbUrl = process.env.DATABASE_URL;
  return `${publicName ?? 'app'}:${dbUrl ?? ''}`;
}
