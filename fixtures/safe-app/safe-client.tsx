'use client';

import type { User } from '@prisma/client';

export function SafeClientPanel(props: { user: Pick<User, 'id' | 'email'>; onRefresh: () => void }) {
  const apiUrl = process.env.NEXT_PUBLIC_API_URL ?? '/api';
  return `${apiUrl}:${props.user.id}:${typeof props.onRefresh}`;
}
