'use client';

import 'server-only';
import { readFileSync } from 'node:fs';
import { PrismaClient } from '@prisma/client';

export function ServerImportWidget() {
  return Boolean(readFileSync) && Boolean(PrismaClient);
}
