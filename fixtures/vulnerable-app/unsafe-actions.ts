'use server';

export async function updateEmailUnsafe(payload: { email: string }) {
  try {
    return {
      email: payload.email,
      updatedAt: new Date(),
    };
  } catch (err) {
    return {
      ok: false,
      stack: err instanceof Error ? err.stack : undefined,
    };
  }
}
