export function isConflict(e: unknown): boolean {
  return (e as { response?: { status?: number } } | null)?.response?.status === 409
}

/** Returns the server's error text, or fallback when the response carries none. */
export function extractError(e: unknown, fallback: string): string {
  const data = (e as { response?: { data?: { error?: string; message?: string } } })?.response?.data
  // The scope middleware answers {"error":"forbidden","message":"missing scope …"}.
  return (data?.error === 'forbidden' && data.message) || data?.error || fallback
}
