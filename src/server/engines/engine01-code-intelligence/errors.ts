export class ArchiveSecurityError extends Error {
  constructor(
    public readonly code: string,
    message: string,
    public readonly statusCode: number = 400
  ) {
    super(message);
    this.name = 'ArchiveSecurityError';
  }
}

export class Engine01TimeoutError extends Error {
  constructor(message = 'Engine 01 analysis exceeded its execution time budget.') {
    super(message);
    this.name = 'Engine01TimeoutError';
  }
}
