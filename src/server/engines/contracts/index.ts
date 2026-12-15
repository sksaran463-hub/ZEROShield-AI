import type { EngineId } from '../../../shared/contracts/common.ts';

export interface EngineWarning {
  component: string;
  code: string;
  message: string;
  relativePath?: string;
}

export interface EngineExecutionContext {
  tenantId: string;
  projectId: string;
  snapshotId: string;
  analysisRunId: string;
  correlationId: string;
  signal: AbortSignal;
  budgetRemainingMs: number;
}

export interface EngineResult<TOutput> {
  engineId: EngineId;
  status: 'completed' | 'partial' | 'failed' | 'skipped';
  durationMs: number;
  warnings: EngineWarning[];
  data: TOutput;
}

export interface IAnalysisEngine<TInput, TOutput> {
  readonly engineId: EngineId;
  execute(ctx: EngineExecutionContext, input: TInput): Promise<EngineResult<TOutput>>;
}
