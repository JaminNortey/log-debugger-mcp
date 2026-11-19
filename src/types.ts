export type LogSourceType = "docker" | "github_actions" | "local_file" | "raw_text";

export type TraceLanguage =
  | "nodejs"
  | "python"
  | "go"
  | "java"
  | "rust"
  | "docker"
  | "github_actions"
  | "shell"
  | "generic";

export type FailureSeverity = "critical" | "error" | "warning";

export type DiagnosisCategory =
  | "container-oom"
  | "container-entrypoint"
  | "networking"
  | "permissions"
  | "dependency"
  | "build-error"
  | "runtime-exception"
  | "ci-config"
  | "filesystem"
  | "database"
  | "auth-secrets"
  | "resource-exhaustion"
  | "test-failure"
  | "unknown";

export interface StackFrame {
  file?: string;
  line?: number;
  column?: number;
  functionName?: string;
  raw: string;
}

export interface ExtractedTrace {
  id: string;
  language: TraceLanguage;
  severity: FailureSeverity;
  errorType: string;
  message: string;
  rawTrace: string;
  frames: StackFrame[];
  lineStart: number;
  lineEnd: number;
  occurrences: number;
  contextBefore: string[];
  contextAfter: string[];
}

export interface CodeContext {
  originalPath: string;
  resolvedPath: string;
  targetLine: number;
  snippet: string;
}

export interface ProposedFix {
  title: string;
  description: string;
  confidence: "high" | "medium" | "low";
  commands?: string[];
  codeOrConfigSuggestion?: string;
  verificationSteps?: string[];
}

export interface Diagnosis {
  ruleId: string;
  category: DiagnosisCategory;
  severity: FailureSeverity;
  confidence: "high" | "medium" | "low";
  rootCause: string;
  evidence: string[];
  proposedFixes: ProposedFix[];
  relatedTraceIds: string[];
}

export interface SourceMetadata {
  sourceType: LogSourceType;
  sourceLabel: string;
  timestamp?: string;
  exitCode?: number | null;
  oomKilled?: boolean;
  status?: string;
  extra?: Record<string, unknown>;
}

export interface AnalysisReport {
  source: SourceMetadata;
  summary: {
    totalLinesScanned: number;
    tracesFound: number;
    uniqueTraces: number;
    diagnosesFound: number;
    highestSeverity: FailureSeverity | "none";
  };
  traces: ExtractedTrace[];
  diagnoses: Diagnosis[];
  codeContexts: CodeContext[];
  truncated: boolean;
}

export interface DockerContainerInfo {
  id: string;
  shortId: string;
  name: string;
  image: string;
  state: string;
  status: string;
  exitCode: number | null;
  oomKilled: boolean;
  restartCount: number;
  startedAt?: string;
  finishedAt?: string;
  healthStatus?: string;
  command?: string;
}

export interface GitHubWorkflowRun {
  id: number;
  name: string;
  workflowName?: string;
  status: string;
  conclusion: string | null;
  branch: string;
  event: string;
  runNumber: number;
  htmlUrl: string;
  createdAt: string;
  updatedAt: string;
  headSha: string;
  headCommitMessage?: string;
}

export interface GitHubJobStep {
  name: string;
  status: string;
  conclusion: string | null;
  number: number;
}

export interface GitHubWorkflowJob {
  id: number;
  name: string;
  status: string;
  conclusion: string | null;
  htmlUrl: string;
  startedAt?: string;
  completedAt?: string;
  steps: GitHubJobStep[];
}

export interface LocalLogCandidate {
  path: string;
  relativePath: string;
  sizeBytes: number;
  modifiedAt: string;
  errorScore: number;
  sampleErrors: string[];
}
