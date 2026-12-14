// Types for the CRAB server API v1 and the schema-3 report fields the WebUI reads.

export const SEVERITIES = ["critical", "high", "medium", "low", "info", "unknown"] as const;
export type Severity = (typeof SEVERITIES)[number];

export const CATEGORIES = ["sast", "secrets", "iac", "sca", "container"] as const;
export type Category = (typeof CATEGORIES)[number];

export const REPORT_FORMATS = ["json", "sarif", "markdown", "html", "csv", "codequality", "vex"] as const;
export type ReportFormat = (typeof REPORT_FORMATS)[number] | "docx";

export const EXCEPTION_STATUSES = ["accepted", "false_positive", "not_affected"] as const;
export type ExceptionStatus = (typeof EXCEPTION_STATUSES)[number];

export const JUSTIFICATIONS = [
  "code_not_present",
  "code_not_reachable",
  "requires_configuration",
  "requires_dependency",
  "requires_environment",
  "protected_by_compiler",
  "protected_at_runtime",
  "protected_at_perimeter",
  "protected_by_mitigating_control",
] as const;
export type Justification = (typeof JUSTIFICATIONS)[number];

export type GlobalRole = "admin" | "member";
export type ProjectRole = "maintainer" | "viewer";

export type SeverityCounts = Record<Severity, number>;
export type CategoryCounts = Record<Category, number>;

export interface Page<T> {
  items: T[];
  total: number;
}

export interface Membership {
  project: string;
  role: ProjectRole;
}

export interface User {
  id: number | string;
  username: string;
  role: GlobalRole;
  active: boolean;
  created_at?: string;
  memberships?: Membership[];
}

export interface LoginResponse {
  token: string;
  expires_at: string;
  user: User;
}

export interface PolicyViolation {
  gate: string;
  count: number;
  limit?: number;
}

export interface ScanSummary {
  id: number | string;
  project: string;
  revision: string | null;
  branch: string | null;
  source: string | null;
  status: "passed" | "failed" | "incomplete";
  /** Same rule as the report's coverage summary; null while the server has not processed the scan, absent on older servers. */
  coverage_complete?: boolean | null;
  created_at: string;
  counts: SeverityCounts;
  categories: CategoryCounts;
  total: number;
  suppressed: number;
  new: number | null;
  policy: { passed: boolean; violations: PolicyViolation[] };
  url?: string;
}

export interface ReportImport {
  input: number;
  producer: string;
  origin: "engine" | "report" | "manifest";
  status: "complete" | "partial" | "failed" | "imported" | "skipped";
  reason?: string;
  producer_version: string | null;
  rule_pack: string | null;
  targets: number | null;
}

export interface ReportError {
  reason: string;
  path?: string;
  input?: number;
  producer?: string;
}

export interface PolicyResult {
  passed: boolean;
  source: "default" | "policy-file";
  minimum_severity: Severity | "none";
  new_only: boolean;
  include_review: boolean;
  actionable: number;
  suppressed: number;
  disabled_findings: number;
  violations: PolicyViolation[];
  expired_exceptions: { fingerprint: string; expires: string }[];
  stale_exceptions: string[];
}

export interface PackageRef {
  ecosystem?: string;
  name: string;
  version: string | null;
  purl: string | null;
}

export interface FixedFinding {
  fingerprint: string;
  producer: string;
  rule: string;
  severity: Severity;
  category: Category;
  path: string | null;
  line: number | null;
  package?: PackageRef;
}

export interface Comparison {
  base_revision: string | null;
  new: number;
  unchanged: number;
  fixed: FixedFinding[];
  unverified?: FixedFinding[];
}

/** A built-in scope: a parser family (sql, mojo, jinja) from `parser_coverage`, or a container scope
 * (dockerfile, compose, image-config) from `container_coverage`. */
export interface BuiltinScope {
  status: string;
  targets: number;
  findings: number;
  reasons: string[];
}

export const OWNERSHIP_STATES = ["matched", "shared", "unmatched", "no_path"] as const;
export type OwnershipState = (typeof OWNERSHIP_STATES)[number];

/** The service-map and CODEOWNERS sources a scan's ownership came from. */
export interface ScanOwnership {
  root_prefix: string;
  service_map: { version: number; sha256: string; services: number } | null;
  codeowners: {
    status: "complete" | "not_found";
    path: string | null;
    sha256?: string | null;
    rules?: number;
    ignored_lines?: number;
  } | null;
  /** Distinct service names over the whole scan. */
  services: string[];
  /** Distinct owners over the whole scan. */
  owners: string[];
}

export interface FindingOwnership {
  service: OwnershipState;
  services: string[];
  owners: string[];
  owner_source: "codeowners" | "service_map" | null;
}

export interface ScanDetail extends ScanSummary {
  imports: ReportImport[];
  parser_coverage?: Record<string, BuiltinScope>;
  container_coverage?: Record<string, BuiltinScope>;
  errors: ReportError[];
  policy: PolicyResult & { passed: boolean; violations: PolicyViolation[] };
  comparison: Comparison | null;
  target: string;
  repository: string | null;
  tool: { name: string; version: string };
  has_sbom: boolean;
  producers: string[];
  /** History stream of this scan; null while the server has not processed it yet. */
  stream_id: number | null;
  scanned_at: string;
  /** Null when no finding of the scan carries ownership. */
  ownership: ScanOwnership | null;
}

export interface FindingException {
  status: ExceptionStatus;
  reason: string;
  reviewer: string;
  expires?: string | null;
  ticket?: string | null;
  justification?: Justification | null;
}

export interface DependencyPathNode {
  ref: string;
  name: string;
  version: string | null;
}

export type DependencyPathStatus =
  | "available"
  | "truncated"
  | "no_root"
  | "unmatched_component"
  | "ambiguous_component"
  | "no_path"
  | "not_supplied"
  | "unsupported_manifest"
  | "unreadable_manifest";

/** Installed-component paths from the manifest's root to the package (scan --dependency-graph or
 * --derive-dependency-paths). */
export interface DependencyPaths {
  /** Unknown tokens from newer reports are kept as strings. */
  status: DependencyPathStatus | string;
  paths: DependencyPathNode[][];
}

/** One statically observed first-party call of an affected symbol. */
export interface ReachabilityCall {
  symbol: string;
  path: string;
  line: number;
  /** 1-based character column. */
  column: number;
}

export type ReachabilityStatus = "observed" | "not_observed" | "unknown";

/** Python advisory reachability evidence (scan --advisory-symbols). */
export interface Reachability {
  /** Unknown tokens from newer reports are kept as strings. */
  status: ReachabilityStatus | string;
  analysis: string;
  /** Directory of the finding's manifest; null without a manifest. */
  scope: string | null;
  files: number;
  metadata: { source: string; as_of: string; advisories: string[] } | null;
  symbols: string[];
  symbol_count: number;
  calls: ReachabilityCall[];
  call_count: number;
  reasons: string[];
}

export interface Finding {
  fingerprint: string;
  producer: string;
  producer_version: string | null;
  rule_pack: string | null;
  module: string;
  category: Category;
  kind: "vulnerability" | "review";
  rule: string;
  severity: Severity;
  original_severity: string;
  message: string;
  path: string | null;
  line: number | null;
  end_line?: number;
  column?: number;
  end_column?: number;
  cwe?: string[];
  help_uri?: string;
  confidence?: string;
  resource?: string;
  framework?: string;
  package?: PackageRef;
  manifest?: string | null;
  image_digest?: string;
  aliases?: string[];
  risk_type?: "vulnerability" | "malicious" | "license";
  fixed_version?: string;
  cvss?: { score: number; vector: string | null; source: string | null };
  epss?: { score: number; percentile: number | null; date: string | null };
  kev?: boolean;
  license?: string;
  new?: boolean;
  suppressed: boolean;
  status?: "open" | "suppressed";
  exception?: FindingException | null;
  /** False for a credential finding without a credential identity; absent from older servers. */
  exception_eligible?: boolean;
  ownership?: FindingOwnership;
  /** Absent from reports scanned without --dependency-graph or --derive-dependency-paths. */
  dependency_paths?: DependencyPaths;
  /** Absent from reports scanned without --advisory-symbols. */
  reachability?: Reachability;
}

export interface CompareResult {
  base: ScanSummary;
  head: ScanSummary;
  new: Finding[];
  fixed: Finding[];
  unverified?: Finding[];
  unchanged: number;
}

export interface ProjectException {
  fingerprint: string;
  status: ExceptionStatus;
  justification: Justification | null;
  reason: string;
  reviewer: string;
  expires: string | null;
  ticket: string | null;
  created_at: string;
  updated_at: string;
}

export const HISTORY_STATUSES = ["open", "unverified", "resolved"] as const;
export type HistoryStatus = (typeof HISTORY_STATUSES)[number];

export interface HistoryStream {
  id: number;
  target: string;
  repository: string | null;
  branch: string | null;
  /** "" for the repository root, "path:<dir>" for server path jobs, null for legacy uploads. */
  scan_root: string | null;
  /** Retention deleted scans of this stream: scans that ran before its newest state no longer change it. */
  truncated?: boolean;
}

export interface HistoryPoint {
  scan_id: number;
  at: string;
  /** False when the scan was deleted. */
  available?: boolean;
}

export interface HistoryEvent extends HistoryPoint {
  event: "detected" | "present" | "missing" | "resolved" | "reopened";
}

/** One fingerprint's lifecycle in one history stream. */
export interface FindingHistoryEntry {
  fingerprint: string;
  stream: HistoryStream;
  status: HistoryStatus;
  identity: "stable" | "tracking";
  first_seen: HistoryPoint;
  last_seen: HistoryPoint;
  absent_since: HistoryPoint | null;
  resolved: HistoryPoint | null;
  reopened: number;
  events: HistoryEvent[];
  events_truncated: boolean;
  rule: string;
  producer: string;
  severity: Severity;
  category: Category;
  path: string | null;
  review: ProjectException | null;
}

export interface RemediationEntry extends FindingHistoryEntry {
  owners: string[];
  remediation: { started_at: string | null; due_at: string | null; age_days: number | null; overdue: boolean | null; state: string };
}
export interface RemediationPage extends Page<RemediationEntry> {
  pending: boolean;
  insufficient_history: number;
  unowned: number;
}

export interface ProjectFindingsPage extends Page<FindingHistoryEntry> {
  /** True while scans of the project still wait for history processing. */
  pending: boolean;
}

export interface FindingHistory {
  fingerprint: string;
  review: ProjectException | null;
  streams: FindingHistoryEntry[];
}

export interface ProjectFindingsQuery {
  status?: readonly HistoryStatus[];
  branch?: string;
  severity?: Severity | "";
}

export interface ExceptionInput {
  status: ExceptionStatus;
  reason: string;
  justification?: Justification;
  expires?: string;
  ticket?: string;
}

export interface Project {
  key: string;
  name: string;
  repository_url?: string | null;
  default_branch?: string | null;
  /** Admin-set directory that non-admin path jobs and schedules must stay inside. */
  scan_path?: string | null;
  latest_scan?: ScanSummary | null;
  /** The scan whose figures dashboards show: the newest scan that evaluated what the previous one did. */
  posture_scan?: ScanSummary | null;
  role?: "admin" | ProjectRole | null;
}

export interface ProjectInput {
  key?: string;
  name: string;
  repository_url?: string | null;
  default_branch?: string | null;
  scan_path?: string | null;
}

export interface Member {
  user_id: number | string;
  username: string;
  role: ProjectRole;
}

/** A user a maintainer may add to a project, from `GET /projects/{key}/candidates`. */
export interface MemberCandidate {
  id: number | string;
  username: string;
}

export type TokenScope = "scan:upload" | "worker" | "read";

export interface ApiToken {
  id: number | string;
  name: string;
  scopes: TokenScope[];
  project: string | null;
  created_at: string;
  last_used_at?: string | null;
  created_by?: string | null;
  prefix?: string;
}

export interface CreatedToken extends ApiToken {
  token: string;
}

export interface TokenInput {
  name: string;
  scopes: TokenScope[];
  project?: string;
}

export type JobSource = { type: "path"; path: string } | { type: "git"; url: string; ref?: string };

export interface JobOptions {
  engines?: string;
  sbom?: boolean;
  fail_on?: string;
}

export type JobStatus = "queued" | "running" | "succeeded" | "failed" | "cancelled";

export interface Job {
  id: number | string;
  project: string;
  status: JobStatus;
  source: JobSource;
  options: JobOptions;
  worker: string | null;
  attempts: number;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  scan_id: number | string | null;
  error: string | null;
  schedule_id?: number | string | null;
}

export interface JobInput {
  source: JobSource;
  options: JobOptions;
}

export interface Schedule {
  id: number | string;
  project: string;
  cron: string;
  source: JobSource;
  options: JobOptions;
  enabled: boolean;
  next_run_at: string | null;
  last_run_at: string | null;
  skipped_runs?: number;
  last_skipped_at?: string | null;
}

export interface ScheduleInput {
  cron: string;
  source: JobSource;
  options: JobOptions;
  enabled: boolean;
}

export interface Worker {
  name: string;
  last_seen_at: string | null;
  current_job: number | string | null;
  active: boolean;
  capabilities?: { git?: boolean };
}

export interface TrendPoint {
  date: string;
  counts: SeverityCounts;
}

export interface TopRule {
  producer: string;
  rule: string;
  count: number;
}

export interface TopPackage {
  name: string;
  version: string | null;
  purl: string | null;
  count: number;
}

export interface Dashboard {
  projects: number;
  scans: number;
  counts: SeverityCounts;
  categories: CategoryCounts;
  policy: { passed: number; failed: number; incomplete: number };
  projects_summary: { key: string; name: string; latest_scan: ScanSummary | null; posture_scan?: ScanSummary | null }[];
  trend: TrendPoint[];
  top_rules: TopRule[];
  top_packages: TopPackage[];
}

/** Why a project's dashboard shows an older scan than its latest one. */
export interface PostureGap {
  reasons: string[];
  missing_producers: string[];
}

export interface ProjectDashboard {
  project?: string;
  latest_scan: ScanSummary | null;
  posture_scan?: ScanSummary | null;
  posture_gap?: PostureGap | null;
  counts: SeverityCounts;
  categories: CategoryCounts;
  policy: { passed: number; failed: number; incomplete: number };
  trend: TrendPoint[];
  top_rules: TopRule[];
  top_packages: TopPackage[];
  recent_scans: ScanSummary[];
}

export interface FindingFilters {
  severity: Severity | "";
  category: Category | "";
  status: "open" | "suppressed" | "";
  producer: string;
  kind: "vulnerability" | "review" | "";
  new: "true" | "false" | "";
  service: string;
  /** An owner, or "none" for unowned findings. */
  owner: string;
  ownership: OwnershipState | "";
  q: string;
}

export const EMPTY_FILTERS: FindingFilters = {
  severity: "",
  category: "",
  status: "",
  producer: "",
  kind: "",
  new: "",
  service: "",
  owner: "",
  ownership: "",
  q: "",
};
