import type { UserRole } from "./roles";

/** Ecosystem challenge & protocol constraints shared across UI validation and policy views. */
export const ECOSYSTEM_CONSTRAINTS = {
  EXAMINATION_CENTRES: 500,
  QUESTION_BANK_SIZE: 3000,
  TOPICS_COUNT: 10,
  SETTERS_COUNT: 40,
  QUESTIONS_PER_SETTER_POOL: 75,
  QUESTIONS_PER_PAPER: 90,
  QUESTIONS_PER_TOPIC: 9,
  MAX_QUESTIONS_PER_SETTER_IN_PAPER: 6,
  MARKS_PER_QUESTION: 1,
  TOTAL_TRUSTEES: 5,
  MIN_TRUSTEE_QUORUM: 3,
  MAX_OFFLINE_SIGNED_PAYLOAD_BYTES: 200,
} as const;

export const DEFAULT_EXAM_TOPICS = [
  "Topic 01: Algorithms & Complexity",
  "Topic 02: Data Structures",
  "Topic 03: Operating Systems",
  "Topic 04: Computer Networks",
  "Topic 05: Database Systems",
  "Topic 06: Cryptography & Security",
  "Topic 07: Software Engineering",
  "Topic 08: Theory of Computation",
  "Topic 09: Computer Architecture",
  "Topic 10: Distributed Systems",
] as const;

export type DifficultyLevel = "easy" | "medium" | "hard";

export interface HealthResponse {
  status: string;
  service: string;
  environment: string;
  firebase_configured: boolean;
  firebase_initialized: boolean;
}

export type SecurityConfigState =
  | "CONFIGURED"
  | "NOT CONFIGURED"
  | "INVALID"
  | "CONNECTION FAILED"
  | "NOT REQUIRED";

export type SecurityStatusMap = Record<string, SecurityConfigState>;

export interface AuthRegisterRequest {
  email: string;
  password: string;
  full_name?: string | null;
}

export interface AuthLoginRequest {
  email: string;
  password: string;
}

export interface AuthUserPayload {
  uid: string;
  email: string;
  role: UserRole;
  centre_id?: string | null;
  active: boolean;
  admin_slot?: number | null;
  approval_status?: "pending" | "approved" | "rejected";
  expires_at_utc?: string | null;
}

export type NormalRegistrationRole =
  | "question_setter"
  | "trustee"
  | "examination_centre"
  | "investigation_team";

export interface PendingRegisterRequest {
  full_name: string;
  email: string;
  password: string;
  requested_role: NormalRegistrationRole;
  organization: string;
  supporting_info: string;
  centre_id?: string | null;
}

export interface PendingRegisterResponse {
  request_id: string;
  uid: string;
  email: string;
  full_name: string;
  requested_role: UserRole;
  organization: string;
  approval_status: "pending" | "approved" | "rejected";
  authenticated: boolean;
  message: string;
}

export interface RegistrationStatusCheckRequest {
  email: string;
  password: string;
}

export interface RegistrationStatusCheckResponse {
  request_id: string;
  email: string;
  requested_role: UserRole;
  approval_status: "pending" | "approved" | "rejected";
  approvals_count: number;
  required_approvals: number;
  rejection_reason?: string | null;
  notification_message: string;
}

export interface SuperAdminLoginRequest {
  email: string;
  password: string;
  admin_code: string;
}

export interface AuthSessionResponse {
  authenticated: boolean;
  user: AuthUserPayload;
  access_token?: string | null;
  token_type: string;
  expires_at_utc: string;
}

export interface AuthLogoutResponse {
  authenticated: boolean;
  message: string;
}

export interface ValidationErrorDetail {
  loc: Array<string | number>;
  msg: string;
  type: string;
}

export interface ErrorResponsePayload {
  error_code: string;
  message: string;
  detail?: string | ValidationErrorDetail[] | null;
  timestamp_utc?: string;
}

export interface UserProfileResponse {
  uid: string;
  email: string;
  role: UserRole;
  centre_id?: string | null;
  active: boolean;
  admin_slot?: number | null;
  approval_status?: "pending" | "approved" | "rejected";
  full_name?: string | null;
  organization?: string | null;
}

export interface AdminDecisionRecord {
  admin_uid: string;
  admin_slot?: number | null;
  approved: boolean;
  reason?: string | null;
  decided_at_utc: string;
}

export interface RegistrationApprovalItem {
  request_id: string;
  uid: string;
  email: string;
  full_name: string;
  requested_role: UserRole;
  organization: string;
  supporting_info: string;
  centre_id?: string | null;
  status: "pending" | "approved" | "rejected";
  approvals_count: number;
  required_approvals: number;
  decisions: AdminDecisionRecord[];
  rejection_reason?: string | null;
  notification_message: string;
  created_at_utc: string;
}

export interface DualAdminDecisionRequest {
  approved: boolean;
  reason?: string | null;
  admin_code?: string | null;
}

export interface UserRoleAssignRequest {
  uid: string;
  role: UserRole;
  centre_id?: string | null;
}

export type ExamLifecycleStatus = "scheduled" | "ready" | "active" | "completed" | "cancelled";

export interface ExamCreateRequest {
  exam_id: string;
  title: string;
  subject_code: string;
  scheduled_start_utc: string;
  scheduled_end_utc: string;
  required_trustee_quorum: number;
  paper_id?: string | null;
  assigned_centre_ids?: string[];
}

export interface ExamStatusResponse {
  exam_id: string;
  title: string;
  subject_code: string;
  status: ExamLifecycleStatus;
  scheduled_start_utc: string;
  scheduled_end_utc: string;
  required_trustee_quorum: number;
  paper_id?: string | null;
  assigned_centre_ids?: string[];
}

export interface ExamStatusUpdateRequest {
  status: ExamLifecycleStatus;
}

export interface ExamAssignCentresRequest {
  paper_id: string;
  centre_ids: string[];
}

export interface AuditLogEntry {
  log_id: string;
  timestamp_utc: string;
  actor_uid: string;
  actor_role: UserRole;
  action: string;
  resource_id: string;
  outcome: string;
  integrity_hash?: string | null;
}

export interface QuestionItem {
  question_id: string;
  prompt: string;
  marks: number;
  topic: string;
  setter_id: string;
  difficulty: DifficultyLevel;
}

export interface PaperQuestionRecord {
  question_number: number;
  question_id: string;
  subject: string;
  topic: string;
  question: string;
  option_A: string;
  option_B: string;
  option_C: string;
  option_D: string;
  difficulty?: "Easy" | "Medium" | "Hard" | null;
  setter_id?: string | null;
}

export interface AnswerKeyRecord {
  question_id: string;
  correct_option: "A" | "B" | "C" | "D";
  explanation: string;
}

export interface QuestionBankEntry {
  question_id: string;
  subject: string;
  topic: string;
  question: string;
  option_A: string;
  option_B: string;
  option_C: string;
  option_D: string;
  correct_option: "A" | "B" | "C" | "D";
  explanation: string;
  difficulty?: "Easy" | "Medium" | "Hard" | null;
  setter_id?: string | null;
}

export interface ValidationCheckItem {
  name: string;
  passed: boolean;
  detail: string;
}

export interface PaperValidationReport {
  source_id: string;
  valid: boolean;
  total_questions: number;
  unique_question_ids: number;
  unique_question_texts: number;
  duplicate_question_ids: number;
  duplicate_question_texts: number;
  invalid_options_count: number;
  missing_or_invalid_answers_count: number;
  topic_counts: Record<string, number>;
  difficulty_metadata_present: boolean;
  setter_metadata_present: boolean;
  checks: ValidationCheckItem[];
  subject_matter_verified: boolean;
  disclaimer: string;
}

export interface ArchiveSetMetadata {
  set_id: string;
  set_number: number;
  is_original_set: boolean;
  question_count: number;
  answer_key_count: number;
  topics_count: number;
  duplicate_question_texts: number;
  student_paper_sha256: string;
  validation_valid: boolean;
}

export interface ArchiveSetListResponse {
  total_sets: number;
  original_set_id: string;
  sets: ArchiveSetMetadata[];
}

export interface PaperMetadataResponse {
  paper_id: string;
  source: "archive" | "generated";
  exam_id?: string | null;
  set_number?: number | null;
  is_original_set: boolean;
  question_count: number;
  topics_count: number;
  topic_distribution: Record<string, number>;
  setter_distribution?: Record<string, number> | null;
  difficulty_distribution?: Record<string, number> | null;
  paper_sha256: string;
  validation_valid: boolean;
  has_answer_key: boolean;
}

export interface StudentPaperResponse {
  paper_id: string;
  source: "archive" | "generated";
  set_number?: number | null;
  is_original_set: boolean;
  exam_id?: string | null;
  question_count: number;
  paper_sha256: string;
  questions: PaperQuestionRecord[];
  validation: PaperValidationReport;
  answer_key_included: boolean;
}

export interface PaperPreviewResponse {
  paper_id: string;
  source: "archive" | "generated";
  question_count: number;
  sample_size: number;
  questions: PaperQuestionRecord[];
  validation: PaperValidationReport;
  answer_key_included: boolean;
}

export interface ConfidentialAnswerKeyResponse {
  paper_id: string;
  source: "archive" | "generated";
  answer_key_count: number;
  confidential: boolean;
  answer_keys: AnswerKeyRecord[];
}

export interface PaperValidateRequest {
  set_id?: string | null;
  paper_id?: string | null;
  questions?: PaperQuestionRecord[] | null;
  answer_keys?: AnswerKeyRecord[] | null;
  expected_topics?: number;
  per_topic?: number;
  per_difficulty?: number;
  max_per_setter?: number;
  require_difficulty_and_setter?: boolean;
}

export interface T5ModelStatus {
  model_name: string;
  transformers_installed: boolean;
  torch_installed: boolean;
  download_enabled: boolean;
  loaded: boolean;
  device: string;
  fallback_reason?: string | null;
}

export interface T5StemGenerateRequest {
  context: string;
  difficulty?: DifficultyLevel;
  qtype?: string;
  answer?: string;
  max_length?: number;
  num_beams?: number;
}

export interface T5StemGenerateResponse {
  model_name: string;
  prompt_used: string;
  generated_question: string;
  note: string;
}

export interface PaperGenerateRequest {
  exam_id: string;
  subject_code: string;
  topic_distribution: Record<string, number>;
  setter_ids: string[];
  total_questions: number;
  questions_per_topic: number;
  max_questions_per_setter: number;
  difficulty_distribution?: Record<DifficultyLevel, number> | null;
  total_marks: number;
  question_pool?: QuestionBankEntry[] | null;
  seed?: number | null;
}

export interface PaperDraftResponse {
  paper_id: string;
  exam_id: string;
  version: number;
  status: "draft" | "validated" | "watermarked" | "sealed";
  validation_status: "pending" | "valid" | "invalid";
  total_questions: number;
  topic_distribution: Record<string, number>;
  setter_distribution: Record<string, number>;
  difficulty_distribution?: Record<string, number> | null;
  paper_sha256?: string | null;
  questions: QuestionItem[];
  validation?: PaperValidationReport | null;
}

export interface WatermarkEmbedRequest {
  paper_id: string;
  centre_ids: string[];
}

export interface SealPaperResponse {
  paper_id: string;
  exam_id: string;
  sealed_sha256: string;
  centre_count: number;
  status: string;
}

export interface VaultSealRequest {
  paper_id: string;
  exam_id: string;
  quorum_threshold: number;
  total_trustees: number;
}

export interface TrusteeApprovalRequest {
  paper_id: string;
  exam_id: string;
  trustee_id?: string | null;
  approved: boolean;
  reason?: string | null;
}

export interface QuorumStatusResponse {
  paper_id: string;
  exam_id: string;
  required_approvals: number;
  current_approvals: number;
  distinct_trustee_ids: string[];
  quorum_met: boolean;
  status: "sealed" | "pending_approvals" | "quorum_met" | "released" | "rejected";
}

export interface ReleaseAuthorizationResponse {
  paper_id: string;
  exam_id: string;
  authorized: boolean;
  quorum_met: boolean;
  audit_hash?: string | null;
  released_at_utc?: string | null;
}

export interface TrusteeDecisionItem {
  paper_id: string;
  exam_id: string;
  approved: boolean;
  reason?: string | null;
  decided_at_utc: string;
  paper_status: "sealed" | "pending_approvals" | "quorum_met" | "released" | "rejected";
}

export interface PendingApprovalPaperItem {
  paper_id: string;
  exam_id: string;
  status: "sealed" | "pending_approvals" | "quorum_met" | "released" | "rejected";
  required_approvals: number;
  current_approvals: number;
  total_trustees: number;
  distinct_trustee_ids: string[];
  quorum_met: boolean;
  audit_hash?: string | null;
  released_at_utc?: string | null;
  my_decision?: TrusteeDecisionItem | null;
}

export interface PendingApprovalsListResponse {
  total_papers: number;
  papers: PendingApprovalPaperItem[];
}

export interface TrusteeDecisionHistoryResponse {
  trustee_uid: string;
  total_decisions: number;
  decisions: TrusteeDecisionItem[];
}

export interface FingerprintRegisterRequest {
  paper_id: string;
  centre_id: string;
  variant_hash: string;
  embedding_version?: string | null;
}

export interface FingerprintRegisterResponse {
  registered: boolean;
  paper_id: string;
  centre_id: string;
}

export type LeakDocumentMimeType =
  | "text/plain"
  | "application/pdf"
  | "image/png"
  | "image/jpeg";

export interface LeakScanRequest {
  exam_id: string;
  document_name: string;
  document_mime_type: LeakDocumentMimeType;
  suspected_text?: string | null;
  document_sha256?: string | null;
  source_label?: string | null;
}

export interface LeakMatchItem {
  paper_id: string;
  question_id?: string | null;
  centre_id?: string | null;
  candidate_source?: string | null;
  confidence_score: number;
  similarity_score: number;
  matched_fingerprint?: string | null;
  classification?: "EXACT_MATCH" | "PARAPHRASED_LEAK" | "SUSPICIOUS" | "NO_LEAK" | null;
}

export interface LeakTraceReportResponse {
  scan_id: string;
  exam_id: string;
  document_name: string;
  investigation_status: "queued" | "completed" | "inconclusive" | "confirmed_leak";
  leak_detected: boolean;
  overall_risk?: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  detection_mode?: "token_cosine" | "semantic_embeddings" | "fingerprint_only";
  recommendations?: string[];
  matches: LeakMatchItem[];
}

export interface LeakScanReportDocument {
  scan_id: string;
  report: LeakTraceReportResponse & { generated_at_utc?: string };
  markdown: string;
}

export interface LeakageThresholdsInput {
  exact_threshold?: number;
  near_duplicate_threshold?: number;
  semantic_threshold?: number;
}

export interface PaperLeakageAnalyzeRequest {
  exam_id: string;
  paper_id: string;
  reference_set_ids?: string[] | null;
  thresholds?: LeakageThresholdsInput;
}

export interface QuestionLeakEvidenceItem {
  question_id: string;
  question_number: number;
  topic: string;
  question_stem: string;
  match_category: "exact_match" | "near_duplicate" | "semantic_similarity" | "no_match";
  similarity_score: number;
  ngram_overlap_score: number;
  matched_source_set_id?: string | null;
  matched_source_question_id?: string | null;
  matched_source_stem?: string | null;
  evidence_note: string;
}

export interface TopicLeakageBreakdown {
  topic: string;
  paper_questions_count: number;
  exact_count: number;
  near_duplicate_count: number;
  semantic_count: number;
  overlap_percentage: number;
}

export interface PaperLeakageAnalysisResponse {
  analysis_id: string;
  exam_id: string;
  paper_id: string;
  total_paper_questions: number;
  total_bank_questions: number;
  exact_match_count: number;
  near_duplicate_count: number;
  semantic_similarity_count: number;
  no_match_count: number;
  exact_match_percentage: number;
  near_duplicate_percentage: number;
  semantic_similarity_percentage: number;
  overall_overlap_percentage: number;
  denominator_definition: string;
  thresholds_used: Required<LeakageThresholdsInput>;
  detection_mode: string;
  evaluation_disclaimer: string;
  topic_breakdown: TopicLeakageBreakdown[];
  question_evidence: QuestionLeakEvidenceItem[];
  generated_at_utc: string;
}

export interface PaperLeakageReportDocument {
  analysis_id: string;
  analysis: PaperLeakageAnalysisResponse;
  markdown: string;
}

export interface ApiKeyMetadataResponse {
  key_id: string;
  scope: "dual_boss" | "split_store" | "combine" | "verify";
  description: string;
  key_prefix: string;
  active: boolean;
  created_at_utc: string;
  revoked_at_utc?: string | null;
  last_used_at_utc?: string | null;
}

export interface ApiKeyRotateResponse {
  metadata: ApiKeyMetadataResponse;
  api_key: string;
}

export interface OfflineBundleRequest {
  paper_id: string;
  exam_id: string;
  centre_id: string;
  centre_key_id?: string | null;
}

export interface OfflineBundleManifest {
  bundle_id: string;
  paper_id: string;
  exam_id: string;
  centre_id: string;
  valid_from_utc: string;
  valid_until_utc: string;
  payload_sha256: string;
  signed_payload_b64: string;
  payload_byte_length: number;
  signature_b64: string;
}

export interface CentreReleaseVerifyRequest {
  bundle_id: string;
  centre_id: string;
  signed_payload_b64: string;
  challenge_nonce: string;
  signature_b64: string;
}

export interface CentreReleaseVerdictResponse {
  bundle_id: string;
  centre_id: string;
  valid: boolean;
  validity_status:
    | "valid"
    | "expired"
    | "not_yet_valid"
    | "invalid_signature"
    | "wrong_centre"
    | "revoked";
  verification_result: string;
  reason: string;
  verified_at_utc: string;
}

export interface CentreExamAssignmentItem {
  exam_id: string;
  title: string;
  subject_code: string;
  exam_status: ExamLifecycleStatus;
  scheduled_start_utc: string;
  scheduled_end_utc: string;
  paper_id?: string | null;
  quorum_met: boolean;
  paper_released: boolean;
  window_open: boolean;
  availability_note: string;
}

export interface CentreNotificationItem {
  timestamp_utc: string;
  level: "info" | "success" | "warning" | "error";
  title: string;
  message: string;
}

export interface CentreDashboardResponse {
  centre_id: string;
  assigned_exams: CentreExamAssignmentItem[];
  recent_verifications: CentreReleaseVerdictResponse[];
  notifications: CentreNotificationItem[];
}

export interface CentrePaperDownloadResponse {
  paper_id: string;
  exam_id?: string | null;
  centre_id: string;
  question_count: number;
  paper_sha256: string;
  watermark_sha256?: string | null;
  questions: PaperQuestionRecord[];
  answer_key_included: boolean;
  downloaded_at_utc: string;
}
