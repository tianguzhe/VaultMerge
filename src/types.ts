export type SourceKind =
  | "bitwarden_json"
  | "apple_csv"
  | "one_password_csv"
  | "one_password_1_pux";

export interface ImportSource {
  id: string;
  label: string;
  fileName: string;
  kind: SourceKind;
  isPrimary: boolean;
  importedAt: string;
  loginCount: number;
  nonLoginCount: number;
}

export interface PasskeySummaryDto {
  credentialIdShort: string;
  credentialFingerprint: string;
  rpId: string | null;
  rpName: string | null;
  userName: string | null;
  creationDate: string | null;
}

export interface MaskedItemDto {
  pinKey: string | null;
  id: string;
  sourceId: string;
  sourceLabel: string;
  sourceKind: SourceKind;
  isFromPrimary: boolean;
  name: string;
  siteKey: string;
  siteDisplay: string;
  username: string;
  maskedPassword: string;
  passwordFingerprint: string | null;
  passwordLength: number;
  hasPassword: boolean;
  hasTotp: boolean;
  passkeyCount: number;
  passkeys: PasskeySummaryDto[];
  hasNotes: boolean;
  notesLength: number;
  customFieldCount: number;
  uris: string[];
  folderName: string | null;
  favorite: boolean;
  revisionDate: string | null;
  creationDate: string | null;
  passwordRevisionDate: string | null;
  strengthScore: number | null;
  isOrganizationItem: boolean;
}

export interface RevealedSecretDto {
  id: string;
  password: string;
  totp: string | null;
  notes: string | null;
}

export interface ExactDuplicateGroupDto {
  groupId: string;
  siteKey: string;
  siteDisplay: string;
  username: string;
  recommendedWinnerId: string;
  items: MaskedItemDto[];
}

export type ConflictKind = "password_diff" | "username_alias";

export interface ConflictGroupDto {
  groupId: string;
  conflictKind: ConflictKind;
  siteKey: string;
  siteDisplay: string;
  username: string;
  items: MaskedItemDto[];
}

export interface SiteClusterDto {
  siteKey: string;
  siteDisplay: string;
  accountCount: number;
  uniqueUsernames: number;
  hasConflicts: boolean;
  items: MaskedItemDto[];
}

export interface ReuseGroupDto {
  reuseGroupId: string;
  maskedPassword: string;
  passwordLength: number;
  strengthScore: number;
  siteCount: number;
  items: MaskedItemDto[];
}

export interface WeakPasswordDto {
  item: MaskedItemDto;
  score: number;
  warning: string | null;
  suggestions: string[];
}

export interface BreachedPasswordDto {
  item: MaskedItemDto;
  breachCount: number;
}

export interface UnsecuredSiteDto {
  item: MaskedItemDto;
  httpUris: string[];
}

export interface Missing2faItemDto {
  item: MaskedItemDto;
  supports2fa: boolean;
  supportsPasskey: boolean;
}

export interface SecurityAuditDto {
  securityScore: number;
  reuseGroups: ReuseGroupDto[];
  reusedItemCount: number;
  weakItems: WeakPasswordDto[];
  no2faHighRiskCount: number;
  breachedItems: BreachedPasswordDto[];
  breachCheckedAt: string | null;
  checkedUniquePasswords: number;
  uncheckedPasswordCount: number;
  unsecuredItems: UnsecuredSiteDto[];
  missing2faItems: Missing2faItemDto[];
}

export interface VaultSnapshotDto {
  sources: ImportSource[];
  totalLoginItems: number;
  nonLoginCount: number;
  exactDuplicateGroups: ExactDuplicateGroupDto[];
  autoMergeableRedundantCount: number;
  conflictGroups: ConflictGroupDto[];
  siteClusters: SiteClusterDto[];
  audit: SecurityAuditDto;
  canUndo: boolean;
  undoDepth: number;
  resolvedMergesCount: number;
}

export interface MergeActionResultDto {
  mergedCount: number;
  snapshot: VaultSnapshotDto;
}

export interface ExportSummaryDto {
  outputPath: string;
  exportedLogins: number;
  exportedNonLogins: number;
  exportedFolders: number;
  permissionsRestricted: boolean;
}

export interface ConflictMergeSelection {
  includedItemIds: string[];
  baseItemId: string;
  nameFromId: string;
  usernameFromId: string;
  passwordFromId: string;
  totpFromId: string | null;
  mergeMetadata: boolean;
}

export interface UpdateItemPatch {
  name: string;
  username: string;
  password: string | null;
  totp: string | null;
  notes: string | null;
  uris: string[];
  folderName: string | null;
  favorite: boolean;
  removePasskeyFingerprints?: string[];
}

export type ActiveTab =
  | "overview"
  | "vault"
  | "import"
  | "sync"
  | "conflicts"
  | "clusters"
  | "audit";

export interface TwoFactorProviderDto {
  code: number;
  label: string;
  supported: boolean;
}

export interface TrashedCipherDto {
  serverId: string;
  name: string;
  username: string;
  passkeyCount: number;
  hasPassword: boolean;
  hasTotp: boolean;
  deletedDate: string;
}

export interface PullActivity {
  pulledAt: string;
  incomplete: boolean;
  entries: {
    kind: "added" | "updated" | "trashed" | "missing" | "restored";
    name: string;
    username: string;
    site: string;
    changes: string[];
    warning: string | null;
  }[];
}

export interface SyncConnectionStatusDto {
  pullActivity: PullActivity | null;
  connected: boolean;
  serverUrl: string;
  email: string;
  lastSyncedAt: string | null;
  pulledLoginCount: number;
  orgSkippedCount: number;
  undecryptableSkippedCount: number;
  firstDecryptError: string | null;
  trashedItems: TrashedCipherDto[];
  missingUriChecksumCount: number;
}

export interface RestoreTrashResultDto {
  restoredCount: number;
  errors: string[];
}

export interface SyncRestoreTrashResponseDto {
  result: RestoreTrashResultDto;
  connection: SyncConnectionStatusDto;
  snapshot: VaultSnapshotDto;
}

export interface LoginResponseDto {
  status: "authenticated" | "two_factor_required";
  twoFactorProviders: TwoFactorProviderDto[];
  connection: SyncConnectionStatusDto;
}

export interface SyncPullResponseDto {
  connection: SyncConnectionStatusDto;
  snapshot: VaultSnapshotDto;
  /** Items from this account's earlier pull kept after re-login (shown in the diff preview). */
  reconnectKeptCount: number;
}

export interface SyncDiffItemDto {
  localId: string | null;
  serverId: string | null;
  name: string;
  siteDisplay: string;
  username: string;
  changes: string[];
  beforeSummary: string | null;
  afterSummary: string | null;
  dataLossWarning: string | null;
}

export interface SyncDiffPlanDto {
  serverUrl: string;
  email: string;
  foldersToCreate: string[];
  creates: SyncDiffItemDto[];
  updates: SyncDiffItemDto[];
  trashes: SyncDiffItemDto[];
  unchangedCount: number;
  orgSkippedCount: number;
  hasChanges: boolean;
  pendingLocalChanges: number;
  /** Server ciphers referenced by several local items; writeback is refused while non-empty. */
  duplicateServerRefs: DuplicateServerRefDto[];
}

export interface DuplicateServerRefDto {
  serverId: string;
  serverName: string;
  localItems: SyncDiffItemDto[];
}

export interface SyncWritebackResultDto {
  backupPath: string;
  foldersCreated: number;
  createdCount: number;
  updatedCount: number;
  trashedCount: number;
  errors: string[];
}

export interface SyncWritebackResponseDto {
  result: SyncWritebackResultDto;
  connection: SyncConnectionStatusDto;
  snapshot: VaultSnapshotDto;
}

export type TotpMatchStatus =
  | "exact_attach"
  | "already_same"
  | "conflict"
  | "ambiguous"
  | "unmatched";

export interface TotpMatchCandidateDto {
  itemId: string;
  name: string;
  siteDisplay: string;
  username: string;
  hasTotp: boolean;
  score: number;
  reason: string;
}

export interface TotpImportRowDto {
  importId: string;
  issuer: string;
  account: string;
  inferredDomain: string | null;
  maskedSecret: string;
  status: TotpMatchStatus;
  recommendedTargetId: string | null;
  candidates: TotpMatchCandidateDto[];
}

export interface TotpImportPreviewDto {
  sourceLabel: string;
  totalLines: number;
  parsedCount: number;
  skippedDuplicates: number;
  skippedUnsupported: number;
  invalidLines: number;
  rows: TotpImportRowDto[];
}

export type TotpImportActionKind =
  | "attach"
  | "attach_backup"
  | "attach_overwrite"
  | "create_new"
  | "skip";

export interface TotpImportDecisionDto {
  importId: string;
  action: TotpImportActionKind;
  targetItemId: string | null;
}

export interface TotpImportApplySummaryDto {
  attachedCount: number;
  backupAddedCount: number;
  overwrittenCount: number;
  createdCount: number;
  skippedCount: number;
}

export interface TotpImportApplyResponseDto {
  summary: TotpImportApplySummaryDto;
  snapshot: VaultSnapshotDto;
}

export interface BatchOrganizeEdit {
  id: string;
  oldFolder: string | null;
  oldFavorite: boolean;
  oldRevision: string | null;
  folder: string;
  favorite: boolean;
}
