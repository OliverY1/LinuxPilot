// Canonical API contract types (Operations, enums, core request/response DTOs)
// are generated from `docs/openapi.json` via `scripts/generate-contracts.py`.
export * from "./generated";
import type {
  PendingRollback,
  ScheduledJobSpec,
  SshConfigUpdate,
} from "./generated";

export interface Metrics {
  timestamp: number;
  hostname: string;
  os: string;
  kernel: string;
  architecture: string;
  cpu_model: string;
  cpu_percent: number;
  cores: number[];
  memory_used: number;
  memory_total: number;
  swap_used: number;
  swap_total: number;
  uptime: number;
  load: number[];
  process_count: number;
  disks: Disk[];
  networks: Network[];
  temperatures: { label: string; celsius: number | null }[];
}
export interface Disk {
  name: string;
  mount: string;
  filesystem: string;
  total: number;
  available: number;
}
export interface Network {
  name: string;
  received_per_second: number;
  transmitted_per_second: number;
  mac: string;
  received_total: number;
  transmitted_total: number;
}
export interface Process {
  pid: number;
  parent: number | null;
  name: string;
  user: string | null;
  uid?: number | null;
  username?: string | null;
  cpu: number;
  memory: number;
  executable: string | null;
  start_time: number;
  status: string;
}
export interface LinuxUser {
  name: string;
  uid: number;
  gid: number;
  description: string;
  home: string;
  shell: string;
  system: boolean;
  password_status: string;
  /** Member of an administrator group (sudo on Debian). */
  administrator: boolean;
}
export interface Group {
  name: string;
  gid: number;
  members: string[];
}
export interface Service {
  name: string;
  description: string;
  load: string;
  active: string;
  sub: string;
}
export interface FileEntry {
  name: string;
  directory: boolean;
  symlink: boolean;
  size: number;
  mode: string;
  uid: number;
  gid: number;
  /** Last modification, Unix seconds. */
  modified?: number;
}
export type FileScope = "home" | "managed" | "root";
export interface FileList {
  path: string;
  root: string;
  scope?: FileScope;
  entries: FileEntry[];
  truncated: boolean;
}
export interface Audit {
  id: number;
  timestamp: number;
  actor: string | null;
  action: string;
  target: string | null;
  outcome: string;
  prev_hash?: string | null;
  entry_hash?: string | null;
}
export interface LogEntry {
  timestamp: string;
  unit: string | null;
  priority: string;
  message: string;
  cursor?: string | null;
}
export interface Logs {
  entries: LogEntry[];
  limit: number;
  scope: string;
  has_more?: boolean;
  next_cursor?: string | null;
  newest_cursor?: string | null;
}
export interface Capabilities {
  permissions: string[];
  username: string;
  administrator: boolean;
  can_administer: boolean;
  privileged_operations: string;
  disabled: Record<string, string>;
}
export type RecordValue = Record<string, JsonValue>;
export type JsonValue =
  string | number | boolean | null | JsonValue[] | { [key: string]: JsonValue };
export interface SshKeyEntry {
  key_type: string;
  preview: string;
  comment: string | null;
  line: string;
}
export interface DockerContainer {
  id: string;
  short_id: string;
  name: string;
  image: string;
  state: string;
  status: string;
  ports: string;
  created_at: string;
  running_for: string;
}
export interface DockerImage {
  id: string;
  repository: string;
  tag: string;
  size: string;
  created_since: string;
}
export interface DockerVolume {
  name: string;
  driver: string;
  mountpoint: string;
}
export interface DockerNetwork {
  id: string;
  name: string;
  driver: string;
  scope: string;
}
export interface DockerStatus {
  installed: boolean | null;
  running: boolean;
  version?: string;
  containers: DockerContainer[];
  images: DockerImage[];
  volumes: DockerVolume[];
  networks: DockerNetwork[];
  management: boolean;
  helper_available?: boolean;
  reason?: string;
}
export interface DockerLogsResponse {
  container: string;
  tail: number;
  output: string;
  truncated: boolean;
}
export interface TimerEntry {
  name: string;
  description: string;
  active: string;
  sub: string;
  enabled: string;
  unit: string;
  next_run: string | null;
  last_run: string | null;
  persistent: boolean;
  schedule: string;
  managed: boolean;
  job_name: string | null;
  spec?: ScheduledJobSpec;
}
export interface SchedulerStatus {
  timers: TimerEntry[];
  management: boolean;
  helper_available?: boolean;
}
export interface NetworkAddress {
  family: string;
  local: string;
  prefixlen: number;
  scope?: string;
  dynamic?: boolean;
  cidr: string;
  removable: boolean;
}
export interface NetworkInterface {
  ifname: string;
  operstate: string;
  admin_up?: boolean;
  mtu?: number;
  address?: string;
  link_type?: string;
  flags?: string[];
  protected: boolean;
  addr_info: NetworkAddress[];
}
export interface NetworkRoute {
  family: string;
  dst: string;
  gateway?: string | null;
  dev: string;
  protocol?: string;
  scope?: string;
  metric?: number | null;
  prefsrc?: string | null;
  removable: boolean;
}
export interface NetworkDns {
  nameservers: string[];
  search: string[];
  raw: string;
}
export interface NetworkStatus {
  installed: boolean;
  management: boolean;
  helper_available?: boolean;
  persistence_backend?: string;
  runtime_only_note?: string;
  reason?: string;
  default_rollback_seconds?: number;
  min_rollback_seconds?: number;
  max_rollback_seconds?: number;
  pending_rollback: PendingRollback | null;
  interfaces: NetworkInterface[];
  routes: NetworkRoute[];
  dns: NetworkDns;
  listeners: string;
}
export interface FirewallRule {
  number: number;
  to: string;
  action: string;
  direction: string;
  from: string;
  v6: boolean;
  comment?: string;
}
export interface FirewallDefaults {
  incoming: string;
  outgoing: string;
  routed: string;
}
export interface FirewallStatus {
  installed: boolean | null;
  backend: string;
  active: boolean;
  ipv6?: boolean;
  defaults?: FirewallDefaults;
  logging?: string;
  rules?: FirewallRule[];
  added_rules?: string[];
  raw_status?: string;
  management: boolean;
  helper_available?: boolean;
  reason?: string;
  pending_rollback: PendingRollback | null;
}
export interface EffectiveSshConfig {
  ports: number[];
  permit_root_login: string;
  password_authentication: boolean;
  pubkey_authentication: boolean;
  permit_empty_passwords: boolean;
  max_auth_tries: number;
  login_grace_time: number;
  x11_forwarding: boolean;
  allow_users: string[];
  allow_groups: string[];
}
export interface SshStatus {
  installed: boolean;
  source?: string;
  managed_file?: string;
  managed_exists?: boolean;
  dropin_supported?: boolean;
  dropin_files?: string[];
  match_blocks?: boolean;
  service_unit?: string | null;
  service_active?: boolean;
  socket_activated?: boolean;
  effective?: EffectiveSshConfig | null;
  effective_error?: string | null;
  managed?: SshConfigUpdate;
  directives?: string[];
  warning?: string;
  reason?: string;
  management: boolean;
  helper_available?: boolean;
  pending_rollback: PendingRollback | null;
}
export interface PackageUpdate {
  name: string;
  current: string;
  candidate: string;
  origin: string;
  security: boolean;
}
export interface PackageUpdates {
  available?: boolean;
  updates: PackageUpdate[];
  total: number;
  security_count: number;
  source: string;
  /** Unix time of the newest package list, or null. */
  lists_updated: number | null;
  reboot_required: boolean;
  reboot_packages: string[];
  /** An earlier dpkg run stopped before it finished. */
  interrupted: boolean;
  /** Why APT could not simulate an upgrade, if it could not. */
  error: string | null;
  /** The helper policy allows package transactions. */
  management: boolean;
}
export interface PackagePreview {
  action: string;
  packages: string[];
  install_or_upgrade: PackageUpdate[];
  remove: { name: string; current: string }[];
  security_count: number;
  summary: string;
  /** Protected packages the transaction would remove: it will be refused. */
  protected: string[];
  output: string;
}
export interface AptSource {
  file: string;
  path: string;
  format: "list" | "deb822";
  enabled: boolean;
  protected: boolean;
  uris: string[];
  suites: string[];
  components: string[];
  signed_by: string | null;
  keyring_exists: boolean | null;
}
export interface AptSourcesResponse {
  sources: AptSource[];
  management: boolean;
}
export interface BlockDevice {
  name: string;
  kname?: string;
  type: string;
  size: number | string;
  fstype?: string | null;
  uuid?: string | null;
  label?: string | null;
  mountpoints?: (string | null)[];
  model?: string | null;
  serial?: string | null;
  ro?: boolean | number;
  rm?: boolean | number;
  tran?: string | null;
  "disc-gran"?: number | string | null;
  children?: BlockDevice[];
}
export interface FstabEntry {
  source: string;
  target: string;
  fstype: string;
  options: string;
  dump: number;
  pass: number;
  protected: boolean;
}
export interface MountEntry {
  source: string;
  target: string;
  fstype: string;
  options: string;
  read_only: boolean;
  protected: boolean;
}
export interface SwapEntry {
  filename: string;
  kind: string;
  size_bytes: number;
  used_bytes: number;
  priority: number;
}
export interface SmartHealth {
  device: string;
  model?: string | null;
  serial?: string | null;
  passed?: boolean | null;
  temperature_c?: number | null;
  power_on_hours?: number | null;
  wear_percent?: number | null;
  reallocated_sectors?: number | null;
}
export interface StorageStatus {
  devices: { blockdevices?: BlockDevice[] };
  fstab: FstabEntry[];
  mounts: MountEntry[];
  swaps?: SwapEntry[];
  swap: string;
  raid: string;
  smart_available: boolean;
  smart: SmartHealth[];
  management: boolean;
  helper_available?: boolean;
}
export interface BackupChange {
  key: string;
  current: JsonValue;
  incoming: JsonValue;
  changed: boolean;
}
export interface BackupValidation {
  valid: boolean;
  changes: BackupChange[];
  warnings: string[];
  restorable_keys: string[];
}
export interface BackupRestoreResult {
  ok: boolean;
  applied: {
    sample_seconds: number;
    retention_days: number;
  };
}
export interface TotpStatus {
  enabled: boolean;
  pending: boolean;
  recovery_codes_remaining: number;
  verified_at: number | null;
}
export interface TotpSetup {
  secret: string;
  otpauth_uri: string;
}
export interface TotpConfirmResult {
  enabled: boolean;
  recovery_codes: string[];
}
export interface TotpRecoveryResult {
  recovery_codes: string[];
}
