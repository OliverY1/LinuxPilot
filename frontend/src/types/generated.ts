/* eslint-disable */
// AUTO-GENERATED from docs/openapi.json (LinuxPilot API 1.0.1).
// Do not edit by hand; run `python3 scripts/generate-contracts.py`.

export interface HealthzResponse {
  status: string;
  version: string;
}
export interface AuthStatus {
  admin_group?: string;
  authentication: "linux";
  helper_available: boolean;
}
export interface Auth {
  admin_group?: string;
  administrator: boolean;
  can_administer: boolean;
  csrf: string;
  permissions: string[];
  uid: number;
  username: string;
}
export interface AuditSinkStatus {
  errors: number;
  file_configured: boolean;
  file_path: string | null;
  last_error: string | null;
  syslog_enabled: boolean;
}
export interface AuditVerification {
  broken_at_id: number | null;
  chained_entries: number;
  head_hash: string | null;
  legacy_entries: number;
  pruned_anchor: string | null;
  reason: string | null;
  sink?: AuditSinkStatus;
  total_entries: number;
  valid: boolean;
}
export interface Settings {
  audit_sink?: AuditSinkStatus;
  bind: string;
  file_root: string;
  log_format?: "text" | "json";
  public_origin: string;
  retention_days: number;
  sample_seconds: number;
  secure_cookies: boolean;
  trusted_proxies?: string[];
  version: string;
}
export interface OperationJob {
  actor: string;
  code: string | null;
  created_at: number;
  finished_at: number | null;
  id: string;
  message: string | null;
  operation: string;
  output?: string | null;
  permission: string;
  status: string;
  target: string;
  transaction?: string | null;
}
export type AclSubjectType = "user" | "group" | "mask" | "other";
export interface AclEntry {
  execute: boolean;
  read: boolean;
  subject?: string | null;
  subject_type: AclSubjectType;
  write: boolean;
}
export type ServiceAction =
  "start" | "stop" | "restart" | "reload" | "enable" | "disable";
export type ProcessSignal = "terminate" | "kill" | "hangup";
export type PackageAction =
  "refresh" | "upgrade" | "install" | "remove" | "purge" | "repair";
export type UnattendedOriginsMode = "security_only" | "all_updates";
export interface UnattendedUpgradesConfig {
  auto_reboot: boolean;
  auto_reboot_time?: string | null;
  autoclean_interval_days: number;
  enabled: boolean;
  origins_mode: UnattendedOriginsMode;
  remove_unused_dependencies: boolean;
  remove_unused_kernel_packages: boolean;
}
export interface PackageHoldsResponse {
  holds: string[];
  installed: boolean;
  management: boolean;
}
export interface UnattendedUpgradesStatus {
  config: UnattendedUpgradesConfig;
  effective_summary?: string[];
  enabled: boolean;
  installed: boolean;
  managed_exists: boolean;
  managed_file: string;
  management: boolean;
  reason?: string | null;
  timer_active: boolean;
}
export type StorageMountAction = "mount" | "unmount" | "remount_ro" | "fstrim";
export type FirewallRuleAction = "allow" | "deny" | "reject" | "limit";
export type FirewallDirection = "in" | "out";
export type FirewallProtocol = "any" | "tcp" | "udp";
export type FirewallDefaultPolicy = "allow" | "deny" | "reject";
export type FirewallLogging = "off" | "low" | "medium" | "high" | "full";
export type FirewallChange =
  | { action: "enable" }
  | { action: "disable" }
  | {
      action: "set_defaults";
      incoming: FirewallDefaultPolicy;
      outgoing: FirewallDefaultPolicy;
    }
  | { action: "set_logging"; level: FirewallLogging }
  | {
      action: "add_rule";
      comment?: string | null;
      direction: FirewallDirection;
      from?: string | null;
      port: string;
      protocol: FirewallProtocol;
      rule_action: FirewallRuleAction;
    }
  | { action: "delete_rule"; number: number };
export type PermitRootLogin =
  "yes" | "no" | "prohibit_password" | "forced_commands_only";
export interface SshConfigUpdate {
  allow_groups?: string[] | null;
  allow_users?: string[] | null;
  login_grace_time?: number | null;
  max_auth_tries?: number | null;
  password_authentication?: boolean | null;
  permit_empty_passwords?: boolean | null;
  permit_root_login?: PermitRootLogin | null;
  port?: number | null;
  pubkey_authentication?: boolean | null;
  x11_forwarding?: boolean | null;
}
export type RollbackDomain = "firewall" | "ssh" | "network" | "network_profile";
export interface PendingRollback {
  created_at: number;
  deadline: number;
  domain: RollbackDomain;
  id: string;
  summary: string;
  timeout_seconds: number;
}
export type PersistentNetworkBackend =
  "netplan" | "systemd_networkd" | "ifupdown" | "network_manager" | "unknown";
export interface NetworkProfileSpec {
  addresses: string[];
  dhcp4: boolean;
  dhcp6: boolean;
  gateway4?: string | null;
  gateway6?: string | null;
  interface: string;
  mtu?: number | null;
  nameservers: string[];
  search_domains: string[];
}
export interface ManagedNetworkProfile {
  backend: PersistentNetworkBackend;
  content: string;
  file_path: string;
  interface: string;
  spec?: NetworkProfileSpec | null;
}
export interface NetworkProfilesResponse {
  backend: PersistentNetworkBackend;
  helper_available?: boolean;
  managed_dir?: string | null;
  management: boolean;
  pending_rollback: PendingRollback | null;
  profiles: ManagedNetworkProfile[];
  reason?: string | null;
  unsupported_reason?: string | null;
  writable_persistence: boolean;
}
export interface NetworkProfilePreview {
  backend: PersistentNetworkBackend;
  changed: boolean;
  file_path: string;
  helper_available?: boolean;
  previous?: string | null;
  rendered?: string | null;
  warnings: string[];
}
export type NetworkChange =
  | { action: "set_link_state"; interface: string; up: boolean }
  | { action: "set_mtu"; interface: string; mtu: number }
  | { action: "add_address"; cidr: string; interface: string }
  | { action: "delete_address"; cidr: string; interface: string }
  | {
      action: "add_route";
      destination: string;
      gateway?: string | null;
      interface: string;
      metric?: number | null;
    }
  | {
      action: "delete_route";
      destination: string;
      gateway?: string | null;
      interface: string;
      metric?: number | null;
    };
export type DockerAction =
  "start" | "stop" | "restart" | "pause" | "unpause" | "remove";
export type SchedulerJobAction = "enable" | "disable" | "run_now" | "delete";
export interface ScheduledJobSpec {
  args: string[];
  command: string;
  description: string;
  enabled: boolean;
  name: string;
  on_calendar: string;
  persistent: boolean;
  user: string;
  working_dir?: string | null;
}
export interface FileRevisionMeta {
  action: string;
  actor: string;
  created_at: number;
  id: number;
  path: string;
  sha256: string;
  size: number;
}
export interface FileRevisionDetail {
  action: string;
  actor: string;
  content?: string | null;
  created_at: number;
  id: number;
  is_utf8: boolean;
  path: string;
  sha256: string;
  size: number;
}
export interface FileRevisionsResponse {
  dir?: string | null;
  path?: string | null;
  revisions: FileRevisionMeta[];
}
export interface TerminalStatus {
  allow_root_terminal?: boolean;
  enabled: boolean;
  helper_available: boolean;
  idle_seconds: number;
  reason?: string | null;
}
export type Operation =
  | { operation: "create_user"; username: string }
  | { locked: boolean; operation: "lock_user"; username: string }
  | {
      comment?: string | null;
      operation: "modify_user";
      shell?: string | null;
      username: string;
    }
  | {
      expire_date?: string | null;
      operation: "set_user_expiry";
      username: string;
    }
  | { operation: "delete_user"; remove_home?: boolean; username: string }
  | { operation: "set_password"; password: string; username: string }
  | { operation: "list_ssh_keys"; username: string }
  | { operation: "add_ssh_key"; public_key: string; username: string }
  | { operation: "remove_ssh_key"; public_key: string; username: string }
  | { enabled: boolean; operation: "set_administrator"; username: string }
  | { name: string; operation: "create_group" }
  | { name: string; new_name: string; operation: "rename_group" }
  | { name: string; operation: "delete_group" }
  | { add: boolean; group: string; operation: "group_member"; username: string }
  | { action: ServiceAction; name: string; operation: "service" }
  | {
      operation: "signal";
      pid: number;
      signal: ProcessSignal;
      start_time: number;
    }
  | { mode: number; operation: "chmod"; path: string; recursive?: boolean }
  | {
      gid: number;
      operation: "chown";
      path: string;
      recursive?: boolean;
      uid: number;
    }
  | {
      entries: AclEntry[];
      operation: "set_acl";
      path: string;
      recursive?: boolean;
    }
  | {
      action: PackageAction;
      allow_removals?: string[];
      operation: "packages";
      packages?: string[];
    }
  | { hold: boolean; operation: "set_package_hold"; package: string }
  | {
      config: UnattendedUpgradesConfig;
      operation: "configure_unattended_upgrades";
    }
  | { enabled: boolean; file: string; operation: "set_apt_source" }
  | { action: StorageMountAction; operation: "storage_mount"; target: string }
  | {
      change: FirewallChange;
      operation: "firewall";
      rollback_seconds?: number | null;
    }
  | {
      operation: "ssh_config";
      rollback_seconds?: number | null;
      settings: SshConfigUpdate;
    }
  | {
      change: NetworkChange;
      operation: "network";
      rollback_seconds?: number | null;
    }
  | {
      delete?: boolean;
      operation: "network_profile";
      profile: NetworkProfileSpec;
      rollback_seconds?: number | null;
    }
  | { domain: RollbackDomain; id: string; operation: "confirm_rollback" }
  | { domain: RollbackDomain; id: string; operation: "revert_rollback" }
  | { action: DockerAction; container: string; operation: "docker_container" }
  | { container: string; operation: "docker_logs"; tail: number }
  | { job: ScheduledJobSpec; operation: "scheduler_upsert" }
  | { action: SchedulerJobAction; name: string; operation: "scheduler_action" };
