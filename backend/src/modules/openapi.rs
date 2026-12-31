//! Hand-curated OpenAPI 3.1.0 specification generated directly in Rust
//! without additional macro or code-generation dependencies.
use serde_json::{Map, Value, json};

fn op_with_csrf(summary: &str, permission: Option<&str>, secured: bool, csrf: bool) -> Value {
    let mut obj = Map::new();
    obj.insert("summary".into(), json!(summary));
    if let Some(perm) = permission {
        obj.insert("x-required-permission".into(), json!(perm));
    }
    if secured {
        if csrf {
            obj.insert(
                "security".into(),
                json!([{ "sessionCookie": [], "csrfHeader": [] }]),
            );
        } else {
            obj.insert("security".into(), json!([{ "sessionCookie": [] }]));
        }
    }
    obj.insert(
        "responses".into(),
        json!({
            "200": { "description": "Success" },
            "401": { "$ref": "#/components/responses/Error" },
            "403": { "$ref": "#/components/responses/Error" },
        }),
    );
    Value::Object(obj)
}

fn op(summary: &str, permission: Option<&str>, secured: bool) -> Value {
    op_with_csrf(summary, permission, secured, true)
}

fn op_get(summary: &str, permission: Option<&str>, secured: bool) -> Value {
    op_with_csrf(summary, permission, secured, false)
}

fn path_param(name: &str, description: &str, schema_type: &str) -> Value {
    json!({
        "name": name,
        "in": "path",
        "required": true,
        "description": description,
        "schema": { "type": schema_type }
    })
}

fn op_body(summary: &str, permission: Option<&str>, schema_ref: &str) -> Value {
    let mut base = op(summary, permission, true);
    base.as_object_mut().unwrap().insert(
        "requestBody".into(),
        json!({
            "required": true,
            "content": {
                "application/json": {
                    "schema": { "$ref": schema_ref }
                }
            }
        }),
    );
    base
}

fn op_variant(name: &str, required: &[&str], props: Value) -> Value {
    let mut all_required = vec![json!("operation")];
    for r in required {
        all_required.push(json!(r));
    }
    let mut all_props = Map::new();
    all_props.insert("operation".into(), json!({ "const": name }));
    if let Value::Object(extra) = props {
        for (k, v) in extra {
            all_props.insert(k, v);
        }
    }
    json!({
        "type": "object",
        "required": all_required,
        "properties": all_props,
        "additionalProperties": false
    })
}

fn component_schemas(operation_names: &[&str]) -> Value {
    let operation_variants = vec![
        op_variant(
            "create_user",
            &["username"],
            json!({ "username": { "type": "string" } }),
        ),
        op_variant(
            "lock_user",
            &["username", "locked"],
            json!({ "username": { "type": "string" }, "locked": { "type": "boolean" } }),
        ),
        op_variant(
            "modify_user",
            &["username"],
            json!({ "username": { "type": "string" }, "shell": { "type": ["string", "null"] }, "comment": { "type": ["string", "null"] } }),
        ),
        op_variant(
            "set_user_expiry",
            &["username"],
            json!({ "username": { "type": "string" }, "expire_date": { "type": ["string", "null"] } }),
        ),
        op_variant(
            "delete_user",
            &["username"],
            json!({ "username": { "type": "string" }, "remove_home": { "type": "boolean" } }),
        ),
        op_variant(
            "set_password",
            &["username", "password"],
            json!({ "username": { "type": "string" }, "password": { "type": "string" } }),
        ),
        op_variant(
            "list_ssh_keys",
            &["username"],
            json!({ "username": { "type": "string" } }),
        ),
        op_variant(
            "add_ssh_key",
            &["username", "public_key"],
            json!({ "username": { "type": "string" }, "public_key": { "type": "string" } }),
        ),
        op_variant(
            "remove_ssh_key",
            &["username", "public_key"],
            json!({ "username": { "type": "string" }, "public_key": { "type": "string" } }),
        ),
        op_variant(
            "set_administrator",
            &["username", "enabled"],
            json!({ "username": { "type": "string" }, "enabled": { "type": "boolean" } }),
        ),
        op_variant(
            "create_group",
            &["name"],
            json!({ "name": { "type": "string" } }),
        ),
        op_variant(
            "rename_group",
            &["name", "new_name"],
            json!({ "name": { "type": "string" }, "new_name": { "type": "string" } }),
        ),
        op_variant(
            "delete_group",
            &["name"],
            json!({ "name": { "type": "string" } }),
        ),
        op_variant(
            "group_member",
            &["group", "username", "add"],
            json!({ "group": { "type": "string" }, "username": { "type": "string" }, "add": { "type": "boolean" } }),
        ),
        op_variant(
            "service",
            &["name", "action"],
            json!({ "name": { "type": "string" }, "action": { "$ref": "#/components/schemas/ServiceAction" } }),
        ),
        op_variant(
            "signal",
            &["pid", "start_time", "signal"],
            json!({ "pid": { "type": "integer" }, "start_time": { "type": "integer" }, "signal": { "$ref": "#/components/schemas/ProcessSignal" } }),
        ),
        op_variant(
            "chmod",
            &["path", "mode"],
            json!({ "path": { "type": "string" }, "mode": { "type": "integer" }, "recursive": { "type": "boolean" } }),
        ),
        op_variant(
            "chown",
            &["path", "uid", "gid"],
            json!({ "path": { "type": "string" }, "uid": { "type": "integer" }, "gid": { "type": "integer" }, "recursive": { "type": "boolean" } }),
        ),
        op_variant(
            "set_acl",
            &["path", "entries"],
            json!({ "path": { "type": "string" }, "entries": { "type": "array", "items": { "$ref": "#/components/schemas/AclEntry" } }, "recursive": { "type": "boolean" } }),
        ),
        op_variant(
            "packages",
            &["action"],
            json!({ "action": { "$ref": "#/components/schemas/PackageAction" }, "packages": { "type": "array", "items": { "type": "string" } }, "allow_removals": { "type": "array", "items": { "type": "string" } } }),
        ),
        op_variant(
            "set_package_hold",
            &["package", "hold"],
            json!({ "package": { "type": "string" }, "hold": { "type": "boolean" } }),
        ),
        op_variant(
            "configure_unattended_upgrades",
            &["config"],
            json!({ "config": { "$ref": "#/components/schemas/UnattendedUpgradesConfig" } }),
        ),
        op_variant(
            "set_apt_source",
            &["file", "enabled"],
            json!({ "file": { "type": "string" }, "enabled": { "type": "boolean" } }),
        ),
        op_variant(
            "storage_mount",
            &["target", "action"],
            json!({ "target": { "type": "string" }, "action": { "$ref": "#/components/schemas/StorageMountAction" } }),
        ),
        op_variant(
            "firewall",
            &["change"],
            json!({ "change": { "$ref": "#/components/schemas/FirewallChange" }, "rollback_seconds": { "type": ["integer", "null"] } }),
        ),
        op_variant(
            "ssh_config",
            &["settings"],
            json!({ "settings": { "$ref": "#/components/schemas/SshConfigUpdate" }, "rollback_seconds": { "type": ["integer", "null"] } }),
        ),
        op_variant(
            "network",
            &["change"],
            json!({ "change": { "$ref": "#/components/schemas/NetworkChange" }, "rollback_seconds": { "type": ["integer", "null"] } }),
        ),
        op_variant(
            "network_profile",
            &["profile"],
            json!({ "profile": { "$ref": "#/components/schemas/NetworkProfileSpec" }, "delete": { "type": "boolean" }, "rollback_seconds": { "type": ["integer", "null"] } }),
        ),
        op_variant(
            "confirm_rollback",
            &["domain", "id"],
            json!({ "domain": { "$ref": "#/components/schemas/RollbackDomain" }, "id": { "type": "string" } }),
        ),
        op_variant(
            "revert_rollback",
            &["domain", "id"],
            json!({ "domain": { "$ref": "#/components/schemas/RollbackDomain" }, "id": { "type": "string" } }),
        ),
        op_variant(
            "docker_container",
            &["container", "action"],
            json!({ "container": { "type": "string" }, "action": { "$ref": "#/components/schemas/DockerAction" } }),
        ),
        op_variant(
            "docker_logs",
            &["container", "tail"],
            json!({ "container": { "type": "string" }, "tail": { "type": "integer" } }),
        ),
        op_variant(
            "scheduler_upsert",
            &["job"],
            json!({ "job": { "$ref": "#/components/schemas/ScheduledJobSpec" } }),
        ),
        op_variant(
            "scheduler_action",
            &["name", "action"],
            json!({ "name": { "type": "string" }, "action": { "$ref": "#/components/schemas/SchedulerJobAction" } }),
        ),
    ];

    let mut schemas = Map::new();
    let mut add = |name: &str, schema: Value| {
        schemas.insert(name.into(), schema);
    };

    add(
        "ErrorEnvelope",
        json!({
            "type": "object",
            "required": ["error"],
            "properties": {
                "error": {
                    "type": "object",
                    "required": ["code", "message"],
                    "properties": {
                        "code": { "type": "string" },
                        "message": { "type": "string" }
                    }
                }
            }
        }),
    );
    add(
        "HealthzResponse",
        json!({
            "type": "object",
            "required": ["status", "version"],
            "properties": {
                "status": { "type": "string" },
                "version": { "type": "string" }
            }
        }),
    );
    add(
        "AuthStatus",
        json!({
            "type": "object",
            "required": ["authentication", "helper_available"],
            "properties": {
                "authentication": { "const": "linux" },
                "helper_available": { "type": "boolean" },
                "admin_group": { "type": "string" }
            }
        }),
    );
    add(
        "Auth",
        json!({
            "type": "object",
            "required": ["username", "uid", "can_administer", "administrator", "permissions", "csrf"],
            "properties": {
                "username": { "type": "string" },
                "uid": { "type": "integer" },
                "can_administer": { "type": "boolean" },
                "administrator": { "type": "boolean" },
                "permissions": { "type": "array", "items": { "type": "string" } },
                "csrf": { "type": "string" },
                "admin_group": { "type": "string" }
            }
        }),
    );
    add(
        "AuditSinkStatus",
        json!({
            "type": "object",
            "required": ["file_configured", "file_path", "syslog_enabled", "errors", "last_error"],
            "properties": {
                "file_configured": { "type": "boolean" },
                "file_path": { "type": ["string", "null"] },
                "syslog_enabled": { "type": "boolean" },
                "errors": { "type": "integer" },
                "last_error": { "type": ["string", "null"] }
            }
        }),
    );
    add(
        "AuditVerification",
        json!({
            "type": "object",
            "required": ["valid", "total_entries", "chained_entries", "legacy_entries", "head_hash", "pruned_anchor", "broken_at_id", "reason"],
            "properties": {
                "valid": { "type": "boolean" },
                "total_entries": { "type": "integer" },
                "chained_entries": { "type": "integer" },
                "legacy_entries": { "type": "integer" },
                "head_hash": { "type": ["string", "null"] },
                "pruned_anchor": { "type": ["string", "null"] },
                "broken_at_id": { "type": ["integer", "null"] },
                "reason": { "type": ["string", "null"] },
                "sink": { "$ref": "#/components/schemas/AuditSinkStatus" }
            }
        }),
    );
    add(
        "Settings",
        json!({
            "type": "object",
            "required": ["sample_seconds", "retention_days", "version", "bind", "public_origin", "file_root", "secure_cookies"],
            "properties": {
                "sample_seconds": { "type": "integer" },
                "retention_days": { "type": "integer" },
                "version": { "type": "string" },
                "bind": { "type": "string" },
                "public_origin": { "type": "string" },
                "file_root": { "type": "string" },
                "secure_cookies": { "type": "boolean" },
                "trusted_proxies": { "type": "array", "items": { "type": "string" } },
                "log_format": { "type": "string", "enum": ["text", "json"] },
                "audit_sink": { "$ref": "#/components/schemas/AuditSinkStatus" }
            }
        }),
    );
    add(
        "OperationJob",
        json!({
            "type": "object",
            "required": ["id", "actor", "permission", "operation", "target", "status", "code", "message", "created_at", "finished_at"],
            "properties": {
                "id": { "type": "string" },
                "actor": { "type": "string" },
                "permission": { "type": "string" },
                "operation": { "type": "string" },
                "target": { "type": "string" },
                "status": { "type": "string" },
                "code": { "type": ["string", "null"] },
                "message": { "type": ["string", "null"] },
                "created_at": { "type": "integer" },
                "finished_at": { "type": ["integer", "null"] },
                "transaction": { "type": ["string", "null"] },
                "output": { "type": ["string", "null"] }
            }
        }),
    );
    add(
        "AclSubjectType",
        json!({ "type": "string", "enum": ["user", "group", "mask", "other"] }),
    );
    add(
        "AclEntry",
        json!({
            "type": "object",
            "required": ["subject_type", "read", "write", "execute"],
            "properties": {
                "subject_type": { "$ref": "#/components/schemas/AclSubjectType" },
                "subject": { "type": ["string", "null"] },
                "read": { "type": "boolean" },
                "write": { "type": "boolean" },
                "execute": { "type": "boolean" }
            }
        }),
    );
    add(
        "ServiceAction",
        json!({ "type": "string", "enum": ["start", "stop", "restart", "reload", "enable", "disable"] }),
    );
    add(
        "ProcessSignal",
        json!({ "type": "string", "enum": ["terminate", "kill", "hangup"] }),
    );
    add(
        "PackageAction",
        json!({ "type": "string", "enum": ["refresh", "upgrade", "install", "remove", "purge", "repair"] }),
    );
    add(
        "UnattendedOriginsMode",
        json!({ "type": "string", "enum": ["security_only", "all_updates"] }),
    );
    add(
        "UnattendedUpgradesConfig",
        json!({
            "type": "object",
            "required": ["enabled", "origins_mode", "auto_reboot", "remove_unused_dependencies", "remove_unused_kernel_packages", "autoclean_interval_days"],
            "properties": {
                "enabled": { "type": "boolean" },
                "origins_mode": { "$ref": "#/components/schemas/UnattendedOriginsMode" },
                "auto_reboot": { "type": "boolean" },
                "auto_reboot_time": { "type": ["string", "null"] },
                "remove_unused_dependencies": { "type": "boolean" },
                "remove_unused_kernel_packages": { "type": "boolean" },
                "autoclean_interval_days": { "type": "integer" }
            }
        }),
    );
    add(
        "PackageHoldsResponse",
        json!({
            "type": "object",
            "required": ["holds", "installed", "management"],
            "properties": {
                "holds": { "type": "array", "items": { "type": "string" } },
                "installed": { "type": "boolean" },
                "management": { "type": "boolean" }
            }
        }),
    );
    add(
        "UnattendedUpgradesStatus",
        json!({
            "type": "object",
            "required": ["installed", "enabled", "managed_file", "managed_exists", "config", "timer_active", "management"],
            "properties": {
                "installed": { "type": "boolean" },
                "enabled": { "type": "boolean" },
                "managed_file": { "type": "string" },
                "managed_exists": { "type": "boolean" },
                "config": { "$ref": "#/components/schemas/UnattendedUpgradesConfig" },
                "timer_active": { "type": "boolean" },
                "management": { "type": "boolean" },
                "reason": { "type": ["string", "null"] },
                "effective_summary": { "type": "array", "items": { "type": "string" } }
            }
        }),
    );
    add(
        "StorageMountAction",
        json!({ "type": "string", "enum": ["mount", "unmount", "remount_ro", "fstrim"] }),
    );
    add(
        "FirewallRuleAction",
        json!({ "type": "string", "enum": ["allow", "deny", "reject", "limit"] }),
    );
    add(
        "FirewallDirection",
        json!({ "type": "string", "enum": ["in", "out"] }),
    );
    add(
        "FirewallProtocol",
        json!({ "type": "string", "enum": ["any", "tcp", "udp"] }),
    );
    add(
        "FirewallDefaultPolicy",
        json!({ "type": "string", "enum": ["allow", "deny", "reject"] }),
    );
    add(
        "FirewallLogging",
        json!({ "type": "string", "enum": ["off", "low", "medium", "high", "full"] }),
    );
    add(
        "FirewallChange",
        json!({
            "oneOf": [
                { "type": "object", "required": ["action"], "properties": { "action": { "const": "enable" } } },
                { "type": "object", "required": ["action"], "properties": { "action": { "const": "disable" } } },
                {
                    "type": "object",
                    "required": ["action", "incoming", "outgoing"],
                    "properties": {
                        "action": { "const": "set_defaults" },
                        "incoming": { "$ref": "#/components/schemas/FirewallDefaultPolicy" },
                        "outgoing": { "$ref": "#/components/schemas/FirewallDefaultPolicy" }
                    }
                },
                {
                    "type": "object",
                    "required": ["action", "level"],
                    "properties": {
                        "action": { "const": "set_logging" },
                        "level": { "$ref": "#/components/schemas/FirewallLogging" }
                    }
                },
                {
                    "type": "object",
                    "required": ["action", "rule_action", "direction", "port", "protocol"],
                    "properties": {
                        "action": { "const": "add_rule" },
                        "rule_action": { "$ref": "#/components/schemas/FirewallRuleAction" },
                        "direction": { "$ref": "#/components/schemas/FirewallDirection" },
                        "port": { "type": "string" },
                        "protocol": { "$ref": "#/components/schemas/FirewallProtocol" },
                        "from": { "type": ["string", "null"] },
                        "comment": { "type": ["string", "null"] }
                    }
                },
                {
                    "type": "object",
                    "required": ["action", "number"],
                    "properties": {
                        "action": { "const": "delete_rule" },
                        "number": { "type": "integer" }
                    }
                }
            ]
        }),
    );
    add(
        "PermitRootLogin",
        json!({ "type": "string", "enum": ["yes", "no", "prohibit_password", "forced_commands_only"] }),
    );
    add(
        "SshConfigUpdate",
        json!({
            "type": "object",
            "properties": {
                "port": { "type": ["integer", "null"] },
                "permit_root_login": { "oneOf": [{ "$ref": "#/components/schemas/PermitRootLogin" }, { "type": "null" }] },
                "password_authentication": { "type": ["boolean", "null"] },
                "pubkey_authentication": { "type": ["boolean", "null"] },
                "permit_empty_passwords": { "type": ["boolean", "null"] },
                "max_auth_tries": { "type": ["integer", "null"] },
                "login_grace_time": { "type": ["integer", "null"] },
                "x11_forwarding": { "type": ["boolean", "null"] },
                "allow_users": { "type": ["array", "null"], "items": { "type": "string" } },
                "allow_groups": { "type": ["array", "null"], "items": { "type": "string" } }
            }
        }),
    );
    add(
        "RollbackDomain",
        json!({ "type": "string", "enum": ["firewall", "ssh", "network", "network_profile"] }),
    );
    add(
        "PendingRollback",
        json!({
            "type": "object",
            "required": ["id", "domain", "summary", "created_at", "deadline", "timeout_seconds"],
            "properties": {
                "id": { "type": "string" },
                "domain": { "$ref": "#/components/schemas/RollbackDomain" },
                "summary": { "type": "string" },
                "created_at": { "type": "integer" },
                "deadline": { "type": "integer" },
                "timeout_seconds": { "type": "integer" }
            }
        }),
    );
    add(
        "PersistentNetworkBackend",
        json!({ "type": "string", "enum": ["netplan", "systemd_networkd", "ifupdown", "network_manager", "unknown"] }),
    );
    add(
        "NetworkProfileSpec",
        json!({
            "type": "object",
            "required": ["interface", "dhcp4", "dhcp6", "addresses", "nameservers", "search_domains"],
            "properties": {
                "interface": { "type": "string" },
                "dhcp4": { "type": "boolean" },
                "dhcp6": { "type": "boolean" },
                "addresses": { "type": "array", "items": { "type": "string" } },
                "gateway4": { "type": ["string", "null"] },
                "gateway6": { "type": ["string", "null"] },
                "nameservers": { "type": "array", "items": { "type": "string" } },
                "search_domains": { "type": "array", "items": { "type": "string" } },
                "mtu": { "type": ["integer", "null"] }
            }
        }),
    );
    add(
        "ManagedNetworkProfile",
        json!({
            "type": "object",
            "required": ["interface", "backend", "file_path", "content"],
            "properties": {
                "interface": { "type": "string" },
                "backend": { "$ref": "#/components/schemas/PersistentNetworkBackend" },
                "file_path": { "type": "string" },
                "content": { "type": "string" },
                "spec": { "oneOf": [{ "$ref": "#/components/schemas/NetworkProfileSpec" }, { "type": "null" }] }
            }
        }),
    );
    add(
        "NetworkProfilesResponse",
        json!({
            "type": "object",
            "required": ["backend", "writable_persistence", "profiles", "management", "pending_rollback"],
            "properties": {
                "backend": { "$ref": "#/components/schemas/PersistentNetworkBackend" },
                "writable_persistence": { "type": "boolean" },
                "unsupported_reason": { "type": ["string", "null"] },
                "managed_dir": { "type": ["string", "null"] },
                "profiles": { "type": "array", "items": { "$ref": "#/components/schemas/ManagedNetworkProfile" } },
                "management": { "type": "boolean" },
                "helper_available": { "type": "boolean" },
                "reason": { "type": ["string", "null"] },
                "pending_rollback": { "oneOf": [{ "$ref": "#/components/schemas/PendingRollback" }, { "type": "null" }] }
            }
        }),
    );
    add(
        "NetworkProfilePreview",
        json!({
            "type": "object",
            "required": ["backend", "file_path", "changed", "warnings"],
            "properties": {
                "backend": { "$ref": "#/components/schemas/PersistentNetworkBackend" },
                "file_path": { "type": "string" },
                "rendered": { "type": ["string", "null"] },
                "previous": { "type": ["string", "null"] },
                "changed": { "type": "boolean" },
                "warnings": { "type": "array", "items": { "type": "string" } },
                "helper_available": { "type": "boolean" }
            }
        }),
    );
    add(
        "NetworkChange",
        json!({
            "oneOf": [
                {
                    "type": "object",
                    "required": ["action", "interface", "up"],
                    "properties": {
                        "action": { "const": "set_link_state" },
                        "interface": { "type": "string" },
                        "up": { "type": "boolean" }
                    }
                },
                {
                    "type": "object",
                    "required": ["action", "interface", "mtu"],
                    "properties": {
                        "action": { "const": "set_mtu" },
                        "interface": { "type": "string" },
                        "mtu": { "type": "integer" }
                    }
                },
                {
                    "type": "object",
                    "required": ["action", "interface", "cidr"],
                    "properties": {
                        "action": { "const": "add_address" },
                        "interface": { "type": "string" },
                        "cidr": { "type": "string" }
                    }
                },
                {
                    "type": "object",
                    "required": ["action", "interface", "cidr"],
                    "properties": {
                        "action": { "const": "delete_address" },
                        "interface": { "type": "string" },
                        "cidr": { "type": "string" }
                    }
                },
                {
                    "type": "object",
                    "required": ["action", "destination", "interface"],
                    "properties": {
                        "action": { "const": "add_route" },
                        "destination": { "type": "string" },
                        "gateway": { "type": ["string", "null"] },
                        "interface": { "type": "string" },
                        "metric": { "type": ["integer", "null"] }
                    }
                },
                {
                    "type": "object",
                    "required": ["action", "destination", "interface"],
                    "properties": {
                        "action": { "const": "delete_route" },
                        "destination": { "type": "string" },
                        "gateway": { "type": ["string", "null"] },
                        "interface": { "type": "string" },
                        "metric": { "type": ["integer", "null"] }
                    }
                }
            ]
        }),
    );
    add(
        "DockerAction",
        json!({ "type": "string", "enum": ["start", "stop", "restart", "pause", "unpause", "remove"] }),
    );
    add(
        "SchedulerJobAction",
        json!({ "type": "string", "enum": ["enable", "disable", "run_now", "delete"] }),
    );
    add(
        "ScheduledJobSpec",
        json!({
            "type": "object",
            "required": ["name", "description", "user", "on_calendar", "command", "args", "persistent", "enabled"],
            "properties": {
                "name": { "type": "string" },
                "description": { "type": "string" },
                "user": { "type": "string" },
                "on_calendar": { "type": "string" },
                "command": { "type": "string" },
                "args": { "type": "array", "items": { "type": "string" } },
                "working_dir": { "type": ["string", "null"] },
                "persistent": { "type": "boolean" },
                "enabled": { "type": "boolean" }
            }
        }),
    );
    add(
        "FileRevisionMeta",
        json!({
            "type": "object",
            "required": ["id", "path", "sha256", "size", "actor", "action", "created_at"],
            "properties": {
                "id": { "type": "integer" },
                "path": { "type": "string" },
                "sha256": { "type": "string" },
                "size": { "type": "integer" },
                "actor": { "type": "string" },
                "action": { "type": "string" },
                "created_at": { "type": "integer" }
            }
        }),
    );
    add(
        "FileRevisionDetail",
        json!({
            "type": "object",
            "required": ["id", "path", "sha256", "size", "actor", "action", "created_at", "is_utf8"],
            "properties": {
                "id": { "type": "integer" },
                "path": { "type": "string" },
                "sha256": { "type": "string" },
                "size": { "type": "integer" },
                "actor": { "type": "string" },
                "action": { "type": "string" },
                "created_at": { "type": "integer" },
                "is_utf8": { "type": "boolean" },
                "content": { "type": ["string", "null"] }
            }
        }),
    );
    add(
        "FileRevisionsResponse",
        json!({
            "type": "object",
            "required": ["revisions"],
            "properties": {
                "path": { "type": ["string", "null"] },
                "dir": { "type": ["string", "null"] },
                "revisions": { "type": "array", "items": { "$ref": "#/components/schemas/FileRevisionMeta" } }
            }
        }),
    );
    add(
        "TerminalStatus",
        json!({
            "type": "object",
            "required": ["enabled", "idle_seconds", "helper_available"],
            "properties": {
                "enabled": { "type": "boolean" },
                "idle_seconds": { "type": "integer" },
                "helper_available": { "type": "boolean" },
                "allow_root_terminal": { "type": "boolean" },
                "reason": { "type": ["string", "null"] }
            }
        }),
    );
    add(
        "Operation",
        json!({
            "type": "object",
            "required": ["operation"],
            "properties": {
                "operation": {
                    "type": "string",
                    "enum": operation_names
                },
                "recursive": {
                    "type": "boolean",
                    "description": "Applies confined chmod, chown, or set_acl operations recursively to contained files and subdirectories."
                }
            },
            "oneOf": operation_variants
        }),
    );
    add(
        "OperationRequest",
        json!({
            "type": "object",
            "required": ["operation", "confirmed"],
            "properties": {
                "operation": { "$ref": "#/components/schemas/Operation" },
                "confirmed": { "type": "boolean" }
            }
        }),
    );
    add(
        "SettingsPreferences",
        json!({
            "type": "object",
            "required": ["sample_seconds", "retention_days"],
            "properties": {
                "sample_seconds": { "type": "integer", "minimum": 2, "maximum": 60 },
                "retention_days": { "type": "integer", "minimum": 1, "maximum": 30 }
            }
        }),
    );
    add(
        "BackupBundle",
        json!({
            "type": "object",
            "properties": {
                "schema_version": { "type": "integer", "enum": [1, 2] },
                "version": { "type": "string" },
                "exported_at": { "type": "integer" },
                "authentication": { "type": "string" },
                "note": { "type": "string" },
                "preferences": { "$ref": "#/components/schemas/SettingsPreferences" },
                "configuration": { "type": "object" },
                "helper_policy": { "type": ["object", "null"] }
            }
        }),
    );
    add(
        "BackupValidationResult",
        json!({
            "type": "object",
            "required": ["valid", "changes", "warnings", "restorable_keys"],
            "properties": {
                "valid": { "type": "boolean" },
                "changes": { "type": "array", "items": { "type": "object" } },
                "warnings": { "type": "array", "items": { "type": "string" } },
                "restorable_keys": { "type": "array", "items": { "type": "string" } }
            }
        }),
    );
    add(
        "RestoreRequest",
        json!({
            "type": "object",
            "required": ["backup", "confirmed"],
            "properties": {
                "backup": { "$ref": "#/components/schemas/BackupBundle" },
                "confirmed": { "type": "boolean" }
            }
        }),
    );

    Value::Object(schemas)
}

/// Build the OpenAPI 3.1.0 specification for `/api/v1`.
pub fn document() -> Value {
    let operation_names = [
        "create_user",
        "lock_user",
        "modify_user",
        "set_user_expiry",
        "delete_user",
        "set_password",
        "list_ssh_keys",
        "add_ssh_key",
        "remove_ssh_key",
        "set_administrator",
        "create_group",
        "rename_group",
        "delete_group",
        "group_member",
        "service",
        "signal",
        "chmod",
        "chown",
        "set_acl",
        "packages",
        "set_package_hold",
        "configure_unattended_upgrades",
        "set_apt_source",
        "storage_mount",
        "firewall",
        "ssh_config",
        "network",
        "network_profile",
        "confirm_rollback",
        "revert_rollback",
        "docker_container",
        "docker_logs",
        "scheduler_upsert",
        "scheduler_action",
    ];

    let mut paths = Map::new();
    paths.insert(
        "/healthz".into(),
        json!({
            "servers": [{ "url": "/", "description": "Root-level unauthenticated readiness probe" }],
            "get": op_get("Unauthenticated readiness probe returning status and LinuxPilot version", None, false)
        }),
    );
    paths.insert(
        "/auth/status".into(),
        json!({ "get": op_get("Authentication mode and helper socket availability", None, false) }),
    );
    paths.insert(
        "/auth/login".into(),
        json!({ "post": op("Sign in with a Linux account via PAM", None, false) }),
    );
    paths.insert(
        "/auth/me".into(),
        json!({ "get": op_get("Current session identity, permissions, and CSRF token", None, true) }),
    );
    paths.insert(
        "/auth/administrative".into(),
        json!({
            "post": op("Enable administrative access by re-authenticating via PAM", None, true),
            "delete": op("Drop administrative access and return to limited mode", None, true),
        }),
    );
    paths.insert(
        "/auth/logout".into(),
        json!({ "post": op("End current session and revoke administrative token", None, true) }),
    );
    paths.insert(
        "/auth/2fa".into(),
        json!({ "get": op_get("Two-factor authentication (TOTP) enrollment status and remaining recovery codes", None, true) }),
    );
    paths.insert(
        "/auth/2fa/setup".into(),
        json!({ "post": op("Verify Linux password and generate a pending TOTP secret and otpauth provisioning URI", None, true) }),
    );
    paths.insert(
        "/auth/2fa/confirm".into(),
        json!({ "post": op("Verify initial TOTP code to enable 2FA and issue 8 recovery codes", None, true) }),
    );
    paths.insert(
        "/auth/2fa/disable".into(),
        json!({ "post": op("Disable TOTP 2FA after verifying Linux password and TOTP/recovery code", None, true) }),
    );
    paths.insert(
        "/auth/2fa/recovery-codes".into(),
        json!({ "post": op("Regenerate 8 single-use recovery codes using a live TOTP code", None, true) }),
    );
    paths.insert(
        "/system".into(),
        json!({ "get": op_get("Latest host metrics snapshot plus LinuxPilot version", Some("system.read"), true) }),
    );
    paths.insert(
        "/metrics".into(),
        json!({ "get": op_get("Latest host metrics sample", Some("system.read"), true) }),
    );
    paths.insert(
        "/metrics/history".into(),
        json!({ "get": op_get("Latest persisted historical metric samples", Some("system.read"), true) }),
    );
    paths.insert(
        "/processes".into(),
        json!({ "get": op_get("Snapshot of running OS processes", Some("processes.read"), true) }),
    );
    paths.insert(
        "/users".into(),
        json!({ "get": op_get("Local Linux account inventory", Some("users.read"), true) }),
    );
    paths.insert(
        "/users/{username}/ssh-keys".into(),
        json!({
            "parameters": [path_param("username", "Regular Linux account name", "string")],
            "get": op_get("Authorized SSH public keys for a regular user", Some("users.modify"), true)
        }),
    );
    paths.insert(
        "/groups".into(),
        json!({ "get": op_get("Local Linux group inventory", Some("groups.read"), true) }),
    );
    paths.insert(
        "/services".into(),
        json!({ "get": op_get("Loaded systemd service and timer units", Some("services.read"), true) }),
    );
    paths.insert(
        "/services/{name}".into(),
        json!({
            "parameters": [path_param("name", "Systemd service or timer unit name", "string")],
            "get": op_get("Dependencies and unit file state for a systemd unit", Some("services.read"), true)
        }),
    );
    paths.insert(
        "/logs".into(),
        json!({ "get": op_get("Cursor-paginated systemd journal query", Some("logs.read"), true) }),
    );
    paths.insert(
        "/network".into(),
        json!({ "get": op_get("Network interfaces, routes, DNS, listeners, persistent backend, and pending rollback state", Some("network.read"), true) }),
    );
    paths.insert(
        "/network/profiles".into(),
        json!({ "get": op_get("LinuxPilot-managed persistent network profile drop-ins and pending rollback state", Some("network.read"), true) }),
    );
    paths.insert(
        "/network/profiles/preview".into(),
        json!({ "post": op("Render and preview a persistent network profile drop-in", Some("network.read"), true) }),
    );
    paths.insert(
        "/firewall".into(),
        json!({ "get": op_get("UFW firewall rules, defaults, and pending rollback state", Some("security.read"), true) }),
    );
    paths.insert(
        "/storage".into(),
        json!({ "get": op_get("Block devices, SMART health telemetry, fstab, mounts, swaps, and RAID status", Some("storage.read"), true) }),
    );
    paths.insert(
        "/packages".into(),
        json!({ "get": op_get("Installed dpkg package inventory", Some("packages.read"), true) }),
    );
    paths.insert(
        "/packages/updates".into(),
        json!({ "get": op_get("Simulated APT upgrades, security classification, and reboot state", Some("packages.read"), true) }),
    );
    paths.insert(
        "/packages/holds".into(),
        json!({ "get": op_get("Held Debian packages reported by apt-mark showhold", Some("packages.read"), true) }),
    );
    paths.insert(
        "/packages/unattended-upgrades".into(),
        json!({ "get": op_get("Automatic unattended-upgrades configuration and timer state", Some("packages.read"), true) }),
    );
    paths.insert(
        "/packages/sources".into(),
        json!({ "get": op_get("Configured APT repositories and source diagnostics", Some("packages.read"), true) }),
    );
    paths.insert(
        "/packages/preview".into(),
        json!({ "post": op("Simulate an APT package transaction", Some("packages.read"), true) }),
    );
    paths.insert(
        "/packages/{name}".into(),
        json!({
            "parameters": [path_param("name", "Debian package name", "string")],
            "get": op_get("Detailed dpkg metadata for a package", Some("packages.read"), true)
        }),
    );
    paths.insert(
        "/ssh".into(),
        json!({ "get": op_get("Effective OpenSSH daemon configuration and managed drop-in overrides", Some("ssh.read"), true) }),
    );
    paths.insert(
        "/docker".into(),
        json!({ "get": op_get("Helper-backed Docker engine inventory", Some("docker.read"), true) }),
    );
    paths.insert(
        "/docker/containers/{id}/logs".into(),
        json!({
            "parameters": [path_param("id", "Docker container ID or name", "string")],
            "get": op_get("Bounded container stdout/stderr logs", Some("docker.read"), true)
        }),
    );
    paths.insert(
        "/scheduler".into(),
        json!({ "get": op_get("Systemd timers and LinuxPilot-managed scheduled jobs", Some("scheduler.read"), true) }),
    );
    paths.insert(
        "/terminal/status".into(),
        json!({ "get": op_get("Browser PTY terminal policy status and helper availability", Some("system.read"), true) }),
    );
    paths.insert(
        "/security/overview".into(),
        json!({ "get": op_get("Deterministic security findings and UID 0 inventory", Some("security.read"), true) }),
    );
    paths.insert(
        "/files".into(),
        json!({ "get": op_get("List entries in managed, user home, or root filesystem scope", Some("files.read"), true) }),
    );
    paths.insert(
        "/files/content".into(),
        json!({
            "get": op_get("Read regular UTF-8 file contents and SHA-256 digest", Some("files.read"), true),
            "put": op("Write regular UTF-8 file with optimistic SHA-256 check", Some("files.write"), true),
        }),
    );
    paths.insert(
        "/files/directory".into(),
        json!({ "post": op("Create a directory inside the confined scope", Some("files.write"), true) }),
    );
    paths.insert(
        "/files/rename".into(),
        json!({ "post": op("Rename or move an entry within the confined scope", Some("files.write"), true) }),
    );
    paths.insert(
        "/files/copy".into(),
        json!({ "post": op("Copy a regular file within the confined scope", Some("files.write"), true) }),
    );
    paths.insert(
        "/files/delete".into(),
        json!({ "post": op("Delete a file, symlink, or empty directory", Some("files.write"), true) }),
    );
    paths.insert(
        "/files/download".into(),
        json!({ "get": op_get("Download a confined regular file", Some("files.read"), true) }),
    );
    paths.insert(
        "/files/upload".into(),
        json!({ "post": op("Upload a confined regular file", Some("files.write"), true) }),
    );
    paths.insert(
        "/files/acl".into(),
        json!({ "get": op_get("Inspect POSIX ACL entries on a managed file or directory", Some("files.read"), true) }),
    );
    paths.insert(
        "/files/revisions".into(),
        json!({ "get": op_get("List confined managed-directory file revisions for a file or folder", Some("files.read"), true) }),
    );
    paths.insert(
        "/files/revisions/{id}".into(),
        json!({
            "parameters": [path_param("id", "Stored file revision identifier", "integer")],
            "get": op_get("Inspect metadata and UTF-8 content for a stored file revision", Some("files.read"), true)
        }),
    );
    paths.insert(
        "/files/revisions/{id}/restore".into(),
        json!({
            "parameters": [path_param("id", "Stored file revision identifier", "integer")],
            "post": op("Restore a stored file revision into the confined managed directory", Some("files.write"), true)
        }),
    );
    paths.insert(
        "/operations".into(),
        json!({ "post": op_body("Execute a typed privileged helper operation synchronously", None, "#/components/schemas/OperationRequest") }),
    );
    let mut async_op = op_body(
        "Enqueue a typed privileged helper operation into the background worker",
        None,
        "#/components/schemas/OperationRequest",
    );
    async_op.as_object_mut().unwrap().insert(
        "responses".into(),
        json!({
            "202": { "description": "Accepted and queued" },
            "401": { "$ref": "#/components/responses/Error" },
            "403": { "$ref": "#/components/responses/Error" },
            "429": { "$ref": "#/components/responses/Error" },
        }),
    );
    paths.insert("/operations/async".into(), json!({ "post": async_op }));
    paths.insert(
        "/capabilities".into(),
        json!({ "get": op_get("Session permissions and capability availability", None, true) }),
    );
    paths.insert(
        "/openapi.json".into(),
        json!({ "get": op_get("OpenAPI 3.1.0 specification for LinuxPilot API v1", Some("system.read"), true) }),
    );
    paths.insert(
        "/settings".into(),
        json!({
            "get": op_get("Effective monitoring preferences and server configuration", Some("system.read"), true),
            "put": op_body("Update monitoring sampling and retention preferences", Some("settings.manage"), "#/components/schemas/SettingsPreferences"),
        }),
    );
    paths.insert(
        "/settings/export".into(),
        json!({ "get": op_get("Export sanitized configuration backup JSON bundle (requires settings.manage and audit.read)", Some("settings.manage, audit.read"), true) }),
    );
    paths.insert(
        "/settings/validate".into(),
        json!({ "post": op_body("Validate an exported configuration backup and compute preference diff", Some("settings.manage"), "#/components/schemas/BackupBundle") }),
    );
    paths.insert(
        "/settings/restore".into(),
        json!({ "post": op_body("Restore validated monitoring preferences from a configuration backup", Some("settings.manage"), "#/components/schemas/RestoreRequest") }),
    );
    paths.insert(
        "/sessions".into(),
        json!({
            "get": op_get("List active sessions for the signed-in Linux account", None, true),
            "delete": op("Revoke all active sessions and administrative tokens for the signed-in account", None, true),
        }),
    );
    paths.insert(
        "/audit".into(),
        json!({ "get": op_get("Latest 200 hash-chained application audit log events", Some("audit.read"), true) }),
    );
    paths.insert(
        "/audit/verify".into(),
        json!({ "get": op_get("Verify SHA-256 audit hash-chain integrity and external sink status", Some("audit.read"), true) }),
    );
    paths.insert(
        "/audit/export".into(),
        json!({ "get": op_get("Download up to 10,000 chronological hash-chained audit events as JSON Lines", Some("audit.read"), true) }),
    );
    paths.insert(
        "/jobs".into(),
        json!({ "get": op_get("Latest 100 durable privileged operation jobs", Some("audit.read"), true) }),
    );
    paths.insert(
        "/jobs/{id}".into(),
        json!({
            "parameters": [path_param("id", "Operation job UUID", "string")],
            "get": op_get("Detailed status and output for one operation job", None, true)
        }),
    );
    paths.insert(
        "/ws/metrics".into(),
        json!({ "get": op_get("WebSocket stream of live Metrics snapshots", Some("system.read"), true) }),
    );
    paths.insert(
        "/ws/logs".into(),
        json!({ "get": op_get("WebSocket stream of filtered journalctl entries", Some("logs.read"), true) }),
    );
    paths.insert(
        "/ws/jobs".into(),
        json!({ "get": op_get("WebSocket stream of live privileged operation job updates and package transaction output", None, true) }),
    );
    paths.insert(
        "/ws/terminal".into(),
        json!({ "get": op_get("WebSocket bridge to a helper POSIX PTY session", Some("terminal.access"), true) }),
    );

    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "LinuxPilot API",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "Single-host Linux server administration API backed by an unprivileged Axum service and a root privileged helper.",
            "license": {
                "name": "MIT"
            }
        },
        "servers": [{ "url": "/api/v1" }],
        "paths": Value::Object(paths),
        "components": {
            "securitySchemes": {
                "sessionCookie": {
                    "type": "apiKey",
                    "in": "cookie",
                    "name": "linuxpilot_session"
                },
                "csrfHeader": {
                    "type": "apiKey",
                    "in": "header",
                    "name": "X-CSRF-Token"
                }
            },
            "responses": {
                "Error": {
                    "description": "Structured API error envelope",
                    "content": {
                        "application/json": {
                            "schema": { "$ref": "#/components/schemas/ErrorEnvelope" }
                        }
                    }
                }
            },
            "schemas": component_schemas(&operation_names)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::document;

    #[test]
    fn generates_valid_openapi_31_document_with_core_paths() {
        let doc = document();
        assert_eq!(doc["openapi"], "3.1.0");
        assert_eq!(doc["info"]["title"], "LinuxPilot API");
        let paths = doc["paths"].as_object().unwrap();
        assert!(paths.len() >= 45);
        for required in [
            "/healthz",
            "/auth/login",
            "/openapi.json",
            "/packages/holds",
            "/packages/unattended-upgrades",
            "/network/profiles",
            "/network/profiles/preview",
            "/files/revisions",
            "/files/revisions/{id}",
            "/files/revisions/{id}/restore",
            "/settings/export",
            "/settings/validate",
            "/settings/restore",
            "/ws/terminal",
        ] {
            assert!(paths.contains_key(required), "missing path {required}");
        }
        let op_schema = &doc["components"]["schemas"]["Operation"];
        let op_enum = op_schema["properties"]["operation"]["enum"]
            .as_array()
            .unwrap();
        let op_one_of = op_schema["oneOf"].as_array().unwrap();
        assert_eq!(
            op_enum.len(),
            op_one_of.len(),
            "Operation enum and oneOf variant count must match"
        );
        for op_name in [
            "set_package_hold",
            "configure_unattended_upgrades",
            "network_profile",
        ] {
            assert!(
                op_enum.iter().any(|v| v == op_name),
                "missing operation {op_name}"
            );
        }
    }
}
