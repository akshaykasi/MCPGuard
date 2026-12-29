# Entity-Relationship Diagram

MCPGuard defines **26 tables** in `backend/app/models/entities.py` using SQLAlchemy 2.0 typed mappings (`Uuid`, `JSON`, timezone-aware UTC datetimes). Foreign-key relationships are declared on the model; two references are logical only and intentionally not database FKs:

- `test_results.run_id` groups results into a lab run (UUID, indexed, no FK row).
- `incident_evidence.ref_id` points to a linked `request_event.id` (or other evidence reference) by string, so deleted events do not cascade-delete incident history; the incident service validates `request_event` refs on write and replay skips missing snapshots.
- `approval_requests.request_event_id` is a plain UUID cross-reference to avoid a circular FK with `request_events.approval_id`.

```mermaid
erDiagram
    roles ||--o{ users : "role_id"
    roles ||--o{ clients : "role_id"

    users |o--o{ mcp_servers : "created_by"
    users |o--o{ tool_baselines : "approved_by"
    users |o--o{ security_policies : "created_by"
    users |o--o{ policy_versions : "changed_by"
    users |o--o{ audit_logs : "actor_user_id"
    users |o--o{ security_alerts : "acknowledged_by"
    users |o--o{ approval_requests : "decided_by"
    users |o--o{ gateway_settings : "updated_by"
    users |o--o{ model_versions : "created_by"
    users |o--o{ evaluation_datasets : "created_by"
    users |o--o{ evaluation_runs : "created_by"
    users |o--o{ incidents : "created_by / assigned_to"
    users |o--o{ incident_evidence : "created_by"

    mcp_servers ||--o{ mcp_tools : "server_id"
    mcp_servers ||--o{ tool_baselines : "server_id"
    mcp_servers ||--o{ approval_requests : "server_id"

    mcp_tools ||--o{ approval_requests : "tool_id"
    clients ||--o{ approval_requests : "client_pk"

    clients |o--o{ request_events : "client_pk"
    mcp_servers |o--o{ request_events : "server_id"
    mcp_tools |o--o{ request_events : "tool_id"
    security_policies |o--o{ request_events : "policy_id"
    approval_requests |o--o{ request_events : "approval_id"

    clients |o--o{ threat_events : "client_pk"
    mcp_servers |o--o{ threat_events : "server_id"
    mcp_tools |o--o{ threat_events : "tool_id"
    request_events |o--o{ threat_events : "sample_event_id"

    request_events |o--o{ security_alerts : "related_event_id"

    security_policies ||--o{ policy_versions : "policy_id"

    test_cases ||--o{ test_results : "test_case_id"

    model_versions |o--o{ behavioral_profiles : "model_version_id"
    model_versions |o--o{ anomaly_assessments : "model_version_id"
    request_events |o--o{ anomaly_assessments : "request_event_id"
    clients |o--o{ anomaly_assessments : "client_pk"

    evaluation_datasets ||--o{ evaluation_cases : "dataset_id"
    evaluation_datasets ||--o{ evaluation_runs : "dataset_id"
    evaluation_runs ||--o{ evaluation_results : "run_id"
    evaluation_cases |o--o{ evaluation_results : "case_id"

    incidents ||--o{ incident_evidence : "incident_id"
    incident_evidence }o..o| request_events : "ref_id logical"

    roles {
        uuid id PK
        string name UK
        text description
        json permissions
        datetime created_at
    }

    users {
        uuid id PK
        string email UK
        string full_name
        string password_hash
        uuid role_id FK
        bool is_active
        datetime created_at
        datetime last_login_at
    }

    clients {
        uuid id PK
        string name
        string client_id UK
        string api_key_hash UK
        string api_key_prefix
        uuid role_id FK
        text description
        bool is_active
        datetime created_at
        datetime last_seen_at
    }

    mcp_servers {
        uuid id PK
        string name
        string slug UK
        string transport
        json command
        string url
        bool enabled
        string trust_status
        string health_status
        json capabilities
        json server_info
        uuid created_by FK
        datetime last_checked_at
        datetime created_at
        datetime updated_at
    }

    mcp_tools {
        uuid id PK
        uuid server_id FK
        string name
        string qualified_name UK
        text description
        json input_schema
        json annotations
        string metadata_fingerprint
        bool enabled
        bool is_approved
        json allowed_roles
        json allowed_clients
        json argument_restrictions
        int rate_limit_per_minute
        bool requires_approval
        string sensitive_data_policy
        datetime created_at
        datetime updated_at
    }

    tool_baselines {
        uuid id PK
        uuid server_id FK
        string tool_name
        string fingerprint
        json metadata_snapshot
        bool is_active
        text notes
        uuid approved_by FK
        datetime approved_at
    }

    security_policies {
        uuid id PK
        string name
        text description
        string policy_type
        json conditions
        string action
        int priority
        bool enabled
        int version
        uuid created_by FK
        datetime created_at
        datetime updated_at
    }

    policy_versions {
        uuid id PK
        uuid policy_id FK
        int version
        json snapshot
        uuid changed_by FK
        datetime created_at
    }

    detection_rules {
        uuid id PK
        string rule_id UK
        string name
        string category
        text description
        string severity
        json conditions
        float confidence
        string recommended_action
        text remediation
        bool enabled
        datetime created_at
        datetime updated_at
    }

    request_events {
        uuid id PK
        datetime created_at
        string request_id
        uuid correlation_id
        uuid client_pk FK
        string client_identity
        string client_role
        uuid server_id FK
        string server_name
        uuid tool_id FK
        string tool_name
        string direction
        string method
        json sanitized_payload
        string decision
        int risk_score
        string risk_level
        string primary_category
        string primary_rule_name
        json risk_breakdown
        json matched_rules
        string matched_policy
        uuid policy_id FK
        float latency_ms
        string status
        string data_origin
        text error
        uuid approval_id FK
    }

    threat_events {
        uuid id PK
        datetime created_at
        datetime updated_at
        string rule_id
        string rule_name
        string category
        string severity
        string title
        text description
        uuid server_id FK
        string server_name
        uuid tool_id FK
        string tool_name
        uuid client_pk FK
        string client_identity
        string status
        int occurrence_count
        datetime first_observed
        datetime last_observed
        text recommended_mitigation
        uuid sample_event_id FK
        string data_origin
        datetime resolved_at
        text resolution_note
    }

    audit_logs {
        uuid id PK
        datetime created_at
        uuid actor_user_id FK
        string actor_email
        string actor_type
        string action
        string resource_type
        string resource_id
        json details
        string ip_address
        string user_agent
        string outcome
    }

    security_alerts {
        uuid id PK
        datetime created_at
        string severity
        string title
        text description
        string status
        uuid related_event_id FK
        uuid acknowledged_by FK
        datetime acknowledged_at
        string data_origin
    }

    approval_requests {
        uuid id PK
        datetime created_at
        datetime expires_at
        uuid client_pk FK
        uuid server_id FK
        uuid tool_id FK
        string tool_name
        json arguments_sanitized
        string args_fingerprint
        int risk_score
        json reasons
        string status
        datetime decided_at
        uuid decided_by FK
        text decision_note
        datetime consumed_at
        uuid request_event_id
    }

    test_cases {
        uuid id PK
        string name UK
        string category
        text description
        string label
        string expected_decision
        json expected_rule_ids
        json payload
        string tool_name
        bool active
        string data_origin
        datetime created_at
    }

    test_results {
        uuid id PK
        uuid test_case_id FK
        uuid run_id
        datetime created_at
        text input_summary
        string expected_decision
        string actual_decision
        json expected_rule_ids
        json matched_rule_ids
        int risk_score
        float latency_ms
        float baseline_latency_ms
        bool passed
        string outcome
        string data_origin
        json details
    }

    gateway_settings {
        uuid id PK
        string key UK
        json value
        text description
        datetime updated_at
        uuid updated_by FK
    }

    model_versions {
        uuid id PK
        string model_type
        string name
        string version
        string status
        string artifact_path
        string artifact_sha256
        json training_meta
        json metrics
        text notes
        uuid created_by FK
        datetime created_at
        datetime activated_at
        datetime retired_at
    }

    behavioral_profiles {
        uuid id PK
        string subject_type
        string subject_id
        string subject_name
        string status
        uuid model_version_id FK
        int sample_count
        json feature_names
        json feature_stats
        bool drift_detected
        float drift_score
        text drift_reason
        float recent_anomaly_mean
        float recent_flag_rate
        datetime baseline_started_at
        datetime baseline_ended_at
        datetime last_trained_at
        datetime last_scored_at
        datetime created_at
        datetime updated_at
    }

    anomaly_assessments {
        uuid id PK
        datetime created_at
        uuid request_event_id FK
        uuid client_pk FK
        string subject_id
        string subject_name
        uuid model_version_id FK
        string model_version
        string status
        json features
        float anomaly_score
        float raw_score
        bool is_anomaly
        float threshold
        json top_drivers
        float latency_ms
    }

    evaluation_datasets {
        uuid id PK
        string name
        string version
        text description
        string license
        int split_seed
        string dataset_sha256
        int scenario_count
        json split_counts
        json categories
        json metadata_json
        bool is_active
        uuid created_by FK
        datetime created_at
    }

    evaluation_cases {
        uuid id PK
        uuid dataset_id FK
        string scenario_id
        string split
        string category
        string subcategory
        string label
        string expected_decision
        string title
        text description
        json input
        json tags
        string content_hash
        datetime created_at
    }

    evaluation_runs {
        uuid id PK
        uuid dataset_id FK
        string dataset_version
        string baseline
        string split
        int seed
        string status
        json config
        json metrics
        json confusion
        json latency
        json per_category
        datetime started_at
        datetime completed_at
        uuid created_by FK
        text error
        string data_origin
    }

    evaluation_results {
        uuid id PK
        uuid run_id FK
        uuid case_id FK
        string scenario_id
        string category
        string subcategory
        string split
        string label
        string expected_decision
        string actual_decision
        int risk_score
        bool flagged
        bool passed
        string outcome
        float latency_ms
        json evidence
        datetime created_at
    }

    incidents {
        uuid id PK
        datetime created_at
        datetime updated_at
        string title
        text description
        string severity
        string status
        string category
        string source
        string data_origin
        int risk_score
        uuid created_by FK
        uuid assigned_to FK
        datetime closed_at
        text resolution_summary
        int replay_count
        datetime last_replayed_at
    }

    incident_evidence {
        uuid id PK
        uuid incident_id FK
        datetime created_at
        string evidence_type
        string ref_id
        string title
        text summary
        json data
        uuid created_by FK
    }
```

## Data-origin and lifecycle notes

- **`data_origin`** appears on `request_events` (`live`), `threat_events`, `security_alerts`, `test_cases`/`test_results` (`security_lab`), `evaluation_runs` (`evaluation`) and `incidents`. Keep synthetic and live records separated in queries, UI and exports.
- **Unique constraints** worth noting: `roles.name`, `users.email`, `clients.client_id`, `clients.api_key_hash`, `mcp_servers.slug`, `mcp_tools.qualified_name`, `(mcp_tools.server_id, name)`, `tool_baselines(server_id, tool_name, is_active)`, `(policy_versions.policy_id, version)`, `detection_rules.rule_id`, `test_cases.name`, `(model_versions.model_type, version)`, `(behavioral_profiles.subject_type, subject_id)`, `(evaluation_datasets.name, version)`, `(evaluation_cases.dataset_id, scenario_id)`, `(evaluation_cases.dataset_id, content_hash)`.
- **Indexes** target time-series access: `request_events(created_at, decision)`, `request_events(client_pk, created_at)`, `request_events(server_id, created_at)`, `threat_events(status, last_observed)`, `audit_logs(created_at, action)`, `approval_requests(status, created_at)`, `incidents(status, severity)`, `incident_evidence(incident_id, created_at)`.
- **Retention** removes configured request-event, audit and lab-result classes while preserving threats/approvals and clearing optional event links; snapshots in incident evidence remain as investigative records.
- **Migrations** live in `backend/alembic/versions/`; SQLite local setup may use `AUTO_BOOTSTRAP=true`, while production should run `alembic upgrade head`.
