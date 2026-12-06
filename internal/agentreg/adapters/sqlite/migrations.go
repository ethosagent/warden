// Package sqlite is the SQLite implementation of agentreg.Store on the
// control plane's cpstate database.
package sqlite

import "github.com/ethosagent/warden/internal/cpstate"

// MigrationID is the registry's first migration; CertsMigrationID adds the
// machine certificate table (#378).
const (
	MigrationID      = "agents/0001"
	CertsMigrationID = "agents/0003"
	// ServiceGroupsMigrationID adds agents.service_groups_json (#818).
	ServiceGroupsMigrationID = "agents/0004"
)

// migration0001 creates the registry. Values are validated in Go, not with
// CHECK constraints, so a later phase can add a status without a table
// rebuild. agent_keys.jkt is the primary key: a key thumbprint belongs to one
// agent, whichever agent tries to claim it. There is no DELETE anywhere in
// this package (TestNoDeleteOfAgents): agent rows are permanent and keys are
// only replaced as a set by Update.
const migration0001 = `
CREATE TABLE agents (
    id                  TEXT    PRIMARY KEY,
    display_name        TEXT    NOT NULL,
    owner_iss           TEXT    NOT NULL,
    owner_sub           TEXT    NOT NULL,
    owner_email         TEXT    NOT NULL,
    allowed_groups_json TEXT    NOT NULL,
    allowed_scopes_json TEXT    NOT NULL,
    status              TEXT    NOT NULL,
    revision            INTEGER NOT NULL,
    created_at          INTEGER NOT NULL,
    created_by          TEXT    NOT NULL,
    updated_at          INTEGER NOT NULL,
    updated_by          TEXT    NOT NULL
);
CREATE TABLE agent_keys (
    jkt      TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL REFERENCES agents(id),
    kid      TEXT NOT NULL,
    alg      TEXT NOT NULL,
    jwk_json TEXT NOT NULL
);
CREATE UNIQUE INDEX idx_agent_keys_kid ON agent_keys (agent_id, kid);
`

// MigrationID0002 adds the headless issuance columns.
const MigrationID0002 = "agents/0002"

// migration0002 adds headless issuance (#377): the per-agent switch (default
// 0, so every existing agent stays off) and the service owner principal.
const migration0002 = `
ALTER TABLE agents ADD COLUMN headless_enabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE agents ADD COLUMN service_owner TEXT NOT NULL DEFAULT '';
`

// migration0003 binds machine client certificates to agents (#378). fp is the
// SHA-256 of the leaf DER, lower-case hex: a certificate belongs to one agent
// whichever agent tries to claim it, revoked or not. A revoked row is kept so
// the revocation stays sticky; the table is replaced per agent by Update and
// never touches the agents table.
const migration0003 = `
CREATE TABLE agent_certs (
    fp       TEXT    PRIMARY KEY,
    agent_id TEXT    NOT NULL REFERENCES agents(id),
    revoked  INTEGER NOT NULL
);
CREATE INDEX idx_agent_certs_agent ON agent_certs (agent_id);
`

// migration0004 adds serviceGroups (#818): the groups a headless token
// carries. The default '[]' is "unset", so every existing agent keeps carrying
// all its allowed groups.
const migration0004 = `
ALTER TABLE agents ADD COLUMN service_groups_json TEXT NOT NULL DEFAULT '[]';
`

// Migrations returns the cpstate migrations the registry needs. The control
// plane registers them in StateMigrations so every opener of warden-cp.db
// (the server, the harness, the offline CLIs) passes the downgrade guard.
func Migrations() []cpstate.Migration {
	return []cpstate.Migration{{ID: MigrationID, SQL: migration0001}, {ID: MigrationID0002, SQL: migration0002}, {ID: CertsMigrationID, SQL: migration0003}, {ID: ServiceGroupsMigrationID, SQL: migration0004}}
}
