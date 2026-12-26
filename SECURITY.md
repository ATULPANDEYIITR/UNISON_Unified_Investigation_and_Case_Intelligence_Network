# Security policy

## Scope

UNISON is a local-first case-recording and evidence-integrity toolkit. The current release is intended for development, evaluation, and controlled demonstrations with synthetic or non-sensitive data.

## Implemented local controls

- Local operator accounts use PBKDF2-HMAC-SHA256 password hashes with per-account random salts and 600,000 iterations. Passwords are prompted without terminal echo. Five consecutive failed logins cause a 15-minute lockout.
- Application roles are administrator, investigator, analyst, auditor, and viewer. The CLI checks permissions for each command. Full case exports require the export permission.
- SQLCipher support is available through the optional encrypted installation extra. Database keys are derived using scrypt and a random salt. The non-secret KDF parameters and salt are stored in a separate `.keyinfo` sidecar.
- Encrypted backups include the database and matching key metadata. Rekeying creates a separate encrypted copy rather than replacing the active database.
- Detached audit checkpoints contain database identity and audit/custody chain heads. The verifier checks that a saved checkpoint remains a valid prefix of the current chains.

## Important limitations

- Authentication and role checks are application-layer controls. Anyone with direct filesystem/database access, the process identity, or the ability to run code under the service account can bypass them. This is not MFA, SSO, an external identity provider, or per-record authorization.
- SQLCipher is optional unless `UNISON_REQUIRE_ENCRYPTION=1` is enabled. The compatibility profile can still use plaintext SQLite. Use encrypted mode for secured local deployments.
- The `.keyinfo` sidecar is required for decryption. Store it with the encrypted database and backup, but keep the passphrase separately. Losing the passphrase makes the database unrecoverable.
- Detached anchor manifests are hash checkpoints, not digital signatures or remote timestamps. The file must be copied to independently administered immutable storage to establish a separate trust boundary. A manifest stored beside the database can be replaced by someone who controls both files.
- Evidence files remain at their original paths. UNISON stores file metadata and SHA-256 hashes; it does not preserve the original media, create forensic images, validate acquisition procedures, or certify legal chain of custody.
- Append-only database triggers discourage ordinary application-level edits to custody and audit rows. SHA-256 hash chains make edits, removals, and reordering detectable when the trusted prior chain is retained. A person with unrestricted database access can disable triggers or rewrite the entire database and recompute the hashes. Independent tamper evidence requires externally anchoring chain-head hashes in a separately controlled system.
- The project has no connection to law-enforcement systems, government records, external identity services, or production intelligence feeds.

Do not use this release as the sole system of record for a real investigation or regulated evidentiary process. A production deployment still requires an approved threat model, separately administered host/storage identities, protected secrets management, independent anchor storage, tested restore and disaster recovery, monitoring, independent security review, and applicable legal and records-management approval. Application RBAC does not replace operating-system isolation.

## Container deployment

The provided container image runs as a non-root numeric user. The Compose configuration
uses a read-only root filesystem, a dedicated writable data volume, dropped Linux
capabilities, and `no-new-privileges`. It publishes no network ports because the
application is a CLI and does not expose an HTTP service.

These controls reduce the container's ambient privileges. The 1.5.0 image also installs
SQLCipher and requires encrypted database storage and local operator authentication.
The controls do not isolate data from a Docker administrator or host root, provide MFA
or remote identity federation, or replace host patching, independent anchor storage,
backup protection, and incident response. Supply secrets through an approved runtime
secret manager; never bake them into the image or commit them to the repository.

## Reporting

Do not include real case information, evidence, personal data, credentials, or database files in a public issue. Report suspected vulnerabilities privately to the repository maintainer through GitHub's private vulnerability reporting feature, when enabled.
