# Security policy

## Scope

UNISON is a local-first case-recording and evidence-integrity toolkit. The current release is intended for development, evaluation, and controlled demonstrations with synthetic or non-sensitive data.

## Important limitations

- The CLI has no user authentication, role-based access control, or multi-user session management. The `--actor` value is an operator label, not proof of identity.
- SQLite files are not encrypted by UNISON. Use an encrypted, access-controlled device and backups. Do not place case data in a shared or public folder.
- Evidence files remain at their original paths. UNISON stores file metadata and SHA-256 hashes; it does not preserve the original media, create forensic images, validate acquisition procedures, or certify legal chain of custody.
- Append-only database triggers discourage ordinary application-level edits to custody and audit rows. SHA-256 hash chains make edits, removals, and reordering detectable when the trusted prior chain is retained. A person with unrestricted database access can disable triggers or rewrite the entire database and recompute the hashes. Independent tamper evidence requires externally anchoring chain-head hashes in a separately controlled system.
- The project has no connection to law-enforcement systems, government records, external identity services, or production intelligence feeds.

Do not use this release as the sole system of record for a real investigation or regulated evidentiary process. A production deployment requires a threat model, authenticated identity, authorization controls, encryption and key management, protected backups, monitoring, independent security review, and applicable legal and records-management approval.

## Reporting

Do not include real case information, evidence, personal data, credentials, or database files in a public issue. Report suspected vulnerabilities privately to the repository maintainer through GitHub's private vulnerability reporting feature, when enabled.
