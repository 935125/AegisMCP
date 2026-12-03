# Security policy

Report suspected vulnerabilities privately to the repository maintainer. Do not publish credential values or open a public issue containing exploit details before coordinated review.

The current artifact is a development build with blocked release gates. See [the engineering report](docs/V7_ENGINEERING_REPORT.md), [threat model](docs/THREAT_MODEL.md) and [protection boundaries](docs/SECURITY_BOUNDARIES.md).

Protected operations must traverse the gateway and trusted executor. Broker mode does not control unrelated processes, built-in IDE tools, shell commands or model connections. Same-user processes share the Windows DPAPI boundary. Native OS network enforcement is unavailable, and requesting Enforce is refused even if Docker is installed.

DLP supports bounded inspected representations; it does not establish arbitrary fragment tracking or semantic information flow inside an external model. Local audit hashes cannot resist replacement of all local state. Pending approvals are ephemeral; committed broker reservations preserve replay resistance across restart. Unknown external outcomes must remain indeterminate and must not be retried automatically.

Use synthetic credentials for every automated test. Do not publish vaults, tokens, private keys, runtime databases, sensitive logs or unresolved historical credentials. GitHub Push Protection must remain enabled.

Windows role files are created with protected current-user/SYSTEM access. Startup refuses previously exposed tokens in a broad-access state directory; migrate to fresh private state and rotate those role credentials. Persistent management/agent tokens have no automatic expiry. Browser memory clearing does not revoke them. See the protection boundaries for migration and session limitations.
