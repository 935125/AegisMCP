# Security boundaries

AegisMCP mediates operations routed through its declared gateway and trusted execution interfaces. Claims below are scoped to the implementation and regression corpus; they are not universal guarantees.

## Trusted and untrusted components

| Component | Role and boundary |
|---|---|
| AI client/model | Untrusted requests and text; cannot establish trusted identity or approval |
| Stdio bridge | Trusted lightweight transport; uses the agent role credential |
| Persistent daemon | Trusted owner of policy, approval, vault, provenance and audit state |
| Policy/IFC/DLP/approval engines | Trusted enforcement code; errors deny protected execution |
| Execution broker/provider adapters | Trusted final mediation and credential insertion |
| Human management interface | Separate read and administrative mutation credentials; no agent self-approval tool |
| Native MCP worker | Untrusted output and metadata; fixed approved schemas and allowlists; no real provider credential passed explicitly |
| External provider | Outside local trust boundary; bounded/redacted responses and uncertain outcomes handled explicitly |
| Operating system | Supplies process, file, DPAPI and networking mechanisms; stronger separate-user isolation is not established |

## Properties exercised by tests

Provider writes require independently evaluated operation authorization, acceptable managed flow, exact stored content, context exposure clearance, DLP clearance and applicable single-use approval before scoped credential retrieval. Blocked workflows assert credential retrieval and synthetic upstream counters, rather than relying only on an HTTP error. An approval cannot authorize write-down prohibited by IFC. Declassification is unavailable and fails closed.

Managed objects have immutable stored content and copied metadata, owner-context checks, expiry, bounded parent references and monotonic classification. The daemon shares one stable exposure context across connections and restores RESTRICTED exposure on restart. Distinct client connections under this shared principal are not separate tenants.

The local service uses separate transport, management-read and administrative tokens. Origin checks and header authentication are application controls. Credentials are not included in bridge arguments, URLs, frontend bundles, worker environments or MCP results by the supported credential path. These statements do not imply that a hostile same-user process cannot read the token files or act as the user.

## Explicit exclusions and remaining limits

- Unrelated MCP servers, native shell commands, direct networking, another host and data already available outside the gateway are outside mediation.
- Broker mode has no verified native worker filesystem or network sandbox. Enforce activation is blocked, including when Docker is merely detected, until actual gateway-worker confinement is verified.
- Windows current-user DPAPI protects supported persisted content and credentials at rest under its OS scope. It does not isolate mutually hostile applications running as that user. POSIX-style mode bits alone are not evidence of restrictive Windows ACLs.
- Role tokens separate application roles; they do not exclude an agent process with unrestricted access to the same account's files, processes or DPAPI facilities. A restricted Windows service identity, suitable ACLs and independent administrative confirmation remain stronger deployment designs requiring separate implementation and review.
- No external runtime tracks arbitrary paraphrases or decisions inside a model. Exposure is a conservative authorization rule and may block unrelated legitimate output.
- A local hash chain provides evidence of covered record changes when a trusted chain is retained. It cannot prevent complete database replacement/recomputation by a sufficiently privileged actor. No external audit anchor is implemented.
- DLP has bounded supported encodings and false positives/negatives; cooperative deadlines are not hard real-time guarantees. Oversized, unsupported or uninspectable protected content is rejected.
- A successful internal test run is neither a proof of noninterference nor independent security certification.

See [IFC limitations](IFC_LIMITATIONS.md) and the final engineering report for remaining failed or blocked acceptance gates. [Daemon integration evidence](../artifacts/verification/daemon-real-worker.txt) records actual local service, bridge, human approval and subprocess-worker interaction.
