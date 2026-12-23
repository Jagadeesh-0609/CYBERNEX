# Architecture and data flow

## Design scope

CYBERNEX is a single-instance Windows security operations project. The local setup uses MySQL 8, an authenticated FastAPI service, PowerShell collection, a foreground Python detection worker and a loopback-only Node.js dashboard. It deliberately avoids a distributed message broker, network scanning and automatic containment.

## Components

```mermaid
flowchart TB
  subgraph Endpoint["Monitored Windows endpoint"]
    S["Security and System logs"]
    C["collector.ps1<br/>collector identity + checkpoint"]
    S --> C
  end
  subgraph Backend["Local backend :8001"]
    I["Authenticated ingestion + heartbeat"]
    Q["Bearer-authenticated alert, asset, event and analytics APIs"]
    R["Foreground detection worker<br/>single process"]
    DB[("MySQL cybernex_db<br/>Alembic 0005")]
    I --> DB
    DB --> R
    R --> DB
    Q <--> DB
  end
  subgraph Console["Local dashboard :5173"]
    UI["SOC workspace"]
    PROXY["Node proxy and local helpers"]
    GEO["Bundled IP-country + city data"]
    PDF["PDF snapshot"]
    UI <--> PROXY
    PROXY --> GEO
    UI --> PDF
  end
  C -->|"Collector-authenticated API"| I
  PROXY <-->|"Authenticated /api/v1"| Q
```

The Node process proxies requests to the configured local API. It does not connect directly to MySQL. The permitted local IP and city helpers use bundled data with no external geolocation request. They check authentication through the backend; adapter inventory is restricted to administrators.

### Runtime responsibilities

| Component | Responsibility | Failure behavior |
| --- | --- | --- |
| Windows collector | Reads eligible Windows records, sends batches and periodic heartbeat | Access failure or API interruption prevents reliable collection; inspect the console before retrying |
| Ingestion API | Validates collector identity and payload, stores new events and handles duplicates | Rejected requests are not evidence of collection success |
| Detection worker | Reviews stored matching events across six rules and saves alerts | Run a single worker. If it stops, monitoring may appear online even without new detections |
| MySQL | Persists application records, alert evidence references and workflow history | Back up before changes; database availability is required |
| Node dashboard | Serves browser modules, local lookups and authenticated API relay | A dashboard restart does not control the worker or collector |
| Reporting | Builds an alert-version snapshot using authenticated alert/evidence/history reads | Refuses inconsistent or incomplete history; review exported content before sharing |

## Logical data relationships

```mermaid
erDiagram
    ROLES ||--o{ USERS : authorizes
    ASSETS ||--o{ COLLECTORS : registers
    COLLECTORS ||--o{ SECURITY_EVENTS : receives
    ASSETS ||--o{ DETECTION_ALERTS : monitored_on
    SECURITY_EVENTS ||--o{ DETECTION_ALERTS : triggers
    DETECTION_ALERTS ||--o{ ALERT_ACTIVITY : records
    USERS o|--o{ DETECTION_ALERTS : owns
    USERS ||--o{ ALERT_ACTIVITY : acts
```

This is a logical relationship diagram, not an exhaustive database definition. Additional supporting evidence IDs are stored on an alert; their event rows are retrieved through the relevant collector-to-asset relationship. Refer to SQLAlchemy models and Alembic migrations for column types, constraints and indexes.

## Alert processing

```mermaid
sequenceDiagram
    participant W as Windows log
    participant C as Collector
    participant API as FastAPI
    participant DB as MySQL
    participant R as Detector
    participant U as Analyst console
    W->>C: Recorded event
    C->>API: Authenticated event batch
    API->>DB: Store accepted evidence
    R->>DB: Read stored candidate events
    R->>DB: Persist alert and evidence references
    U->>API: Poll alerts
    API->>DB: Read alert and matching trigger
    API-->>U: Rule, target, source provenance, state
    U->>U: Offline country or scope lookup
    U->>API: Versioned analyst action
    API->>DB: Update state and insert action
    U->>API: Read alert, evidence and history
    U->>U: Generate PDF snapshot
```

The latest-alert panel polls approximately every five seconds while visible. Analytics refresh at approximately 30 seconds; the example collector polls approximately every ten seconds and the worker waits 30 seconds between scans. This is polling rather than a guaranteed event delivery channel. Delayed ingestion, backlogs, errors or hidden tabs can add lag. The alert's event time, receipt time and detection time represent different stages.

## Source provenance and geography

The alert API adds an `origin` object derived from the stored rule source and matching trigger event on the same asset. Missing or invalid values remain unavailable. Conflicting addresses are surfaced without selecting an arbitrary IP. The observed source is distinct from the monitored asset's IP and analyst-assigned city.

- Public IP: offline country estimate when a database range matches.
- Private, loopback, link-local, shared or reserved IP: scope only.
- Unsupported, conflicting or absent IP: unavailable; no invented geography.

Country estimates are not precise locations or identities. Atlas pins are manually assigned endpoint sites; the graph shows registered collector relationships rather than inferred traffic. The snapshot of IP country ranges is not continuously updated.

## Access and state

Admin, analyst and viewer roles may read authorized alert evidence and notes under the existing reader dependency. Admins can assign alerts; analysts can act on their own or unassigned alerts subject to the API constraints. The analyst activity analytics endpoint is admin-only. Each successful action increments the alert version and adds an activity record within one transaction. An optimistic concurrency conflict requires a refresh.

```mermaid
stateDiagram-v2
    [*] --> Open
    Open --> Acknowledged: acknowledge
    Acknowledged --> Investigating: investigate
    Investigating --> Resolved: resolve
    Investigating --> Closed: false_positive
    Resolved --> Open: reopen
    Closed --> Open: reopen
```

Resolve sets the current classification to true_positive; a controlled test can be a true detection without being malicious. A false-positive closure records false_positive. Notes, assignment and severity actions can update an active alert independently of the status transition. Reopen clears ownership and classification. Notes are not an immutable forensic store; DB administrators retain database access.

## Operational limits

No packet capture, malware inspection, automated threat containment, multi-tenant isolation or SLA is asserted. Full-history scans, in-process polling, local deployment and manual worker supervision are appropriate to the verified project scope, but require further engineering and capacity testing before production use. Do not expose the local console or MySQL externally without a separately reviewed deployment architecture.
