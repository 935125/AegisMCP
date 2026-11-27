# Dependency Inventory (`docs/DEPENDENCY_INVENTORY.md`)

## 1. Core Principles

AegisMCP enforces minimal external dependencies to ensure:
- Zero dependency bloat (no AI models, no vector databases, no microservices, no Kafka, no Redis).
- Complete Windows native compilation without C compiler prerequisites (`CGO_ENABLED=0`).
- Auditable security boundary with pinned versions and cryptographic lockfiles (`go.sum`, `web/package-lock.json`).

---

## 2. Pinned Backend Go Dependencies (`go.mod`)

```text
module github.com/intern_ali/aegismcp

go 1.23

require (
	golang.org/x/sys v0.27.0
	gopkg.in/yaml.v3 v3.0.1
	modernc.org/sqlite v1.33.1
)
```

---

## 3. Pinned Frontend Dependencies (`web/package.json`)

```json
{
  "dependencies": {
    "lucide-react": "^0.468.0",
    "react": "^18.3.1",
    "react-dom": "^18.3.1"
  },
  "devDependencies": {
    "@types/react": "^18.3.12",
    "@types/react-dom": "^18.3.1",
    "@vitejs/plugin-react": "^4.3.4",
    "autoprefixer": "^10.4.20",
    "postcss": "^8.4.49",
    "tailwindcss": "^3.4.16",
    "typescript": "^5.7.2",
    "vite": "^6.0.3"
  }
}
```
