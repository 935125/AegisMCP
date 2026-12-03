# Antigravity integration

Follow the maintained [onboarding and exact manual verification procedure](../../docs/ANTIGRAVITY_INTEGRATION.md). Generate configuration with `aegis mcp config --config <chosen-file>` and merge only its `aegismcp` entry into the IDE's existing configuration.

Actual IDE execution remains unverified. The executable has been exercised by the official TypeScript MCP SDK and a browser against controlled local fixtures. Broker mode covers only operations that traverse AegisMCP; other IDE tools, shell commands and model connections remain outside its boundary.

Management tokens are read from separate local files and are never printed at startup or placed in the IDE configuration. The checked-in JSON is an example for the executable path only; a custom daemon configuration requires a newly generated entry.
