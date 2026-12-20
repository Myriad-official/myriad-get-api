export default {
  name: "MYRIAD — GET API",
  tagline: "Universal reverse engineering & software intelligence. Evidence-first: Observed · Inferred · Hypothesized · Unverified.",
  icon: "bolt",
  look: "terminal",
  currency: "USD",
  storageKey: "myriad-get-api-1",
  types: {
    investigation: {
      label: "Investigation", plural: "Investigations",
      fields: {
        title: { type: "text", label: "Title", required: true },
        kind: { type: "select", label: "Kind", options: ["REST API","GraphQL","WebSocket","Website","AI Agent / MCP","Repository","HAR / Traffic","OpenAPI Spec","Protocol"] },
        status: { type: "select", label: "Status", options: ["Queued","Running","Complete","Needs evidence"] },
        target: { type: "text", label: "Target" },
        notes: { type: "longtext", label: "Notes" },
      },
      sample: [],
    },
    endpoint: {
      label: "Endpoint", plural: "Endpoints",
      fields: {
        title: { type: "text", label: "Endpoint", required: true },
        evidence: { type: "select", label: "Evidence", options: ["Observed","Inferred","Hypothesized","Unverified"] },
      },
      sample: [],
    },
  },
  screens: [
    { name: "Dashboard", icon: "home", blocks: [{ block: "myriad", mode: "dashboard" }] },
    { name: "Investigate", icon: "bolt", blocks: [{ block: "myriad", mode: "new" }] },
    { name: "API Explorer", icon: "list", blocks: [{ block: "myriad", mode: "explorer" }] },
    { name: "Request Lab", icon: "check", blocks: [{ block: "myriad", mode: "lab" }] },
    { name: "Code & Docs", icon: "book", blocks: [{ block: "myriad", mode: "code" }] },
    { name: "Backend", icon: "chart", blocks: [{ block: "myriad", mode: "backend" }] },
    { name: "Graph", icon: "bolt", blocks: [{ block: "myriad", mode: "graph" }] },
    { name: "Evidence", icon: "list", blocks: [{ block: "myriad", mode: "evidence" }] },
    { name: "AI Chat", icon: "star", blocks: [{ block: "myriad", mode: "chat" }] },
    { name: "Plugins", icon: "note", blocks: [{ block: "myriad", mode: "plugins" }] },
    { name: "Testing", icon: "check", blocks: [{ block: "myriad", mode: "testing" }] },
    { name: "Autonomous", icon: "bolt", blocks: [{ block: "myriad", mode: "autonomous" }] },
    { name: "Compatibility", icon: "check", blocks: [{ block: "myriad", mode: "compat" }] },
  ],
  // Phase 3 note: with >5 screens the template renders tabs for the first five by
  // default in some engines; the routes below remain reachable via Dashboard links.

};
