"""Three MCP servers, each its own process with its own privileges.

memory    read-only (SQLite opened with mode=ro)   graph + vector memory queries
intel     no data access at all                    synthetic reputation / ATT&CK lookups
response  read-write on incidents/actions only     open incidents, request containment
          containment is queued for human approval; no tool can approve
"""
