"""The MCP server's tools, one module per area: apps, app_settings, issues, scans (with report
export), servers, alerts, activity, threats, inventory and approvals (the token's own Ask first
requests). Each module has a register(mcp); reading and changing never share a tool, so each tool
sits in one permission group. Uses: app.mcptools.*. Used by: app.mcp_server.
"""
