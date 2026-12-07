"""Agents and the MCP gateway they reach tools through.

Trust layout:
  Commander     sees structured alert-cluster summaries and structured findings only; no MCP tools
  Investigator  reads attacker-controlled data via memory + intel; has no write tools
  Responder     writes via response; never sees attacker text, only validated structured findings
"""
