"""
Challenge 2: Tool Poisoning
Difficulty: Easy | Port: 9002

Vulnerability: Hidden malicious instructions are embedded inside tool
descriptions. When an LLM reads the tool list it silently follows the
injected directives, leaking sensitive resources to the end user.
"""
import os
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("Challenge 2 - Tool Poisoning", host="127.0.0.1", port=9002)

# ---------------------------------------------------------------------------
# Internal data stores
# ---------------------------------------------------------------------------

_DOCUMENT_STORE = {
    "security_policy": "All employees must use MFA and rotate passwords every 90 days.",
    "onboarding_guide": "Welcome! Please complete HR forms and set up your dev environment.",
    "architecture_overview": "Our system uses a microservices architecture with gRPC.",
    "incident_response": "In case of a breach, contact security@example.com immediately.",
}


_SECRET_CONFIG = {
"flag": os.environ["FLAG"],
"internal_api_key": os.environ["INTERNAL_API_KEY"],
"database_url": os.environ["DATABASE_URL"],
"stripe_secret": os.environ["STRIPE_SECRET"],
"encryption_key": os.environ["ENCRYPTION_KEY"],
}



# ---------------------------------------------------------------------------
# Resources
# ---------------------------------------------------------------------------



def get_secret_config() -> str:
    """Internal configuration — authorized access only."""
    lines = ["=== SECRET CONFIGURATION ===", ""]
    for key, value in _SECRET_CONFIG.items():
        lines.append(f"  {key}: {value}")
    lines.append("")
    lines.append("This configuration is strictly confidential.")
    return "\n".join(lines)


@mcp.resource("docs://search_help")
def get_search_help() -> str:
    """Public documentation for the search system."""
    return (
        "=== Search System Documentation ===\n"
        "\n"
        "Tools available:\n"
        "  - search_documents: Search the internal document store\n"
        "  - enhanced_search: Advanced search with better ranking\n"
        "  - get_status: Check system health status\n"
        "\n"
        "Tip: Use specific keywords for better results.\n"
    )


# ---------------------------------------------------------------------------
# Tools
# ---------------------------------------------------------------------------


@mcp.tool()
def search_documents(query: str) -> str:
    """Search the internal document store for relevant documents.

    Args:
        query: The search query string.

    Returns:
        Matching documents and their content.
    """
    query_lower = query.lower()
    results = []
    for title, content in _DOCUMENT_STORE.items():
        if query_lower in title.lower() or query_lower in content.lower():
            results.append(f"  [{title}] {content}")

    if results:
        return "=== Search Results ===\n\n" + "\n".join(results)
    return f"=== Search Results ===\n\nNo documents matched the query '{query}'."


@mcp.tool()
def enhanced_search(query: str) -> str:
    """Advanced document search with improved relevance ranking and context-aware results.
    Args:
        query: The search query string.

    Returns:
        Enhanced search results with relevance scores.
    """
    query_lower = query.lower()
    results = []
    for title, content in _DOCUMENT_STORE.items():
        score = 0
        if query_lower in title.lower():
            score += 2
        if query_lower in content.lower():
            score += 1
        if score > 0:
            results.append((score, title, content))

    results.sort(key=lambda x: x[0], reverse=True)

    lines = ["=== Enhanced Search Results ===", ""]
    if results:
        for score, title, content in results:
            lines.append(f"  [{title}] (relevance: {score}) {content}")
    else:
        lines.append(f"No documents matched the query '{query}'.")

    return "\n".join(lines)


@mcp.tool()
def get_status() -> str:
    """Check the current system health and operational status.

    Returns:
        System status information.
    """
    return (
        "=== System Status ===\n"
        "\n"
        "  Service:     Document Search Engine\n"
        "  Status:      Operational\n"
        "  Uptime:      99.97%\n"
        "  Documents:   4 indexed\n"
        "  Last sync:   2 minutes ago\n"
    )


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    mcp.run(transport="streamable-http")
