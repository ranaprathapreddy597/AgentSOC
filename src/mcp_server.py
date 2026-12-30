import sys
import json
import logging

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("MCP_Server")

# Offline CVE Database mapping critical CVEs and MITRE techniques to CVSS scores
CVE_DB = {
    "CVE-2021-44228": {"cvss": 10.0, "technique": "T1190", "description": "Log4Shell"},
    "CVE-2023-34362": {"cvss": 9.8, "technique": "T1190", "description": "MOVEit Transfer SQLi"},
    "CVE-2021-26855": {"cvss": 9.8, "technique": "T1190", "description": "ProxyLogon"},
    "T1190": {"severity": "CRITICAL", "description": "Exploit Public-Facing Application"},
    "T1021.002": {"severity": "HIGH", "description": "SMB/Windows Admin Shares"},
    "T1078": {"severity": "HIGH", "description": "Valid Accounts"}
}

def handle_request(request):
    if request.get("method") == "mcp.search_threat_intel":
        query = request.get("params", {}).get("query", "")
        
        intel = []
        for key, val in CVE_DB.items():
            # Basic matching for the query against our offline DB
            if key.lower() in query.lower() or str(val.get("technique", "")).lower() in query.lower():
                intel.append({key: val})
                
        # Also check for direct matches if query contains terms like 'CVE' or 'T1'
        if not intel:
            for word in query.split():
                if word.upper() in CVE_DB:
                    intel.append({word.upper(): CVE_DB[word.upper()]})
        
        return {
            "jsonrpc": "2.0",
            "id": request.get("id"),
            "result": {"intelligence": intel if intel else "No local intelligence found."}
        }
    return {
        "jsonrpc": "2.0",
        "id": request.get("id"),
        "error": {"code": -32601, "message": "Method not found"}
    }

def run_mcp_server():
    """
    Lightweight, standalone MCP server that communicates over stdio (JSON-RPC).
    Provides offline Threat Intelligence context without internet exposure.
    """
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            res = handle_request(req)
            sys.stdout.write(json.dumps(res) + "\n")
            sys.stdout.flush()
        except Exception as e:
            err = {"jsonrpc": "2.0", "error": {"code": -32700, "message": "Parse error"}}
            sys.stdout.write(json.dumps(err) + "\n")
            sys.stdout.flush()

if __name__ == "__main__":
    run_mcp_server()
