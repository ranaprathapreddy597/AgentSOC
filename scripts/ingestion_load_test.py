import asyncio
import httpx
import time
import json
import random
import statistics

TARGET_URL = "http://127.0.0.1:8000/ingest"
NUM_REQUESTS = 100
CONCURRENCY = 100

BENIGN_LOGS = [
    # Auth events (short)
    "User admin successfully logged in via SSH using public key authentication.",
    "Failed login attempt for user root from 192.168.1.50 (invalid password).",
    
    # Network flow records (medium)
    "Network flow: TCP connection established from 10.0.0.5:43432 to 192.168.1.10:443. 1540 bytes transmitted, 4032 bytes received.",
    "Firewall rule ALLOW invoked for protocol UDP on port 53. Source: 10.0.0.22, Destination: 8.8.8.8.",
    
    # System health telemetry (long / complex)
    '{"component": "database", "status": "healthy", "metrics": {"cpu_utilization": 45.2, "memory_used_mb": 4096, "active_connections": 112}, "timestamp": "2026-10-04T12:00:00Z", "message": "Database backup process completed successfully. 450MB transferred in 12.4 seconds."}',
    '{"component": "load_balancer", "event": "health_check_ping", "target": "app_node_3", "latency_ms": 14.2, "status": "200 OK", "headers": {"user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}}',
    "Application server node-1 restarted cleanly after scheduled maintenance. System uptime was 45 days. All services synchronized."
]

async def send_request(client, idx):
    payload = {
        "log": random.choice(BENIGN_LOGS),
        "source_ip": f"192.168.1.{random.randint(10, 250)}",
        "target_ip": f"10.0.0.{random.randint(2, 50)}",
        "sync_execution": True 
    }
    
    headers = {
        "X-Cryptographic-Nonce": f"load_test_nonce_{idx}_{time.time()}",
        "X-Ed25519-Signature": "mock_signature_123456789" # Mocked for testing
    }
    
    start_time = time.perf_counter()
    try:
        response = await client.post(TARGET_URL, json=payload, headers=headers)
        latency = (time.perf_counter() - start_time) * 1000
        return response.status_code, latency
    except Exception as e:
        latency = (time.perf_counter() - start_time) * 1000
        return str(e), latency

async def worker(client, queue, results):
    while True:
        try:
            idx = queue.get_nowait()
        except asyncio.QueueEmpty:
            break
        status, latency = await send_request(client, idx)
        results.append((status, latency))
        queue.task_done()

async def main():
    print(f"Starting Load Test: {NUM_REQUESTS} requests, {CONCURRENCY} concurrency")
    queue = asyncio.Queue()
    for i in range(NUM_REQUESTS):
        queue.put_nowait(i)
        
    results = []
    
    start_time = time.perf_counter()
    async with httpx.AsyncClient(timeout=120.0) as client:
        tasks = []
        for _ in range(CONCURRENCY):
            task = asyncio.create_task(worker(client, queue, results))
            tasks.append(task)
        await asyncio.gather(*tasks)
        
    total_time = time.perf_counter() - start_time
    
    latencies = [lat for status, lat in results if isinstance(status, int) and status == 200]
    errors = [status for status, lat in results if not isinstance(status, int) or status != 200]
    
    if latencies:
        p50 = statistics.median(latencies)
        p95 = statistics.quantiles(latencies, n=100)[94] if len(latencies) > 1 else latencies[0]
        p99 = statistics.quantiles(latencies, n=100)[98] if len(latencies) > 1 else latencies[0]
        avg = statistics.mean(latencies)
    else:
        p50 = p95 = p99 = avg = 0
        
    throughput = NUM_REQUESTS / total_time
    
    report = f"# AgentSOC Ingestion Pipeline - Load Test Results\n\n"
    report += f"**Total Requests:** {NUM_REQUESTS}\n"
    report += f"**Concurrency Level:** {CONCURRENCY}\n"
    report += f"**Total Execution Time:** {total_time:.2f} seconds\n\n"
    
    report += f"## Performance Metrics\n"
    report += f"- **Throughput:** {throughput:.2f} Requests/Second\n"
    report += f"- **Average Latency:** {avg:.2f} ms\n"
    report += f"- **P50 Latency:** {p50:.2f} ms\n"
    report += f"- **P95 Latency:** {p95:.2f} ms\n"
    report += f"- **P99 Latency:** {p99:.2f} ms\n\n"
    
    report += f"## Reliability\n"
    report += f"- **Successful Responses (200 OK):** {len(latencies)}\n"
    report += f"- **Errors:** {len(errors)}\n"
    
    if errors:
        report += f"\n**Error Details:**\n"
        error_counts = {}
        for err in errors:
            error_counts[err] = error_counts.get(err, 0) + 1
        for err, count in error_counts.items():
            report += f"- {err}: {count}\n"
            
    with open("load_test_results.md", "w", encoding="utf-8") as f:
        f.write(report)
        
    print(f"Load test complete. Results written to load_test_results.md.")
    
if __name__ == '__main__':
    asyncio.run(main())
