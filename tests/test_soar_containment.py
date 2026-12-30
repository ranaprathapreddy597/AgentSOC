import asyncio
import logging
import docker
import pytest
from src.agents.remediation import RemediationAgent

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("TestSOAR")

@pytest.mark.asyncio
async def test_active_docker_containment_and_rollback():
    """
    Physical test harness for AgentSOC SOAR containment.
    Spins up an alpine container, isolates it via RemediationAgent,
    verifies isolation, and executes rollback.
    """
    try:
        client = docker.from_env()
    except Exception as e:
        pytest.skip(f"Docker not available: {e}")

    container_name = "soc-victim-alpine"
    
    # 1. Spin up victim container
    try:
        # Cleanup any existing
        for c in client.containers.list(all=True, filters={"name": container_name}):
            c.remove(force=True)
            
        logger.info(f"Spinning up {container_name}...")
        victim_container = client.containers.run(
            "alpine",
            "sleep 3600",
            name=container_name,
            detach=True,
            network="bridge"
        )
        
        # Get target IP
        victim_container.reload()
        target_ip = victim_container.attrs["NetworkSettings"]["Networks"]["bridge"]["IPAddress"]
        logger.info(f"Container running with IP: {target_ip}")
        
        # Ensure it's connected to bridge
        assert "bridge" in victim_container.attrs["NetworkSettings"]["Networks"]
        
        # 2. Trigger RemediationAgent
        agent = RemediationAgent()
        
        # Isolate
        logger.info("Executing active SOAR containment...")
        sandbox_data = await agent._isolate_docker_container(target_ip)
        
        assert sandbox_data["status"] == "ISOLATED"
        assert sandbox_data["container_id"] == victim_container.short_id
        assert "bridge" in sandbox_data["disconnected_networks"]
        
        # Verify isolation physically
        victim_container.reload()
        assert not victim_container.attrs["NetworkSettings"]["Networks"]
        logger.info("Verified: Container physically isolated from all networks.")
        
        # 3. Trigger Rollback
        logger.info("Executing active SOAR rollback...")
        rollback_data = await agent._rollback_docker_container(target_ip, sandbox_data)
        
        assert rollback_data["status"] == "RESTORED"
        
        # Verify restoration
        victim_container.reload()
        assert "bridge" in victim_container.attrs["NetworkSettings"]["Networks"]
        logger.info("Verified: Container physically restored to bridge network.")
        
    finally:
        # Cleanup
        try:
            victim_container.remove(force=True)
            logger.info("Cleanup: Removed victim container.")
        except Exception:
            pass
