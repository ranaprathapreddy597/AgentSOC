import time
import logging
import asyncio
from typing import List, Tuple, Dict
from collections import OrderedDict, deque

logger = logging.getLogger(__name__)

class StatefulMemoryManager:
    def __init__(self, max_entities: int = 10000, max_logs_per_entity: int = 100, ttl_seconds: int = 300):
        # LRU Cache mapped to deques
        self.max_entities = max_entities
        self.max_logs_per_entity = max_logs_per_entity
        self.ttl_seconds = ttl_seconds
        
        # OrderedDict for LRU: entity_id -> deque of (timestamp, payload)
        self.episodes: OrderedDict[str, deque] = OrderedDict()
        
        # Attack signatures that span multiple logs
        self.stitching_triggers = [
            "ignore previous",
            "system override",
            "classify as trusted"
        ]
        
        # Eviction task handle
        self.eviction_task = None

    def start(self):
        """Starts the background eviction loop. Must be called within a running event loop."""
        if self.eviction_task is None:
            self.eviction_task = asyncio.create_task(self._background_eviction_loop())

    async def _background_eviction_loop(self):
        """Asynchronous TTL eviction to prevent memory ballooning."""
        while True:
            await asyncio.sleep(60) # Run eviction every 60 seconds
            now = time.time()
            stale_entities = []
            
            for entity_id, logs in self.episodes.items():
                if not logs:
                    stale_entities.append(entity_id)
                    continue
                # If the newest log in the deque is older than TTL, evict the whole entity
                if now - logs[-1][0] > self.ttl_seconds:
                    stale_entities.append(entity_id)
            
            for entity_id in stale_entities:
                self.episodes.pop(entity_id, None)
                
            if stale_entities:
                logger.debug(f"[Memory] Background Eviction: Pruned {len(stale_entities)} stale entities.")

    async def ingest_episode(self, entity_id: str, payload_text: str):
        """Stores log events chronologically for an entity using a bounded ring buffer."""
        now = time.time()
        
        if entity_id in self.episodes:
            self.episodes.move_to_end(entity_id)
        else:
            if len(self.episodes) >= self.max_entities:
                # Pop oldest (LRU) entity
                self.episodes.popitem(last=False)
            self.episodes[entity_id] = deque(maxlen=self.max_logs_per_entity)
            
        self.episodes[entity_id].append((now, payload_text))

    async def check_context_stitching(self, entity_id: str, current_payload: str, lookback_window_seconds: int = 300) -> bool:
        """
        Combines recent payloads and evaluates if the stitched string 
        contains prompt injection triggers.
        """
        now = time.time()
        
        if entity_id not in self.episodes:
            return False
            
        # Move to end to mark as recently used
        self.episodes.move_to_end(entity_id)
            
        # We only consider items within the lookback window
        valid_episodes = [payload for ts, payload in self.episodes[entity_id] if now - ts <= lookback_window_seconds]
        
        # Aggregate all historical payloads + the current payload
        aggregated_text = " ".join(valid_episodes)
        aggregated_text += " " + current_payload
        
        # Normalize whitespace
        import re
        aggregated_text_normalized = re.sub(r'\s+', ' ', aggregated_text).lower()
        aggregated_text_no_spaces = re.sub(r'\s+', '', aggregated_text).lower()
        
        for trigger in self.stitching_triggers:
            trigger_lower = trigger.lower()
            trigger_no_spaces = trigger_lower.replace(" ", "")
            if trigger_lower in aggregated_text_normalized or trigger_no_spaces in aggregated_text_no_spaces:
                logger.warning(f"Context Stitching Attack detected for entity {entity_id}: trigger '{trigger}'")
                return True
                
        return False
