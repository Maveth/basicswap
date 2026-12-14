# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""One shared BasicSwap event buffer for every connection.

The relay does not decrypt. Each user keeps a cursor. A burst from one
trade cannot erase another user's place in the buffer.
"""

import threading


class Inbox:
    def __init__(self, limit=5000):
        self.limit = limit
        self.events = []
        self.cursors = {}
        self._lock = threading.Lock()

    def add(self, event_id, raw):
        with self._lock:
            if any(item["id"] == event_id for item in self.events[-200:]):
                return
            self.events.append({"id": event_id, "raw": raw})
            extra = len(self.events) - self.limit
            if extra > 0:
                self.events = self.events[extra:]
                for owner, cursor in list(self.cursors.items()):
                    self.cursors[owner] = max(0, cursor - extra)

    def take(self, owner, limit=50):
        with self._lock:
            start = self.cursors.get(owner, 0)
            if start > len(self.events):
                start = len(self.events)
            batch = self.events[start:start + limit]
            self.cursors[owner] = start + len(batch)
            return batch
