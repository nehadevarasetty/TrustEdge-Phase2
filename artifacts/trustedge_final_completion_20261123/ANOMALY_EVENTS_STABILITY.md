# Anomaly Events Stability
**Implemented · Tested · Deployed**

Flicker cause: clearing `anomalyData` and rewriting tbody on every poll.
Fix: soft refresh, stable render key, scroll preserve, last-good on error, physical background cache.
