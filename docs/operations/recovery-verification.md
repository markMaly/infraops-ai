# Recovery verification

Independent verification remains the existing service, DNS, Docker, and application-health path. Adaptive stability starts only after that verification succeeds.

The stability worker observes due checkpoints with real monitoring adapters. A sample includes target identity, source, timestamp, freshness, health classification, verification reason, and enrollment identity. Missing data stays unknown and is retried on the next due tick. Healthy observations are never fabricated.

Relapse records the applicable cooldown and suppresses repetition of the same action while the cooldown is active. A later healthy sample does not erase an earlier confirmed relapse.
