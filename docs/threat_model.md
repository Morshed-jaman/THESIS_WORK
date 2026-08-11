# Threat Model Checklist

See README and code comments.
## Extension for Medical MQTT scenario (P2 upgrade)
**Assets:** patient telemetry, device identity, topic routing information, session keys.

**Adversary capabilities (assumed):**
- can observe MQTT traffic (passive),
- can inject/modify MQTT messages (active),
- can replay previously observed messages.

**Goals of the framework:**
- confidentiality of telemetry (privacy),
- integrity/authenticity of telemetry (patient safety),
- replay resistance (freshness),
- reduced identity exposure via pseudonym tokens.

**Out of scope (explicit):**
- physical compromise of endpoints,
- side-channel attacks against cryptographic implementations,
- broker compromise (can be added in future work).
