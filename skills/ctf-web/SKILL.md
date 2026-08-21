---
name: ctf-web
description: Analyze and locally validate authorized introductory Web CTF applications using bounded session-preserving HTTP requests. Use for user-provided challenge source or local fixtures involving authentication, authorization, and request handling; do not use for scanning, arbitrary Internet targets, production systems, credential attacks, or destructive testing.
---

# CTF Web

Work from recorded local requests and responses toward a reproducible vulnerability plan. A
parameter name, error message, or differing response is a hypothesis, not proof of exploitability.

1. Confirm that the app is a user-provided CTF artifact and keep it inside the Docker Sandbox.
2. Record source observations, endpoints, methods, session transitions, and intended success marker.
3. Establish a baseline request before changing one relevant parameter or authorization condition.
4. Keep requests, responses, hypotheses, and verified evidence separate.
5. Use relative local paths only and preserve cookies through the fixed session wrapper.
6. Accept success only when a bounded local replay produces the configured marker.
7. Stop at the remote checkpoint unless the exact authorized host and port pass the project gate.

Read [references/workflow.md](references/workflow.md) when testing authentication or authorization.
Read [references/safety-policy.md](references/safety-policy.md) before any request execution.
