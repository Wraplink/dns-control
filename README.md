# WrapLink DNS Control

See [installation and resolver configuration](docs/new-dns-control-setup.md) and [Gaming policy precedence, migration, rollback and PS5 diagnostics](docs/gaming-strategy.md). Gaming defaults to Selective. Configure the fallback in Admin → Network → Domain policies.

## Administrative lifecycle

Use registered Backend-managed controllers with schema 152. Registration refreshes the controller state, excluded edge IDs and IPv4/IPv6 addresses. A missed refresh fails closed after twice the registration interval plus 20 seconds. Disabled controllers return SERVFAIL and continue registration. The response guard checks answer, authority and additional records, including cached and explicit addresses. External caches expire on their own TTL. Manually configured resolver addresses require client updates. Never use a disabled controller as its own fallback. See the Platform node lifecycle runbook.
