# Scoplen Server principles

Scoplen is a Plystra project. The full [Plystra Craft](https://github.com/plystra/craft)
philosophy applies to its server, administration tools and web console.

- **Keep self-hosting independent.** A deployment can register accounts, enroll
  devices and manage team access on its own. Connecting EvenRel is optional.
- **Separate authority.** An Operator administers a deployment. A team Owner
  administers membership and access within that team. Each request must satisfy
  the permissions for its scope.
- **Limit disclosure.** Devices encrypt vault contents. The server verifies
  signed writes and keeps object data and key material out of notifications.
- **Preserve recoverability.** Keep deployment keys and data together. Refuse
  unsafe storage permissions or inconsistent setup state and give operators a
  clear path to [recover from a backup](docs/operations.md).
- **Make uncertain results visible.** After a lost response, let people check
  whether a change took effect before they repeat it.
