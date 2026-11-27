# Rules for accepting another organisation's keys (task 2.1)

Nov 19, 2026 · agreed by Takumi Otsuka with the four defaults below. The code reads these rules
from a file per party, so changing a rule is editing data. The narrowest reading is the default
everywhere.

## Who is trusted

1. A party trusts organisations, never individual keys. Its rules file lists each trusted
   organisation by name with the address of that organisation's login server. Nothing else
   about another organisation is configured by hand.
2. A party fetches a login server's public key from that address over TLS and keeps it while it
   runs. Replacing a login server's key is part of the third plan.
3. An identity is written `name@organisation`. A key is accepted for an identity only when a
   credential signed by that organisation's login server binds the two, the credential has not
   expired, and that login server reports the key as good. A login server cannot vouch for
   names in another organisation.
4. Publishing a credential proves nothing by itself. Whoever presents one must also sign
   something fresh with the matching key: the message it sends, or a challenge when a client
   asks a server who it is.

## For which agents

5. For each trusted organisation the rules file lists, by exact name, which identities may act
   in which role toward this party. An identity not listed for a role is refused in that role.

| Role | Meaning |
| --- | --- |
| user | may sign an original request that this party will handle |
| sender | may send a message directly to this party |
| forwarder | may appear as the signer of a note in a trail this party accepts |
| service | may sign the receipt for a request (checked by the user's app) |
| peer | may be the server this party sends to |

## For which kinds of request

6. Only NLIP requests whose content is text are accepted, from any sender, inside or outside
   the organisation. NLIP control messages are refused.
7. A request is accepted only through a single chain of agents. A request that splits is refused.

## Status, revocation, withdrawal, cancellation

8. Key status is asked from the key's own login server and remembered for a short time
   (10 seconds by default). The answer is signed and tied to the question, so an old answer
   cannot be shown again. The remembered time is the longest a revoked key keeps working.
9. If a login server cannot be reached and no fresh answer is remembered, the key is refused.
10. An organisation is no longer trusted from the moment it is removed from the rules file; the
    next message that depends on it is refused, including in a session opened earlier.
11. A user can cancel one request. The cancellation is signed with the user's key and held by
    the user's login server. Only the acting service checks it, once, just before it acts.
    Only the user who signed the request can cancel it. A cancellation that arrives after the
    action does not undo it.
    Consequence, found in testing: the acting service asks the user's login server about
    every request, so if that login server cannot be reached nothing is acted on (rule 9).

## Choices made

| # | Choice | Agreed | Alternative not taken |
| --- | --- | --- | --- |
| A | Listing agents | exact names per role | allow every identity of a trusted organisation in a role |
| B | Login server unreachable | refuse | keep accepting on the last answer for a longer, stated time |
| C | Who checks a cancellation | the acting service only | every agent on the path (one more login-server call per agent) |
| D | Status memory | 10 seconds | shorter (more calls) or longer (slower revocation) |

## Implementation clarification — 27 November 2026

Rule 1 above preserves the agreement of 19 November. In the implemented deployment,
each party's `rules.json` lists trusted organisations and the exact identities allowed
in each role; login-server addresses are held separately in the `[logins]` entries of
the shared `config.toml`. `src/nlip_trail/deploy.py` writes these files in `provision`
and combines them in `load`. The login-server key is fetched over TLS from the configured
address. This clarifies where the configuration is stored; it does not change the trust
policy or implementation.

Historical verification hashes remain unchanged. This addition changes this document's
bytes, so records that pin its earlier version can report it as changed; this note does
not renew those verification records.
