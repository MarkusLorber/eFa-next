# Spooling & destination reachability

How long mail waits for a destination that is down, and what you see while it waits. Under Mail, next to the queue. The
defaults are the usual Postfix values.

## Settings

- **Queue lifetime** (`maximal_queue_lifetime`) and **bounce lifetime** (`bounce_queue_lifetime`): how long a mail is kept
  before it bounces back to the sender. Default 5 days. `spool-set`.
- Per receiving server eFa-next shows **reachable since** or **unreachable since**, read from the Postfix log.
- An **alarm** when a destination goes down and again when it returns.
- After a server returns, delivery is **staggered**: Postfix starts with a few connections and raises them while delivery
  works, so a recovered server is not flooded.

Nothing is lost: a mail that cannot be delivered stays in the queue until its lifetime ends.

## Outage mode (6.0.0.9)

For a longer outage of the servers behind eFa-next, the outage mode keeps mail 30 days, refuses new mail for a while before the
disk of the queue is full, greets the receiving servers every minute (on by itself after 30 minutes down, when that is on),
delivers the waiting mail as soon as a server is back, and goes back to the lifetime of before only once no mail is older than
that. Alarms go outside too (an address outside the own domains, a webhook). `continuity-status`, `continuity-set`; see
[the manual](manual/05-mail.md#outage-mode).
